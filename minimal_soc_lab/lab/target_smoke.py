"""Send one ordinary request or negative authentication check to the isolated lab."""

# 1. Fixed lab targets and typed proof
import argparse
import asyncio
from datetime import UTC, datetime, timedelta
import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
from uuid import uuid4

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from connections import ROOT, archive_stdio, call, evidence_session, wazuh_url
from mcp import ClientSession
from mcp.client.stdio import stdio_client

COMPOSE = ("docker", "compose", "-f", "docker-compose.targets.yml")
ATTACKBOX = ("docker", "compose", "-f", "docker-compose.attack.yml")
TARGETS = {"ssh": ("2501", "/var/log/target-ssh/auth.log"),
           "ssh-normal": (None, "/var/log/target-ssh/auth.log"),
           "web-rejection": ("31101", "/var/log/lab-nginx/access.log"),
           "web-normal": (None, "/var/log/lab-nginx/access.log")}


def utc_now():
    return datetime.now(UTC)


def docker(*args):
    return subprocess.run([*COMPOSE, *args], cwd=ROOT, capture_output=True, encoding="utf-8", timeout=20)


# 2. One authentication handshake from a separate exercise container
def ssh_check(accepted):
    def client(*args, data=None):
        return subprocess.run([*ATTACKBOX, *args], input=data.encode() if data is not None else None,
                              cwd=ROOT, capture_output=True, timeout=20)

    node = client("ps", "-q", "attackbox").stdout.decode().strip()
    if not node:
        raise ValueError("Start the isolated diagnostic client first.")
    address = subprocess.check_output(["docker", "inspect", "--format",
        '{{(index .NetworkSettings.Networks "minimal-soc_exercise").IPAddress}}', node], encoding="utf-8").strip()
    host = docker("exec", "-T", "ssh-target", "cat", "/var/lib/lab-ssh/host_key.pub")
    host.check_returncode()
    identity = ""
    if accepted:
        key = docker("exec", "-T", "ssh-target", "cat", "/var/lib/lab-ssh/operator_key")
        key.check_returncode()
        identity = key.stdout
    command = """set -eu
umask 077
folder=$(mktemp -d)
trap 'rm -f "$folder/key" "$folder/key.pub" "$folder/known_hosts"; rmdir "$folder"' EXIT
IFS= read -r host_key
printf 'ssh-target %s\n' "$host_key" > "$folder/known_hosts"
if [ "$1" = accept ]; then cat > "$folder/key"; else ssh-keygen -q -t ed25519 -N '' -f "$folder/key"; fi
ssh -q -F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=4 \\
    -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$folder/known_hosts" \\
    -i "$folder/key" lab-operator@ssh-target /bin/true
"""
    attempt = client("exec", "-T", "attackbox", "sh", "-c", command, "lab-check", "accept" if accepted else "reject",
                     data=host.stdout.strip() + "\n" + identity)
    return {"ssh_exit": attempt.returncode, "source_container": "attackbox", "source_ip": address,
            "expected_result": attempt.returncode in ({0, 1} if accepted else {255})}


def emit(kind, marker):
    if kind in {"ssh", "ssh-normal"}:
        return ssh_check(kind == "ssh-normal")
    with httpx.Client(timeout=10, trust_env=False) as client:
        if kind == "web-normal":
            response = client.get("http://127.0.0.1:18088/", params={"trace": marker})
        else:
            response = client.post("http://127.0.0.1:18088/rest/user/login", params={"trace": marker},
                json={"email": "course-validation@example.invalid", "password": "intentionally-invalid-lab-value"})
    return {"http_status": response.status_code, "content_type": response.headers.get("content-type")}


# 3. Correlate original records with independently collected observations
async def verify(kind):
    marker = "targetcheck" + uuid4().hex[:14]
    rule, location = TARGETS[kind]
    ssh = kind in {"ssh", "ssh-normal"}
    needle = ("Failed" if kind == "ssh" else "Accepted") + " publickey for lab-operator from" if ssh else marker
    alert_needle = "Disconnecting authenticating user lab-operator" if ssh else marker
    started = utc_now()
    window_start = started - timedelta(seconds=2 if ssh else 5)
    sent = emit(kind, marker)
    args = SimpleNamespace(source="live", mcp_url=wazuh_url())
    alerts, archives, logs = [], [], []
    try:
        async with asyncio.timeout(55), evidence_session(args) as session:
            for _ in range(15):
                end = utc_now()
                async with stdio_client(archive_stdio()) as (read, write):
                    async with ClientSession(read, write) as archive:
                        await archive.initialize()
                        data = await call(archive, "search_archives", {"marker": "lab-operator" if ssh else marker,
                                                                      "start": window_start.isoformat(), "end": end.isoformat(),
                                                                      "limit": 20})
                        archives = data["records"]
                if ssh:
                    wanted = "accepted" if kind == "ssh-normal" else "rejected"
                    archives = [item for item in archives if item.get("location") == location and
                                item.get("authentication_result") == wanted and item.get("source_ip") == sent["source_ip"]]
                if archives and not rule:
                    break
                if rule:
                    filters = {"rule_id": rule, "timestamp_start": window_start.isoformat(), "timestamp_end": end.isoformat(),
                               "compact": False, "limit": 30}
                    data = await call(session, "get_wazuh_alerts", filters)
                    alerts = [row for row in data["data"]["affected_items"] if row.get("location") == location
                              and alert_needle in row.get("full_log", "")
                              and (not ssh or sent["source_ip"] in row.get("full_log", ""))]
                    if alerts and archives:
                        break
                await asyncio.sleep(2)
            if kind == "web-normal":
                data = await call(session, "search_security_events", {"query": marker, "limit": 10, "time_range": "24h",
                                                                       "compact": False})
                alerts = data["data"]["affected_items"]
            if kind == "ssh-normal":
                filters = {"timestamp_start": window_start.isoformat(), "timestamp_end": utc_now().isoformat(),
                           "compact": False, "limit": 30}
                data = await call(session, "get_wazuh_alerts", filters)
                alerts = [row for row in data["data"]["affected_items"] if row.get("location") == location
                          and needle in row.get("full_log", "") and sent["source_ip"] in row.get("full_log", "")]
    except (TimeoutError, ValueError, OSError, httpx.HTTPError, ExceptionGroup) as error:
        sent["lookup_error"] = f"{type(error).__name__}: {error}"
    service = "ssh-target" if ssh else "web"
    source = docker("exec", "-T", service, "grep", "-F", needle, location)
    logs = [line for line in source.stdout.splitlines() if not ssh or sent["source_ip"] in line][-5:]
    result = {"scenario": kind, "started_utc": started.isoformat(), "marker": None if ssh else marker,
              "response": sent, "source_log": logs, "alert_ids": [str(row["id"]) for row in alerts if row.get("id")],
              "alert_summaries": [{"id": row["id"], "timestamp": row.get("timestamp"), "rule": row.get("rule", {}).get("id"),
                                   "description": row.get("rule", {}).get("description")} for row in alerts if row.get("id")],
              "archive_ids": [row["id"] for row in archives], "alert_rule": rule, "location": location}
    output = ROOT / "outputs/runtime" / f"target-{kind}-{marker}.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(output, flush=True)
    ok = sent.get("expected_result") if ssh else sent.get("http_status") == (200 if kind == "web-normal" else 401)
    verified = (archives and alerts) if rule else (archives and not alerts)
    return int(not (ok and logs and verified and "lookup_error" not in sent))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("scenario", choices=TARGETS)
    sys.exit(asyncio.run(verify(cli.parse_args().scenario)))
