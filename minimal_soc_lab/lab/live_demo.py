"""Append simulated log entries and retrieve the Wazuh alerts they actually generate."""

# 1. Imports
import argparse
import asyncio
from datetime import UTC, datetime
import json
from pathlib import Path
import re
import sys
from time import monotonic
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from connections import ROOT, call, evidence_session, wazuh_url
from investigation_trace import redact_artifact


# 2. Controlled log entries and expected rules
RULES = {"benign": ("100101",), "authentication": ("100103", "100104")}


def simulated_lines(kind, marker, now):
    prefix = f"{now:%b %d %H:%M:%S} linux-endpoint soc-capstone: SOC-LAB-AUTH-"
    if kind == "benign":
        return [f"{prefix}PIPELINE marker={marker}\n"]
    failures = [f"{prefix}FAIL marker={marker} src=192.0.2.37 user=fixture-user attempt={i} simulated=true\n"
                for i in range(1, 9)]
    return [*failures, f"{prefix}FLOW marker={marker} src=192.0.2.37 dst=198.51.100.24 observed=8 simulated=true\n"]


# 3. Verify the collector, emit logs and retrieve exact matches
async def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--probe-only", action="store_true", help="List tools and read inventory without emitting a marker")
    cli.add_argument("--kind", choices=RULES, default="benign")
    cli.add_argument("--marker", help="Recover a previous manual ingestion without writing any new events")
    cli.add_argument("--since", help="UTC timestamp when the existing marker was emitted")
    args = cli.parse_args()
    if bool(args.marker) != bool(args.since) or (args.marker and not re.fullmatch(r"[a-f0-9]{12}", args.marker)):
        cli.error("Use --marker and --since together for a previously printed 12-character marker.")
    args.source, args.mcp_url = "live", wazuh_url()

    async with asyncio.timeout(90), evidence_session(args) as session:
        tools = (await session.list_tools()).tools
        print("Live MCP tools", ", ".join(tool.name for tool in tools))
        inventory = (await call(session, "get_wazuh_agents", {"limit": 20}))["data"]["affected_items"]
        agents = [row for row in inventory if row.get("name") == "linux-endpoint"]
        if args.probe_only:
            print(json.dumps([{key: row.get(key) for key in ("id", "name", "status", "group_config_status")}
                              for row in agents], indent=2))
            return
        if not agents or agents[0].get("status") != "active":
            raise ValueError("The monitored Linux endpoint is unavailable. No marker was emitted.")

        log = ROOT / ".lab" / "endpoint" / "auth.log"
        if not log.is_file():
            raise ValueError("The existing monitored authentication log is unavailable.")
        marker = args.marker or uuid4().hex[:12]
        now = datetime.fromisoformat(args.since) if args.since else datetime.now(UTC)
        if not now.tzinfo or now > datetime.now(UTC):
            raise ValueError("The marker time must be in the past with an explicit time zone.")
        if args.marker:
            with log.open(encoding="utf-8") as handle:
                lines = [line for line in handle if f"marker={marker}" in line]
            if not lines:
                raise ValueError("The specified marker is not in the manual-ingestion log.")
        else:
            lines = simulated_lines(args.kind, marker, now)
            with log.open("a", encoding="utf-8", newline="\n") as handle:
                offset = handle.tell()
                handle.writelines(lines)
            with log.open(encoding="utf-8") as handle:
                handle.seek(offset)
                if handle.readlines()[:len(lines)] != lines:
                    raise ValueError(f"Unable to verify all emitted lines for marker {marker}.")
        print(f"Verified {len(lines)} simulated log lines, marker {marker}", flush=True)
        query = {"agent_id": agents[0]["id"], "limit": 20, "compact": False,
                 "timestamp_start": now.isoformat(timespec="seconds").replace("+00:00", "Z")}
        expected, found = RULES[args.kind], {}
        deadline = monotonic() + 65
        while monotonic() < deadline:
            for rule in expected:
                if rule in found:
                    continue
                payload = await call(session, "get_wazuh_alerts",
                                     {**query, "rule_id": rule, "timestamp_end": datetime.now(UTC).isoformat()})
                alerts = payload["data"]["affected_items"]
                if match := next((row for row in alerts if f"marker={marker}" in row.get("full_log", "")), None):
                    found[rule] = match
            if len(found) == len(expected):
                out = ROOT / "outputs" / "live" / f"demo-{marker}.json"
                out.parent.mkdir(parents=True, exist_ok=True)
                artifact = {"provenance": "live_wazuh_simulated", "kind": args.kind, "marker": marker,
                            "emitted_lines": len(lines), "alert": found[expected[0]],
                            "corroboration": [found[rule] for rule in expected[1:]]}
                out.write_text(json.dumps(artifact, indent=2) + "\n", encoding="utf-8")
                print("Wazuh alert ID", artifact["alert"]["id"])
                for row in artifact["corroboration"]:
                    print("Corroborating Wazuh alert ID", row["id"])
                print(out)
                return
            await asyncio.sleep(2)
        raise ValueError(f"Matching alerts unavailable for marker {marker} and rules {sorted(set(expected) - found.keys())}.")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except Exception as error:
        while isinstance(error, BaseExceptionGroup) and len(error.exceptions) == 1:
            error = error.exceptions[0]
        sys.exit(redact_artifact(f"Live demonstration unavailable: {error}"))
