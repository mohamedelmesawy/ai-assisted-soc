"""Poll the standalone Wazuh MCP and start read-only investigations for new matching alerts."""

# 1. Imports and allowed experiment entry points
import argparse
import asyncio
from datetime import UTC, datetime, timedelta
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from time import monotonic

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from connections import (DEFAULT_PROMPT, DEFAULT_SKILLS, PROMPT_VERSIONS, ROOT, call,
                         evidence_session, setting, wazuh_url)
from evaluation.benchmark import SCRIPTS
from investigation_trace import describe_error, InvestigationTrace
from soar.response import file_lock, read_json, replace_json, retry_ticket


# 2. Exact selection and an exclusive receipt per alert
def utc_now():
    return datetime.now(UTC)


def fresh_alerts(rows, started, rule, agent, location):
    matches = []
    for row in rows:
        evidence_id = str(row.get("id", ""))
        if (not re.fullmatch(r"\d{9,11}\.\d{1,20}", evidence_id) or row.get("location") != location
                or str(row.get("rule", {}).get("id")) != rule or str(row.get("agent", {}).get("id")) != agent):
            continue
        try:
            stamp = datetime.fromisoformat(row.get("timestamp", row.get("@timestamp", "")))
        except (TypeError, ValueError):
            continue
        if stamp.tzinfo and stamp > started:
            matches.append((stamp, evidence_id))
    return [evidence_id for _, evidence_id in sorted(set(matches))]


# 3. Persist eligible work before advancing the search frontier
def final_receipt(receipt):
    return (receipt.get("status") in {"completed", "review_pending", "failed"} or
            ("status" not in receipt and receipt.get("completed_utc") is not None))


def already_handled(path):
    if not path.is_file():
        return False
    state = read_json(path)
    return final_receipt(state) or ("status" not in state and "started_utc" in state)


def run_folder(receipt):
    value = receipt.get("run_directory")
    if not value:
        return None
    target = Path(value).resolve()
    if target.parent == ROOT / "outputs" / "live" and (target / "run.json").is_file():
        return target
    return None


async def investigate(args, directory, evidence_id):
    path = directory / f"{evidence_id}.json"
    receipt = read_json(path) if path.exists() else {}
    if already_handled(path):
        return False
    if receipt.get("attempts", 0) >= 2:
        replace_json(path, {**receipt, "status": "failed", "updated_utc": utc_now().isoformat(),
                            "error": "The last allowed attempt was interrupted. Review the saved receipts."})
        return False
    folder = run_folder(receipt)
    receipt.update(alert_id=evidence_id, trigger_source="wazuh_alert", architecture=args.architecture,
                   model=args.model, started_utc=utc_now().isoformat(),
                   attempts=receipt.get("attempts", 0) + 1, status="running")
    replace_json(path, receipt)
    try:
        run = read_json(folder / "run.json") if folder else {}
        if run.get("response", {}).get("ticket_status") == "failed":
            response = retry_ticket(folder)
            run = {**run, "response": response}
        else:
            console = ROOT / "outputs" / "runtime" / f"watcher-{evidence_id}-{receipt['attempts']}.log"
            console.parent.mkdir(parents=True, exist_ok=True)
            receipt["console"] = console.relative_to(ROOT).as_posix()
            replace_json(path, receipt)
            with console.open("ab") as stderr:
                process = await asyncio.create_subprocess_exec(
                    sys.executable, str(ROOT / "experiments" / SCRIPTS[args.architecture]),
                    "--source", "live", "--alert-id", evidence_id, "--trigger", "wazuh_alert", "--model", args.model,
                    "--skills", args.skills, "--prompt-version", args.prompt_version, stdout=asyncio.subprocess.PIPE,
                    stderr=stderr, env={**os.environ, "PYTHONIOENCODING": "utf-8"})
            try:
                async with asyncio.timeout(420):
                    stdout, _ = await process.communicate()
            except (TimeoutError, asyncio.CancelledError):
                if process.returncode is None:
                    process.kill()
                    await process.wait()
                raise
            output = stdout.decode("utf-8", errors="replace").strip().splitlines()
            receipt.update(exit_code=process.returncode, run_directory=output[-1] if output else None)
            folder = run_folder(receipt)
            run = read_json(folder / "run.json") if folder else {}
        response = run.get("response") or {}
        receipt.update(run_status=run.get("status"), response=response,
                       model_calls=(run.get("usage_summary") or {}).get("attempted_calls"))
        if run.get("execution_state") in {None, "running", "failed"} or response.get("ticket_status") == "failed":
            raise ValueError(response.get("error") or run.get("error") or "The investigation did not finish.")
        receipt.pop("error", None)
        receipt["status"] = ("review_pending" if response.get("decision") == "human_review" or
                             run.get("execution_state") == "incomplete" else "completed")
    except (OSError, ValueError) as error:
        receipt.update(status="retry_pending" if receipt["attempts"] < 2 else "failed",
                       error=describe_error(error))
    receipt["updated_utc"] = utc_now().isoformat()
    replace_json(path, receipt)
    print(json.dumps(receipt), flush=True)
    return True


async def alert_pages(session, filters, lower, upper, page_size=100, audit=None):
    """Page by inclusive UTC windows because get_wazuh_alerts has no offset."""
    windows = [(lower, upper, page_size)]
    collected = {}
    while windows:
        start, end, limit = windows.pop()
        arguments = {**filters, "limit": limit, "timestamp_start": start.isoformat(), "timestamp_end": end.isoformat()}
        result = (await call(session, "get_wazuh_alerts", arguments))["data"]
        rows = result["affected_items"]
        total = result.get("total_affected_items")
        truncated = total > len(rows) if total is not None else len(rows) >= limit
        if audit is not None:
            audit.append({"start": start.isoformat(), "end": end.isoformat(), "limit": limit,
                          "returned": len(rows), "total": total, "truncated": truncated})
        if not truncated:
            collected.update((str(row["id"]), row) for row in rows)
        elif end - start > timedelta(milliseconds=1):
            midpoint = start + (end - start) / 2
            windows.extend(((midpoint, end, page_size), (start, midpoint, page_size)))
        elif limit < 1000:
            windows.append((start, end, 1000))
        else:
            raise ValueError("Wazuh truncated a minimum-width alert page. The watcher checkpoint has not advanced.")
    return list(collected.values())


async def watch(args):
    args.source, args.mcp_url = "live", wazuh_url()
    directory = ROOT / ".lab/alert-triggers"
    selector = hashlib.sha256(f"{args.rule_id}|{args.agent_id}|{args.location}".encode()).hexdigest()[:16]
    checkpoint = directory / f"watch-{selector}.json"
    with file_lock(directory / f"watch-{selector}.lock", timeout=0):
        initial = utc_now().isoformat()
        state = read_json(checkpoint) if checkpoint.exists() else {"started": initial, "cursor": initial, "pending": []}
        replace_json(checkpoint, state)
        started = datetime.fromisoformat(state["started"])
        deadline, handled = monotonic() + args.seconds, 0
        print(f"Watching rule {args.rule_id}, endpoint {args.agent_id}, since {state['started']}", flush=True)
        consecutive_errors = 0
        while monotonic() < deadline and handled < args.max_alerts:
            if not state["pending"]:
                cursor = datetime.fromisoformat(state["cursor"])
                lower = max(started, cursor - timedelta(seconds=30))
                upper = min(utc_now(), cursor + timedelta(minutes=10))
                filters = {"rule_id": args.rule_id, "agent_id": args.agent_id, "compact": False}
                try:
                    pages = []
                    connection_trace = InvestigationTrace(args)
                    async with asyncio.timeout(60), evidence_session(args, trace=connection_trace) as session:
                        rows = await alert_pages(session, filters, lower, upper, audit=pages)
                    state["pending"] = [key for key in fresh_alerts(rows, started, args.rule_id, args.agent_id, args.location)
                                        if not already_handled(directory / f"{key}.json")]
                    state["cursor"] = upper.isoformat()
                    state["last_scan"] = {"requests": len(pages), "records": len(rows),
                                          "truncated_pages": sum(page["truncated"] for page in pages),
                                          "mcp_session": [row for row in connection_trace if row["type"] == "mcp_session"]}
                    state.pop("last_error", None)
                    consecutive_errors = 0
                except (OSError, ValueError, KeyError, ExceptionGroup) as error:
                    consecutive_errors += 1
                    state["last_error"] = {"time": utc_now().isoformat(), "message": describe_error(error),
                                           "mcp_session": [row for row in connection_trace if row["type"] == "mcp_session"]}
                    replace_json(checkpoint, state)
                    if consecutive_errors >= 3:
                        raise
                    await asyncio.sleep(consecutive_errors)
                    continue
                replace_json(checkpoint, state)
            for evidence_id in list(state["pending"]):
                if handled >= args.max_alerts or monotonic() >= deadline:
                    break
                handled += await investigate(args, directory, evidence_id)
                if already_handled(directory / f"{evidence_id}.json"):
                    state["pending"].remove(evidence_id)
                    replace_json(checkpoint, state)
            if handled < args.max_alerts:
                await asyncio.sleep(2)
        print(f"Started {handled} investigation(s). Pending: {len(state['pending'])}.", flush=True)


# 4. Explicit opt-in and local sensor selection
if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--enable", action="store_true")
    cli.add_argument("--architecture", choices=SCRIPTS, required=True)
    settings = json.loads((ROOT / "models/settings.json").read_text(encoding="utf-8"))
    cli.add_argument("--model", default=setting("MODEL_NAME", settings["model"]))
    cli.add_argument("--rule-id", required=True)
    cli.add_argument("--agent-id", required=True)
    cli.add_argument("--location", required=True, choices=("/var/log/target-ssh/auth.log", "/var/log/lab-nginx/access.log",
                                                             "/var/log/soc-lab/auth.log"))
    cli.add_argument("--seconds", type=int, default=120)
    cli.add_argument("--max-alerts", type=int, default=1)
    cli.add_argument("--skills", choices=("on", "off"), default=DEFAULT_SKILLS)
    cli.add_argument("--prompt-version", choices=PROMPT_VERSIONS, default=DEFAULT_PROMPT)
    args = cli.parse_args()
    if (not args.enable or not args.rule_id.isdecimal() or not args.agent_id.isdecimal()
            or not 1 <= args.seconds <= 3600 or not 1 <= args.max_alerts <= 12):
        cli.error("Explicitly enable a numeric rule and agent with a bounded watch duration and alert count.")
    asyncio.run(watch(args))
