"""File-based incident tickets, operator review and lab containment."""

# 1. Imports
import argparse
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path
from time import monotonic, sleep
from uuid import uuid4


# 2. Standalone files
ROOT = Path(__file__).resolve().parents[1]


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def save_json(path, body):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as handle:
        json.dump(body, handle, indent=2)


def replace_json(path, body):
    temporary = path.with_name(f".{path.name}.{uuid4().hex}.tmp")
    try:
        save_json(temporary, body)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


@contextmanager
def file_lock(path, timeout=3):
    """Lock a small file until the process releases its handle, including on exit."""
    if os.name == "nt":
        from msvcrt import LK_NBLCK, locking
        acquire = lambda handle: locking(handle.fileno(), LK_NBLCK, 1)
    else:
        from fcntl import LOCK_EX, LOCK_NB, flock
        acquire = lambda handle: flock(handle, LOCK_EX | LOCK_NB)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+b") as handle:
        handle.seek(0)
        deadline = monotonic() + timeout
        while True:
            try:
                acquire(handle)
                break
            except OSError:
                if monotonic() >= deadline:
                    raise TimeoutError(f"Timed out acquiring {path.name}.") from None
                sleep(0.04)
        yield


def scenario_names():
    return sorted(path.parent.name for path in (ROOT / "data").glob("*/case.json"))


def run_path(run_id):
    if not re.fullmatch(r"(?:direct|single|multi)-[a-f0-9]{12}", run_id):
        raise ValueError("Use the name of a new experiment run directory.")
    matches = list((ROOT / "outputs").glob("*/" + run_id + "/run.json"))
    if len(matches) != 1:
        raise ValueError("Run ID was not found uniquely in standalone outputs.")
    return matches[0]


TICKETS = ROOT / "outputs/tickets"
ACTIONS = {"isolate": "disconnect", "restore": "connect"}
NETWORK = "minimal-soc_exercise"
COMPOSE = ("docker", "compose", "-f", str(ROOT / "docker-compose.targets.yml"), "--project-name", "minimal-soc-targets")


def now():
    return datetime.now(UTC).isoformat()


def checked_id(text):
    if not re.fullmatch(r"[a-f0-9]{32}", text):
        raise argparse.ArgumentTypeError("Expected a 32-character ID.")
    return text


# 3. Constrain network actions to the standalone endpoint
def docker(*args, check=True):
    result = subprocess.run(args, cwd=ROOT, capture_output=True, text=True)
    if check and result.returncode:
        raise ValueError(result.stderr.strip() or "Docker action failed.")
    return result


def containment(action):
    container = docker(*COMPOSE, "ps", "--status", "running", "-q", "linux-endpoint").stdout.strip()
    if not re.fullmatch(r"[0-9a-f]{12,64}", container):
        raise ValueError("Run the lab's linux-endpoint service first.")
    inspect = json.loads(docker("docker", "inspect", container).stdout)[0]
    labels = inspect["Config"]["Labels"]
    if (labels.get("com.docker.compose.project") != "minimal-soc-targets"
            or labels.get("com.docker.compose.service") != "linux-endpoint"):
        raise ValueError("The running endpoint does not belong to the standalone project.")
    network = json.loads(docker("docker", "network", "inspect", NETWORK).stdout)[0]
    if network["Name"] != NETWORK or not network["Internal"]:
        raise ValueError("The network does not belong to the standalone project.")
    before = set(inspect["NetworkSettings"]["Networks"])
    if "minimal-soc_monitoring" not in before:
        raise ValueError("The endpoint must be connected to the Wazuh telemetry network.")
    expected = action == "restore"
    changed = (NETWORK in before) != expected
    if changed:
        options = ("--alias", "linux-endpoint") if expected else ()
        docker("docker", "network", ACTIONS[action], *options, NETWORK, container)
    after = set(json.loads(docker("docker", "inspect", container).stdout)[0]["NetworkSettings"]["Networks"])
    if (NETWORK in after) != expected or "minimal-soc_monitoring" not in after:
        raise ValueError("Network attachment could not be verified after the action.")
    return {"changed": changed, "endpoint": "linux-endpoint", "exercise_network_connected": expected,
            "wazuh_network_connected": True}


# 4. Tickets and operator records
def create_ticket(scenario, note, run_id):
    case = read_json(ROOT / "data" / scenario / "case.json")
    if run_id and read_json(run_path(run_id))["case_id"] != case["incident_id"]:
        raise ValueError("The investigation belongs to a different case.")
    ticket_id = uuid4().hex
    save_json(TICKETS / ticket_id / "ticket.json", {
        "ticket_id": ticket_id, "incident_id": case["incident_id"], "scenario": scenario,
        "run_id": run_id, "initial_alert": case["initial_alert"], "finding_or_escalation": note, "time": now(),
    })
    return ticket_id


def response_decision(run, report):
    if run.get("investigation_stop"):
        return "human_review", "The investigation stopped before it could finish. Review the saved findings."
    if run.get("report_format_error"):
        return "human_review", "Structured formatting left unresolved validation errors. Review the saved investigation."
    if not report or not run.get("schema_valid") or not run.get("citations_valid"):
        return "human_review", "A report with valid evidence references is required."
    if run.get("verdict_consistent") is False:
        return "human_review", "The report's classification, detection or compromise fields conflict."
    if run.get("claim_support_reason"):
        return "human_review", run["claim_support_reason"]
    classification = report["classification"]
    if (classification == "benign" and report["detection_status"] == "none"
            and report["compromise_status"] != "confirmed" and report["investigation_status"] == "complete"):
        return "no_ticket", "The validated report describes benign activity."
    if classification not in {"benign", "inconclusive"} and report["detection_status"] == "supported":
        return "ticket_required", "The report identifies evidenced suspicious behavior requiring follow-up."
    if report["detection_status"] == "inconclusive" and report["assessment"]["severity"] in {"high", "critical"}:
        return "ticket_required", "The report identifies a high-impact unresolved concern."
    return "human_review", "The investigation leaves the security disposition unresolved."


def incident_key(run, alert, report):
    partition = [run["source"], run.get("dataset"), run.get("data_provenance")]
    if run["source"] != "live":
        return [*partition, run["case_id"], report["classification"]], None
    data = alert.get("data") or {}
    agent = alert.get("agent") or {}
    host = agent.get("id") or alert.get("host")
    account = alert.get("username") or data.get("dstuser") or data.get("srcuser")
    source = alert.get("source_ip") or data.get("srcip")
    if alert.get("location") == "/var/log/target-ssh/auth.log" and (not account or not source):
        match = re.search(r"\b(?:Failed|Accepted) \w+ for (\S+) from ([0-9a-fA-F:.]+)|"
                          r"\bauthenticating user (\S+) ([0-9a-fA-F:.]+)", alert.get("full_log", ""))
        if match:
            account, source = match.group(1, 2) if match[1] else match.group(3, 4)
    stamp = alert.get("@timestamp") or alert.get("timestamp")
    try:
        stamp = datetime.fromisoformat(stamp)
    except (ValueError, TypeError):
        return partition, None
    if stamp.tzinfo and run.get("data_provenance") == "live_wazuh_simulated" and data.get("correlation_id"):
        return [*partition, host, data["correlation_id"], report["classification"]], stamp
    if not stamp.tzinfo or not all((host, account, source, alert.get("location"))):
        return partition, None
    return [*partition, host, account, source, alert["location"], report["classification"]], stamp


def ticket_from_run(output, run, initial, directory):
    """Record a decision from the saved structured report and safely retry ticket writes."""
    report_path = output / "report.json"
    report = read_json(report_path) if report_path.is_file() else None
    decision, reason = response_decision(run, report)
    result = {"decision": decision, "reason": reason, "ticket_status": "not_required"}
    if decision == "human_review":
        return {**result, "ticket_status": "review_pending"}
    if decision != "ticket_required":
        return result
    alert = initial["alerts"][0]
    key, stamp = incident_key(run, alert, report)
    event = run["initial_evidence_id"]
    attached = {
        "run_id": run["run_id"], "initial_evidence_id": event, "architecture": run["architecture"],
        "model": run["model"], "report": report_path.relative_to(ROOT).as_posix() if report_path.is_relative_to(ROOT) else str(report_path),
        "trace": (output / "trace.jsonl").relative_to(ROOT).as_posix() if output.is_relative_to(ROOT) else str(output / "trace.jsonl"),
        "verdict": report["classification"], "severity": report["assessment"]["severity"],
        "confidence": report["assessment"]["confidence"], "compromise_status": report["compromise_status"],
        "investigation_status": report["investigation_status"], "evidence_ids": run["citations"],
        "summary": report["executive_summary"], "follow_up": report["detection_suggestions"],
        "recommendations": {name: report[name] for name in ("containment", "recovery")},
    }
    try:
        with file_lock(directory / ".tickets.lock"):
            path, ticket = None, None
            matching = []
            for candidate in sorted(directory.glob("*/ticket.json")):
                row = read_json(candidate)
                if row.get("partition") != key[:3]:
                    continue
                if event in row.get("initial_evidence_ids", []):
                    path, ticket = candidate, row
                    break
                anchor = row.get("incident_time")
                if row.get("correlation_key") == key and (run["source"] != "live" or
                        (stamp and anchor and abs(stamp - datetime.fromisoformat(anchor)) <= timedelta(minutes=20))):
                    matching.append((candidate, row))
            if ticket is None and len(matching) == 1:
                path, ticket = matching[0]
            action = "updated"
            if ticket is None:
                action = "created"
                ticket_id = uuid4().hex
                path = directory / ticket_id / "ticket.json"
                ticket = {
                    "ticket_id": ticket_id, "incident_id": run["case_id"], "scenario": None, "partition": key[:3],
                    "correlation_key": key, "incident_time": stamp.isoformat() if stamp else None,
                    "initial_evidence_id": event, "initial_evidence_ids": [], "related_alert_ids": [],
                    "investigations": [], "status": "open", "response_status": "none", "created_at": now(), "time": now(),
                }
            if any(item["run_id"] == run["run_id"] for item in ticket["investigations"]):
                action = "existing"
            else:
                if event not in ticket["initial_evidence_ids"]:
                    ticket["initial_evidence_ids"].append(event)
                if run["initial_evidence_type"] == "wazuh_alert" and event not in ticket["related_alert_ids"]:
                    ticket["related_alert_ids"].append(event)
                ticket["investigations"].append(attached)
                ticket["run_id"] = run["run_id"]
                ticket["updated_at"] = now()
                replace_json(path, ticket)
            return {**result, "ticket_status": action, "ticket_id": ticket["ticket_id"],
                    "ticket_path": path.relative_to(ROOT).as_posix() if path.is_relative_to(ROOT) else str(path)}
    except (OSError, ValueError, KeyError) as error:
        return {**result, "ticket_status": "failed", "error": str(error)}


def retry_ticket(output):
    run = read_json(output / "run.json")
    if run.get("prompt_version") != "5":
        raise ValueError("Ticket retry requires a closure-format investigation.")
    initial = read_json(output / "input.json")["initial"]
    directory = output / "tickets" if run.get("ticket_scope") == "isolated" else TICKETS
    outcome = ticket_from_run(output, run, initial, directory)
    entry = {"timestamp_utc": now(), "type": "response_decision", "run_id": run["run_id"],
             "architecture": run["architecture"], "source": run["source"], "retry": True, **outcome}
    with (output / "trace.jsonl").open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry) + "\n")
    replace_json(output / "run.json", {**run, "initial_response": run.get("initial_response", run["response"]),
                                      "response": outcome})
    return outcome


def log_entry(ticket, kind, data):
    name = uuid4().hex
    save_json(ticket / f"{kind}-{name}.json", {"time": now(), **data})
    if kind == "request":
        update_response(ticket, "proposed", f"request-{name}.json")
    return name


def update_response(ticket, status, artifact):
    path = ticket / "ticket.json"
    with file_lock(ticket.parent / ".tickets.lock"):
        body = read_json(path)
        stamp = now()
        history = [*body.get("response_history", []), {"time": stamp, "status": status, "artifact": artifact}]
        replace_json(path, {**body, "response_status": status, "updated_at": stamp, "response_history": history})


# 5. Approval and execution
@contextmanager
def endpoint_lock():
    lock = TICKETS / "endpoint.lock"
    try:
        lock.touch(exist_ok=False)
    except FileExistsError:
        raise ValueError("Another operator action holds the endpoint lock. Check its outcome first.") from None
    try:
        yield
    finally:
        lock.unlink()


def decide(ticket, request_id, approve, operator):
    request = read_json(ticket / f"request-{request_id}.json")
    # The exclusive decision file prevents two operators from acting on the same request.
    decision = ticket / f"decision-{request_id}.json"
    confirmed = approve and input(f"Type APPROVE {request_id} to {request['action']} linux-endpoint: ").strip() == f"APPROVE {request_id}"
    save_json(decision, {
        **request, "request_id": request_id, "requested_at": request.get("time"), "time": now(),
        "operator": operator, "approved": confirmed,
    })
    if not confirmed:
        update_response(ticket, "denied", decision.name)
        return "Denied. No change was made."
    update_response(ticket, "approved", decision.name)
    try:
        with endpoint_lock():
            result = {"status": "verified", **containment(request["action"])}
    except (OSError, ValueError, KeyError) as error:
        result = {"status": "needs_operator_check", "error": str(error)}
    save_json(ticket / f"result-{request_id}.json", {"time": now(), "request_id": request_id, **result})
    update_response(ticket, "executed" if result["status"] == "verified" else "needs_operator_check",
                    f"result-{request_id}.json")
    return result


# 6. Command line
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("ticket")
    create.add_argument("scenario", choices=scenario_names())
    create.add_argument("--note", required=True)
    create.add_argument("--run-id")
    retry = commands.add_parser("retry")
    retry.add_argument("run_id")
    for command in ("show", "request", "decide", "record", "review"):
        sub = commands.add_parser(command)
        sub.add_argument("ticket_id", type=checked_id)
        if command in {"decide", "record", "review"}:
            sub.add_argument("--operator", required=True)
        if command == "request":
            sub.add_argument("action", choices=ACTIONS)
            sub.add_argument("--reason", required=True)
        if command == "decide":
            sub.add_argument("request_id", type=checked_id)
            sub.add_argument("--approve", action="store_true")
        if command == "record":
            sub.add_argument("stage", choices=("triage", "containment", "eradication", "recovery", "lessons", "escalation"))
            sub.add_argument("--note", required=True)
        if command == "review":
            sub.add_argument("decision", choices=("validated", "needs_revision"))
            sub.add_argument("--note", required=True)
    args = parser.parse_args()
    try:
        command = args.command
        if command == "ticket":
            print(create_ticket(args.scenario, args.note, args.run_id))
            return
        if command == "retry":
            outcome = retry_ticket(run_path(args.run_id).parent)
            print(json.dumps(outcome, indent=2))
            if outcome["ticket_status"] == "failed":
                raise SystemExit(1)
            return
        ticket = TICKETS / args.ticket_id
        data = read_json(ticket / "ticket.json")
        if command == "show":
            events = [{"record": path.stem, **read_json(path)} for path in ticket.glob("*.json")]
            print(json.dumps(sorted(events, key=lambda item: item["time"]), indent=2))
        elif command == "request":
            current = (data.get("investigations") or [{}])[-1].get("verdict")
            if data.get("scenario") not in {"authentication", "multi_stage"} and current not in {"authentication_brute_force", "multi_stage"}:
                raise ValueError("This playbook uses manual response recommendations.")
            print(log_entry(ticket, "request", {"action": args.action, "reason": args.reason}))
        elif command == "decide":
            result = decide(ticket, args.request_id, args.approve, args.operator)
            print(json.dumps(result, indent=2))
            if isinstance(result, dict) and result["status"] != "verified":
                raise SystemExit(1)
        elif command == "record":
            print(log_entry(ticket, "observation", {
                "operator": args.operator, "stage": args.stage, "note": args.note,
            }))
        elif command == "review":
            if not data["run_id"]:
                raise ValueError("The ticket must reference a completed investigation run.")
            report = run_path(data["run_id"]).with_name("report.md")
            print(log_entry(ticket, "review", {
                "operator": args.operator, "decision": args.decision, "note": args.note,
                "run_id": data["run_id"], "report_sha256": hashlib.sha256(report.read_bytes()).hexdigest(),
            }))
    except (OSError, ValueError, EOFError, KeyError) as error:
        parser.exit(1, f"Response workflow failed: {error}\n")


if __name__ == "__main__":
    main()
