"""Call the recorded or GenSecAI search tools independently of an LLM."""

# 1. Imports
import argparse
import asyncio
import json
from pathlib import Path
import sys
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mcp import ClientSession
from mcp.client.stdio import stdio_client

from connections import DATASETS, REPLAY_ALERTS, REPLAY_EVENTS, ROOT, archive_stdio, call, evidence_session, wazuh_url
from connectors.event_search_server import ARCHIVES, ARCHIVE_FIELDS, PUBLIC_FIELDS
from infrastructure.bootstrap import lab_request, settings
from investigation_trace import InvestigationTrace, sanitize
from soar.response import replace_json


def capture_schema():
    """Capture only the mapped fields needed by the standalone investigation tools."""
    operator = "admin:" + settings()["INDEXER_ADMIN_PASSWORD"]
    alert_fields = ("id", "timestamp", "@timestamp", "agent.id", "agent.name", "rule.id", "rule.level",
                    "rule.groups", "location", "full_log", "data.srcip", "data.srcuser", "data.dstuser", "data.user")
    targets = {"alerts": (["wazuh-alerts-*"], alert_fields), "archives": ([ARCHIVES], ARCHIVE_FIELDS),
               "indexed": ([REPLAY_ALERTS, REPLAY_EVENTS], (*PUBLIC_FIELDS, "case_id", "group", "asset", "message",
                                                            "authentication_result", "correlation_id"))}
    targets.update({name: ([spec["index"]], PUBLIC_FIELDS) for name, spec in DATASETS.items()})
    catalog = {}
    for name, (indices, fields) in targets.items():
        scope = "/" + ",".join(indices)
        route = scope + "/_field_caps?" + urlencode({"fields": ",".join(fields)})
        try:
            raw = lab_request(route, basic=operator, indexer=True)
            mapped = {key: sorted(value) for key, value in raw["fields"].items() if key in fields}
            row = {"status": "ok", "collections": indices, "fields": mapped,
                   "unmapped_fields": sorted(set(fields) - mapped.keys())}
            if name in DATASETS and mapped:
                body = {"size": 0, "aggs": {"present": {"filters": {"filters": {
                    field: {"exists": {"field": field}} for field in mapped}}}}}
                found = lab_request(scope + "/_search", method="POST", basic=operator, indexer=True, body=body)
                row["unpopulated_fields"] = sorted(field for field, value in found["aggregations"]["present"]["buckets"].items()
                                                    if not value["doc_count"])
            catalog[name] = row
        except ValueError as error:
            catalog[name] = {"status": "unavailable", "collections": indices, "reason": str(error)}
    path = ROOT / ".lab/evidence-schema.json"
    replace_json(path, catalog)
    replace_json(ROOT / "outputs/runtime/mapping-catalog.json", catalog)
    print(path)
    return int(any(row["status"] != "ok" for row in catalog.values()))


# 2. Representative valid and invalid arguments
async def run(args):
    trace = InvestigationTrace(args)
    outcomes, schemas = [], {}
    try:
        async with asyncio.timeout(45), evidence_session(args) as session:
            schemas = {tool.name: tool.inputSchema for tool in (await session.list_tools()).tools}
            if args.source == "live":
                checks = [
                    ("get_wazuh_alerts", {"limit": 3, "compact": False}, True),
                    ("search_security_events", {"query": "SOC-LAB-AUTH-PIPELINE", "time_range": "30d",
                                                "limit": 3, "compact": False}, True),
                    ("get_wazuh_alerts", {"limit": -1}, False),
                    ("search_security_events", {"query": "SOC-LAB-AUTH-PIPELINE", "time_range": "200d"}, False),
                ]
            else:
                identifier = DATASETS[args.dataset]["seed"]
                anchor = await call(session, "get_event", {"evidence_id": identifier}, trace=trace, phase="probe")
                seed = anchor["records"][0]
                identity = {"host": seed["host"], "process_guid": seed["process_guid"]}
                checks = [
                    ("get_event", {"evidence_id": identifier}, True),
                    ("search_events", {"filters": {**identity, "kind": "process_access"}, "limit": 3}, True),
                    ("get_process_tree", identity, True),
                    ("search_network_events", {"filters": identity, "limit": 5}, True),
                    ("aggregate_events", {"group_by": "channel"}, True),
                    ("get_event", {"evidence_id": "*"}, False),
                    ("search_events", {"filters": {"process_id": seed["process_id"]}}, False),
                    ("search_events", {"filters": {"start": "2026-01-01T00:00:00Z"}}, False),
                    ("search_network_events", {"filters": identity, "limit": 1000}, False),
                    ("aggregate_events", {"group_by": "raw"}, False),
                ]
            for name, arguments, expected in checks:
                failure = None
                try:
                    await call(session, name, arguments, trace=trace, phase="probe")
                    accepted = True
                except (ValueError, KeyError, TypeError) as error:
                    failure = sanitize(str(error), args.source == "live", "request" if args.source == "live" else "")
                    accepted = False
                outcomes.append({"name": name, "expected_acceptance": expected, "accepted": accepted, "error": failure})
    except Exception as error:
        outcomes.append({"name": "connection", "expected_acceptance": True, "accepted": False,
                         "error": type(error).__name__})
    payload = {"source": args.source, "dataset": args.dataset, "schemas": schemas, "checks": outcomes, "trace": trace}
    path = ROOT / "outputs" / args.source / f"event-probe-{trace.run_id}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    for result in outcomes:
        print(result["name"], "pass" if result["expected_acceptance"] == result["accepted"] else "fail")
    print(path)
    return int(any(row["expected_acceptance"] != row["accepted"] for row in outcomes))


# 3. Check a harmless archive marker and the independent alert search
async def check_archive(args):
    trace = InvestigationTrace(args)
    result = {"archive_records": None, "matching_alerts": None, "error": None}
    try:
        async with asyncio.timeout(30), stdio_client(archive_stdio()) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                archived = await call(session, "search_archives", {"marker": args.marker, "start": args.start,
                                      "end": args.end}, trace=trace, phase="probe")
                result["archive_records"] = archived["total_matches"]
        async with asyncio.timeout(15), evidence_session(args) as session:
            alerts = await call(session, "search_security_events", {"query": '"' + args.marker + '"', "limit": 10,
                                "time_range": "24h", "compact": False}, trace=trace, phase="probe")
            result["matching_alerts"] = alerts["data"]["total_affected_items"]
    except Exception as error:
        result["error"] = type(error).__name__
    path = ROOT / "outputs" / "live" / f"archive-probe-{trace.run_id}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({**result, "trace": trace}, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result))
    print(path)
    return int(not (result["archive_records"] and result["matching_alerts"] == 0))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--live", action="store_true")
    cli.add_argument("--capture-schema", action="store_true", help="Snapshot the allowed standalone Indexer field types")
    cli.add_argument("--dataset", choices=DATASETS, default="case_001")
    cli.add_argument("--marker", help="Check the live archive and alert search for this known marker")
    cli.add_argument("--start", help="Archive check interval start")
    cli.add_argument("--end", help="Archive check interval end")
    args = cli.parse_args()
    if args.capture_schema:
        sys.exit(capture_schema())
    args.source = "live" if args.live else "indexed"
    if args.live:
        args.dataset, args.mcp_url = None, wazuh_url()
    if args.marker and not (args.live and args.start and args.end):
        cli.error("--marker requires --live, --start and --end.")
    sys.exit(asyncio.run(check_archive(args) if args.marker else run(args)))
