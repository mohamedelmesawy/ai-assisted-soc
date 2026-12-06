"""Shared settings and read-only evidence collection. ADK setup stays in each experiment."""

# 1. Imports
import argparse
import asyncio
from contextlib import AsyncExitStack, asynccontextmanager
import json
import os
from pathlib import Path
import re
import ssl
import sys
from datetime import UTC, datetime, timedelta
from time import monotonic
from urllib.parse import urlsplit
from uuid import uuid4

import httpx
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamable_http_client

from evidence import ingestion_marker, manual_ingestion
from investigation_trace import describe_error, result_details, sanitize, trace_entry, verify_empty_search


# 2. Configuration and paths
ROOT = Path(__file__).resolve().parent
SERVERS = json.loads((ROOT / "connectors/servers.json").read_text(encoding="utf-8"))
DATASETS = json.loads((ROOT / "datasets/registry.json").read_text(encoding="utf-8"))
REPLAY_ALERTS = "soc-replay-alerts-v1"
REPLAY_EVENTS = "soc-replay-events-v1"
INDEX_ENV = ("SOC_INDEXER_URL", "SOC_INDEXER_CA")
READER_ENV = ("SOC_INDEXER_READER_USER", "SOC_INDEXER_READER_PASSWORD")
WRITER_ENV = ("SOC_INDEXER_WRITER_USER", "SOC_INDEXER_WRITER_PASSWORD")
RECORDED_READER_ENV = ("SOC_RECORDED_READER_USER", "SOC_RECORDED_READER_PASSWORD")
RECORDED_WRITER_ENV = ("SOC_RECORDED_WRITER_USER", "SOC_RECORDED_WRITER_PASSWORD")
ARCHIVE_READER_ENV = ("SOC_ARCHIVE_READER_USER", "SOC_ARCHIVE_READER_PASSWORD")
ARCHIVE_EVENT = r"wazuh-archives-4\.x-\d{4}\.\d{2}\.\d{2}:[A-Za-z0-9_-]{1,128}"


def setting(name, default=None):
    if name in os.environ:
        return os.environ[name]
    path = ROOT / ".env"
    if path.is_file():
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            key, _, value = line.partition("=")
            if key == name:
                return value.strip()
    return default


def loopback(url):
    parsed = urlsplit(url)
    if (parsed.scheme not in {"http", "https"} or parsed.hostname not in {"127.0.0.1", "::1", "localhost"}
            or parsed.username or parsed.password or parsed.query or parsed.fragment):
        raise ValueError("Use a loopback URL without URL credentials.")
    return url.rstrip("/")


# 3. CLI arguments
PROMPT_VERSIONS = ("baseline", "2", "3", "4", "5")
DEFAULT_PROMPT, DEFAULT_SKILLS = "5", "on"


def options():
    model = json.loads((ROOT / "models/settings.json").read_text(encoding="utf-8"))
    cli = argparse.ArgumentParser()
    cli.add_argument("--source", choices=("local", "indexed", "live"), default="local")
    cli.add_argument("--case", help="Fixture case for local mode, defaults to authentication")
    cli.add_argument("--dataset", choices=DATASETS, help="Recorded dataset for indexed mode")
    cli.add_argument("--kev-catalog", type=Path, help="Optional local public CISA catalog for the ADK experiments")
    cli.add_argument("--archives", action="store_true", help="Expose the optional live archive lookup to ADK")
    cli.add_argument("--alert-id", help="Exact indexed or live alert ID")
    cli.add_argument("--archive-event", help="Exact Wazuh archive index:document ID")
    cli.add_argument("--model", default=setting("MODEL_NAME", model["model"]))
    cli.add_argument("--search-mode", choices=("structured", "generic"), default="structured")
    cli.add_argument("--prompt-version", choices=PROMPT_VERSIONS, default=DEFAULT_PROMPT)
    cli.add_argument("--skills", choices=("on", "off"), default=DEFAULT_SKILLS)
    cli.add_argument("--trigger", choices=("manual", "wazuh_alert"), default="manual")
    cli.add_argument("--allow-cloud", action="store_true", help="Authorize sending this investigation to the selected external model")
    cli.add_argument("--isolated-tickets", action="store_true", help="Use this run’s private ticket directory.")
    args = cli.parse_args()
    args.public_dataset = bool(args.dataset and DATASETS[args.dataset].get("cloud_approved_public"))
    if args.source == "local" and args.alert_id:
        cli.error("--alert-id is for indexed and live modes.")
    if args.source != "local" and args.case:
        cli.error("--case is for local mode only.")
    if args.dataset and args.source != "indexed":
        cli.error("--dataset requires --source indexed.")
    if args.search_mode == "generic" and not args.dataset:
        cli.error("--search-mode generic is for the recorded connector. Live MCP retains its native search tools.")
    if args.trigger == "wazuh_alert" and (args.source != "live" or not args.alert_id):
        cli.error("An automatic trigger requires a live Wazuh alert ID.")
    if args.archives and args.source != "live":
        cli.error("--archives requires --source live.")
    if args.archive_event and (args.source != "live" or args.alert_id or args.archives
                               or not re.fullmatch(ARCHIVE_EVENT, args.archive_event)):
        cli.error("Use --source live --archive-event INDEX:ID by itself for an exact archive observation.")
    if args.dataset:
        args.alert_id = args.alert_id or DATASETS[args.dataset]["seed"]
        if not re.fullmatch(r"EVT-\d{6}", args.alert_id):
            cli.error("Use a recorded evidence ID such as EVT-002451.")
    if args.source != "local" and not (args.alert_id or args.archive_event):
        cli.error("--alert-id is required for indexed and live modes.")
    if args.source == "indexed" and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", args.alert_id):
        cli.error("Use an indexed fixture alert ID such as AUTH-SIEM-01.")
    if args.source == "live" and not args.archive_event and not re.fullmatch(r"\d{9,11}\.\d{1,20}", args.alert_id):
        cli.error("Use the numeric Wazuh alert ID printed by the live demo or dashboard.")
    if args.source == "local":
        args.case = args.case or "authentication"
        if not any(path.parent.name == args.case for path in (ROOT / "data").glob("*/case.json")):
            cli.error("Unknown fixture case.")
        if args.allow_cloud and "/" in args.model and not args.model.startswith("ollama_chat/"):
            with (ROOT / "data" / args.case / "evidence.jsonl").open(encoding="utf-8") as fixture:
                if any(json.loads(line).get("provenance") != "synthetic" for line in fixture if line.strip()):
                    cli.error("Cloud fixtures must contain only records explicitly marked synthetic.")
    args.ollama_url = loopback(setting("OLLAMA_BASE_URL", model["ollama_url"]))
    if args.source == "live" and not args.archive_event:
        args.mcp_url = wazuh_url()
    args.settings = model
    return args


# 4. Local and replay MCP connections
def source_scope(args):
    if getattr(args, "archive_event", None):
        return {"siem": ["get_archive_event", "search_archives"], "endpoint": ["get_archive_event"],
                "network": ["search_archives"]}
    scope = SERVERS["recorded" if getattr(args, "dataset", None) else args.source]
    if getattr(args, "search_mode", "structured") == "generic":
        return {**scope, **{role: ["search_query" if tool == "search_events" else tool for tool in scope[role]]
                            for role in ("siem", "endpoint", "network")}}
    return scope


def stdio(args):
    if getattr(args, "archive_event", None):
        return archive_stdio()
    script = ROOT / source_scope(args)["script"]
    if args.source == "local":
        return StdioServerParameters(command=sys.executable, args=[str(script), args.case], cwd=ROOT)
    # Pass only the dedicated reader's settings into the subprocess.
    dataset = getattr(args, "dataset", None)
    credentials = RECORDED_READER_ENV if dataset else READER_ENV
    missing = [key for key in (*INDEX_ENV, *credentials) if key != "SOC_INDEXER_CA" and not setting(key)]
    if missing:
        raise ValueError("Indexed replay unavailable. Set " + ", ".join(missing) + ".")
    env = {key: setting(key) for key in (*INDEX_ENV, *credentials) if setting(key)}
    mode = ["generic"] if getattr(args, "search_mode", "structured") == "generic" else []
    return StdioServerParameters(command=sys.executable, args=[str(script), dataset or args.alert_id, *mode], cwd=ROOT, env=env)


def kev_stdio(path):
    catalog = path.resolve(strict=True)
    if not catalog.is_file() or catalog.stat().st_size > 15_000_000:
        raise ValueError("Supply a local CISA public catalog JSON file under 15 MB.")
    return StdioServerParameters(command=sys.executable,
                                 args=[str(ROOT / "connectors/kev_server.py"), str(catalog)], cwd=ROOT)


def knowledge_stdio(name):
    if name not in {"mitre", "threat_intel"}:
        raise ValueError("Unknown local knowledge source.")
    return StdioServerParameters(command=sys.executable,
                                 args=[str(ROOT / "connectors" / f"{name}_server.py")], cwd=ROOT)


def archive_stdio():
    if any(not setting(key) for key in ARCHIVE_READER_ENV):
        raise ValueError("The dedicated archive reader is unavailable.")
    keys = (*INDEX_ENV, *ARCHIVE_READER_ENV)
    return StdioServerParameters(command=sys.executable, cwd=ROOT, args=[
        str(ROOT / "connectors/event_search_server.py"), "archives",
    ], env={key: setting(key) for key in keys if setting(key)})


# 5. Wazuh MCP authentication
def wazuh_url():
    return loopback(setting("MCP_URL", SERVERS["live"]["url"]))


async def wazuh_headers(args):
    key = setting("MCP_API_KEY")
    if not key:
        raise ValueError("Wazuh MCP API key unavailable. Set MCP_API_KEY.")
    async with httpx.AsyncClient(timeout=10, trust_env=False) as client:
        reply = await client.post(args.mcp_url.rsplit("/", 1)[0] + "/auth/token", json={"api_key": key})
        reply.raise_for_status()
    return {"Authorization": "Bearer " + reply.json()["access_token"]}


# 6. Indexer connection
def indexer_client(credentials):
    required = (INDEX_ENV[0], *credentials)
    if missing := [name for name in required if not setting(name)]:
        raise ValueError("Missing Indexer settings " + ", ".join(missing))
    url, user, password = (setting(key) for key in required)
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
            or parsed.query or parsed.fragment or parsed.path not in {"", "/"}):
        raise ValueError("Use an HTTPS Indexer origin without URL credentials.")
    if user.casefold() in {"admin", "kibanaserver", "wazuh-wui", "socreader"}:
        raise ValueError("Use a dedicated replay identity scoped to the two test indexes.")
    other_readers = {setting(READER_ENV[0]), setting(RECORDED_READER_ENV[0])}
    if credentials in {WRITER_ENV, RECORDED_WRITER_ENV} and user in other_readers:
        raise ValueError("The Indexer writer and reader must be separate identities.")
    if credentials in {RECORDED_READER_ENV, RECORDED_WRITER_ENV}:
        if user in {setting(READER_ENV[0]), setting(WRITER_ENV[0])}:
            raise ValueError("Recorded and synthetic replay must use separate identities.")
        if parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
            raise ValueError("Recorded replay requires a local HTTPS Indexer.")
    if credentials == ARCHIVE_READER_ENV:
        if user != "archive-reader" or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
            raise ValueError("Live archives require the dedicated local archive-reader.")
    ca = setting("SOC_INDEXER_CA")
    tls = ssl.create_default_context(cafile=ROOT / ca if ca else None)
    return httpx.Client(base_url=url, auth=(user, password), verify=tls, timeout=10, trust_env=False)


# 7. MCP sessions
@asynccontextmanager
async def evidence_session(args, headers=None, *, trace=None):
    if args.source == "live" and not getattr(args, "archive_event", None):
        for attempt in (1, 2):
            started = monotonic()
            stage, initialized = "authenticate", False
            try:
                async with AsyncExitStack() as stack:
                    async with asyncio.timeout(12):
                        auth = headers or await wazuh_headers(args)
                        client = await stack.enter_async_context(httpx.AsyncClient(
                            headers=auth, timeout=10, trust_env=False))
                        stage = "transport"
                        read, write, _ = await stack.enter_async_context(
                            streamable_http_client(args.mcp_url, http_client=client))
                        stage = "initialize"
                        session = await stack.enter_async_context(ClientSession(read, write))
                        await session.initialize()
                    initialized = True
                    if trace is not None:
                        trace_entry(trace, "mcp_session", stage=stage, attempt=attempt, status="ok",
                                    seconds=round(monotonic() - started, 3))
                    session.lab_auth_headers = auth
                    yield session
                    return
            except Exception as error:
                if initialized:
                    raise
                cause = error
                while isinstance(cause, BaseExceptionGroup) and len(cause.exceptions) == 1:
                    cause = cause.exceptions[0]
                retry = attempt == 1 and (isinstance(cause, (TimeoutError, httpx.RequestError))
                                          or (isinstance(cause, httpx.HTTPStatusError)
                                              and cause.response.status_code in {408, 429, 502, 503, 504}))
                if trace is not None:
                    trace_entry(trace, "mcp_session", stage=stage, attempt=attempt, status="error",
                                error=describe_error(error), retry=retry, seconds=round(monotonic() - started, 3))
                if not retry:
                    raise ValueError(f"Wazuh MCP {stage} failed. {describe_error(error)}") from error
            await asyncio.sleep(0.5)
        return
    async with stdio_client(stdio(args), errlog=sys.__stderr__) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            yield session


def unpack(result):
    if result.get("isError"):
        message = next((row["text"] for row in result.get("content", []) if row.get("type") == "text"), "")
        raise ValueError(f"MCP read failed. {message}")
    if "structuredContent" in result:
        return result["structuredContent"]
    text = next((row["text"] for row in result.get("content", []) if row.get("type") == "text"), "")
    return json.loads(text if text.lstrip().startswith("{") else text.partition("\n")[2])


async def call(session, name, arguments=None, *, trace=None, phase=None):
    start = monotonic()
    private = getattr(trace, "live", False)
    request = None
    if trace is not None:
        request = trace_entry(trace, "python_mcp_call", phase=phase, agent="python", parent_agent=None,
                              call_id=uuid4().hex[:12], tool=name, arguments=sanitize(arguments or {}, private))
        print(f"[Python MCP Call] {name}", file=sys.stderr)
    try:
        response = await session.call_tool(name, arguments=arguments or {})
        data = unpack(response.model_dump(mode="json", exclude_none=True))
    except Exception as error:
        if trace is not None:
            trace_entry(trace, "python_mcp_result", agent="python", parent_agent=None, tool=name,
                        call_id=request["call_id"], status="error", step=phase, error_type=type(error).__name__,
                        seconds=round(monotonic() - start, 3))
        raise
    if trace is not None:
        details = result_details(data, name)
        if phase == "prefetch" and (ref := verify_empty_search(trace, request, details, data)):
            details["search_ref"] = ref
        trace_entry(trace, "python_mcp_result", agent="python", parent_agent=None, tool=name, step=phase,
                    call_id=request["call_id"], seconds=round(monotonic() - start, 3), **sanitize(details, private))
    return data


# 8. Initial alert retrieval
def mapping_snapshot(collection):
    path = ROOT / ".lab/evidence-schema.json"
    if not path.is_file():
        return {"status": "unavailable", "reason": "Capture the approved standalone mappings with lab/probe_event_search.py --capture-schema."}
    return json.loads(path.read_text(encoding="utf-8")).get(collection, {"status": "unavailable"})


async def discover_search_schema(session, args, initial, trace):
    if args.source == "local":
        schema = await call(session, "describe_evidence", trace=trace, phase="schema_discovery")
        schema["parameters"] = sorted(schema.get("parameters", {}))
    else:
        tools = (await session.list_tools()).tools
        schema = {"parameters": {tool.name: sorted(tool.inputSchema.get("properties", {})) for tool in tools
                                 if tool.name.startswith(("search_", "get_wazuh_alerts", "aggregate_events"))}}
        if args.source == "live":
            schema["mapped_fields"] = mapping_snapshot("archives" if args.archive_event else "alerts")
            schema["archive_fields"] = mapping_snapshot("archives")
            schema["archive_authentication"] = ("username, source_ip and authentication_result are parsed from the SSH sensor. "
                                                "They are not indexed fields. Use search_archives with a UTC start and end.")
            schema["alert_time_filters"] = ("Use get_wazuh_alerts timestamp_start/timestamp_end for a window around the seed. "
                                            "search_security_events time_range looks back from the current time. "
                                            "Both alert searches need compact=false for stable record IDs.")
        else:
            schema["mapped_fields"] = mapping_snapshot(args.dataset or "indexed")
    initial["search_schema"] = schema
    trace_entry(trace, "schema_discovery", status=schema.get("status", schema.get("mapped_fields", {}).get("status", "ok")),
                collections=([schema["collection"]] if "collection" in schema else
                             schema.get("mapped_fields", {}).get("collections", [])),
                read_only=True)


async def initial_alert(session, args, trace=None):
    if event_id := getattr(args, "archive_event", None):
        payload = await call(session, "get_archive_event", {"evidence_id": event_id}, trace=trace, phase="initial")
        if len(payload["records"]) != 1 or payload["records"][0]["id"] != event_id:
            raise ValueError("The exact archive observation was unavailable.")
        return {"case_id": event_id, "task": "Assess this exact archived observation and the limits of its evidence.",
                "alerts": payload["records"], "provenance": "live_wazuh_archive",
                "unavailable": ["Backend application telemetry", "Full network traffic",
                                "Alert correlation is a separate alert-source check."]}
    if dataset := getattr(args, "dataset", None):
        payload = await call(session, "get_event", {"evidence_id": args.alert_id}, trace=trace, phase="initial")
        if not payload["records"]:
            raise ValueError("The recorded evidence ID is unavailable in the selected dataset.")
        spec = DATASETS[dataset]
        task = "Investigate the recorded observation and answer its questions."
        if getattr(args, "prompt_version", "baseline") != "baseline":
            task += " This is a selected seed event. Assess whether the available records identify the exact mechanism."
        return {"case_id": dataset, "task": task,
                "questions": spec["questions"], "time_range": [spec["start"], spec["end"]],
                "alerts": payload["records"], "provenance": spec.get("provenance", "recorded_lab_telemetry")}
    if args.source != "live":
        payload = await call(session, "get_local_alert" if args.source == "local" else "get_indexed_alert",
                             trace=trace, phase="initial")
        if not payload["records"]:
            raise ValueError("No initial alert returned for this source.")
        return {"case_id": payload["case_id"], "task": payload["task"], "alerts": payload["records"]}

    stamp = datetime.fromtimestamp(int(args.alert_id.split(".")[0]), UTC)
    alerts = await live_alerts(session, stamp, seconds=3, trace=trace, phase="initial")
    matches = [row for row in alerts if str(row.get("id")) == args.alert_id]
    if len(matches) != 1:
        raise ValueError(f"Live Wazuh alert {args.alert_id} unavailable in its timestamp window.")
    return {"case_id": args.alert_id, "task": "Investigate this exact Wazuh alert and corroborate any claims.",
            "alerts": matches, "provenance": "live_wazuh_simulated" if manual_ingestion(matches[0]) else "live_wazuh_alert",
            "unavailable": ["Raw packets", "Email content", "Uncollected endpoint or network logs"]}


# 9. Evidence collection
async def live_alerts(session, stamp, *, seconds, agent_id=None, groups=None, trace=None, phase=None):
    query = {
        "limit": 50, "compact": False,
        "timestamp_start": (stamp - timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z"),
        "timestamp_end": (stamp + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z"),
    }
    if agent_id:
        query["agent_id"] = agent_id
    if groups:
        query["rule_groups"] = sorted(groups)
    alerts = (await call(session, "get_wazuh_alerts", query, trace=trace, phase=phase))["data"]["affected_items"]
    return [{**row, "provenance": "live_wazuh_simulated" if manual_ingestion(row) else "live_wazuh"} for row in alerts
            if row.get("provenance") not in {"synthetic", "indexed_synthetic", "recorded_lab_telemetry", "local"}]


async def collect_evidence(session, args, initial, trace=None):
    if getattr(args, "archive_event", None):
        return []
    if getattr(args, "dataset", None):
        target = initial["alerts"][0]
        if not target.get("host") or not target.get("process_guid"):
            initial["unavailable"] = ["Process-correlated prefetch requires a host and process GUID."]
            return []
        filters = {"host": target["host"], "process_guid": target["process_guid"]}
        queries = [
            ("search_events", {"filters": {**filters, "kind": "process_access"}, "limit": 4}),
            ("get_process_tree", filters),
            ("search_network_events", {"filters": filters, "limit": 6}),
            ("search_network_events", {"filters": {**filters, "kind": "dns"}, "limit": 3}),
        ]
        candidates = {}
        for name, query in queries:
            payload = await call(session, name, query, trace=trace, phase="prefetch")
            if reason := payload.get("unavailable"):
                initial.setdefault("unavailable", []).append(reason)
            candidates.update({row["id"]: row for row in payload["records"] if row["id"] != target["id"]})
        return list(candidates.values())
    if args.source == "local":
        return (await call(session, "get_local_evidence", trace=trace, phase="prefetch"))["records"]
    if args.source == "indexed":
        payload = await call(session, "get_indexed_evidence", trace=trace, phase="prefetch")
        if payload.get("unavailable"):
            initial["unavailable"] = [payload["unavailable"]]
        return payload["records"]
    alert = initial["alerts"][0]
    stamp = datetime.fromtimestamp(int(args.alert_id.split(".")[0]), UTC)
    agent = alert.get("agent", {}).get("id")
    if not agent:
        initial["unavailable"].append("Related alerts require an agent ID.")
        return []
    nearby = await live_alerts(session, stamp, seconds=120, agent_id=agent, trace=trace, phase="prefetch")
    groups = set(alert.get("rule", {}).get("groups", [])) - {"local", "syslog", "soc_capstone"}
    if groups:
        specific = await live_alerts(session, stamp, seconds=120, agent_id=agent, groups=groups,
                                     trace=trace, phase="prefetch")
        nearby = list({row["id"]: row for row in [*nearby, *specific]}.values())
    marker = ingestion_marker(alert) if args.prompt_version == "5" and manual_ingestion(alert) else None
    return [row for row in nearby if str(row.get("id")) != args.alert_id
            and (args.prompt_version != "5" or manual_ingestion(row) == manual_ingestion(alert))
            and (not marker or ingestion_marker(row) == marker)]
