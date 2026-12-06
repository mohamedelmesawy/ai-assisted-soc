"""Local call metadata from Python retrieval and ordinary ADK tool callbacks."""

# 1. Imports
from contextvars import ContextVar
from datetime import UTC, datetime
import json
import os
import re
import sys
from time import monotonic
from uuid import uuid4

from evidence import model_tool_result


# 2. Redact before writing argument and result metadata
PRIVATE_KEYS = re.compile(r"pass(word)?|token|secret|api.?key|authorization|credential|cookie", re.I)
TOKEN = re.compile(r"(?i)\b(?:bearer\s+\S+|(?:sk|gh[pousr]|wazuh|vtai)[_-][\w-]{12,}|eyJ[\w.-]{15,})")
SECRET_FIELD = re.compile(r"(?i)^(?:password|passphrase|access_token|refresh_token|token|secret|api[_-]?key|authorization|cookie)$")
SECRET_TEXT = re.compile(r'(?i)(\b(?:password|passphrase|access_token|refresh_token|token|secret|api[_-]?key|authorization|cookie)\b["\']?\s*[:=]\s*)("(?:\\.|[^"\\])*"|[^\s,}\]]+)')
LIVE_PRIVATE = {"query", "request", "host", "username", "executable", "srcip", "dstip", "source_ip", "destination_ip",
                "full_log", "value"}
DELEGATION = ContextVar("soc_delegation", default=None)


def describe_error(error):
    while isinstance(error, BaseExceptionGroup) and len(error.exceptions) == 1:
        error = error.exceptions[0]
    return redact_artifact(f"{type(error).__name__}: {error}")


def redact_artifact(value):
    if isinstance(value, dict):
        return {key: "[redacted]" if SECRET_FIELD.fullmatch(key) else redact_artifact(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_artifact(item) for item in value]
    if isinstance(value, str):
        text = SECRET_TEXT.sub(lambda match: match[1] + ('"[redacted]"' if match[2].startswith('"') else "[redacted]"), value)
        for name in ("OPENAI_API_KEY", "SOVEREIGNEG_API_KEY"):
            if (secret := os.environ.get(name)) and len(secret) >= 12:
                text = text.replace(secret, "[redacted]")
        return TOKEN.sub("[redacted]", text)
    return value


def sanitize(value, live=False, key=""):
    if PRIVATE_KEYS.search(key) or (live and key in LIVE_PRIVATE and not isinstance(value, (dict, list, tuple))):
        return "[redacted]"
    if isinstance(value, dict):
        return {name: sanitize(item, live, name) for name, item in list(value.items())[:40]}
    if isinstance(value, (list, tuple)):
        return [sanitize(item, live, key) for item in value[:40]]
    if isinstance(value, str):
        text = TOKEN.sub("[redacted]", value[:400])
        return re.sub(r"(?i)\b(password|token|api.?key|secret)\s*[:=]\s*\S+", r"\1=[redacted]", text)
    return value if isinstance(value, (bool, float, int)) or value is None else "[unavailable]"


def trace_entry(trace, kind, **metadata):
    event = {"timestamp_utc": datetime.now(UTC).isoformat(), "run_id": getattr(trace, "run_id", None),
             "dataset": getattr(trace, "dataset", None), "source": getattr(trace, "source", None),
             "architecture": getattr(trace, "architecture", None), "model": getattr(trace, "model", None),
             "type": kind, "delegation_id": DELEGATION.get(), **metadata}
    trace.append(event)
    return event


def result_details(data, name):
    body = data.get("data") or {}
    rows = data.get("records", body.get("affected_items", []))
    evidentiary = "records" in data or name in {"get_wazuh_alerts", "search_security_events"}
    ids = [str(row["id"]) for row in rows if isinstance(row, dict) and "id" in row] if evidentiary else []
    status = data.get("status") or ("error" if data.get("error") else "unavailable" if data.get("unavailable")
                                    else "empty" if ("records" in data or "affected_items" in body) and not rows else "ok")
    return {"status": status, "backend_query_available": bool(data.get("backend_queries")),
            "index": data.get("index"), "backend_queries": data.get("backend_queries"),
            "total_matches": data.get("total_matches", body.get("total_affected_items")),
            "returned_record_count": len(rows) if "records" in data or "affected_items" in body else None,
            "evidence_ids": ids, "unavailable": data.get("unavailable")}


def verify_empty_search(trace, request, details, data):
    """Identify a completed zero-match search with a known query scope."""
    tool = request["tool"]
    body = data.get("data") or {}
    if (not (tool.startswith("search_") or tool in {"get_wazuh_alerts", "get_process_tree",
                                                    "get_local_evidence", "get_local_endpoint", "get_local_network",
                                                    "get_indexed_evidence", "get_indexed_endpoint", "get_indexed_network"})
            or tool == "search_techniques" or details["status"] != "empty"
            or details["returned_record_count"] != 0 or details["total_matches"] != 0
            or details["unavailable"] or data.get("error") or data.get("timed_out")
            or body.get("failed_items") or body.get("total_failed_items") or data.get("next_offset") is not None
            or details.get("scope_excluded_count") or not request["arguments"]):
        return None
    return f"S{len(trace) + 1}"


def empty_searches(trace):
    requests = {row.get("call_id"): row for row in trace
                if row["type"] in {"mcp_call", "nested_mcp_call", "python_mcp_call"}}
    return {row["search_ref"]: {"tool": row["tool"], "scope": requests[row["call_id"]]["arguments"],
                                "source": row.get("source"), "dataset": row.get("dataset"),
                                "status": "empty", "total_matches": 0}
            for row in trace if row["type"] in {"mcp_result", "python_mcp_result"} and row.get("search_ref")
            and row["status"] == "empty" and row["returned_record_count"] == row["total_matches"] == 0
            and row.get("call_id") in requests}


# 3. Guard repeated queries and bound native agent execution
class InvestigationLimit(RuntimeError):
    pass


class InvestigationTrace(list):
    def __init__(self, args, architecture=None):
        super().__init__()
        self.run_id = uuid4().hex[:12]
        self.dataset = getattr(args, "dataset", None)
        self.source = args.source
        self.model = getattr(args, "model", None)
        self.architecture = architecture
        self.live = args.source == "live"
        self.live_scope = None
        self.live_marker = None
        self.tool_evidence = []
        self.observations = {}
        self.specialist_outputs = {}
        self.finish_supervisor = False
        self.model_config = None
        self.skills = {}
        self.trigger = getattr(args, "trigger", "manual")
        self.prompt_version = getattr(args, "prompt_version", "baseline")
        trace_entry(self, "run_started", trigger=self.trigger, prompt_version=self.prompt_version,
                    search_mode=getattr(args, "search_mode", "structured"), skills_mode=getattr(args, "skills", "off"))

    def model_limit(self, agent, limit, parent=None):
        count = 0

        def before_model(callback_context, llm_request):
            nonlocal count
            if count == 0:
                declarations = [item.name for tool in llm_request.config.tools or []
                                for item in tool.function_declarations or []]
                trace_entry(self, "agent_initialized", agent=agent, parent_agent=parent)
                trace_entry(self, "tools_exposed", agent=agent, parent_agent=parent, tools=declarations)
            count += 1
            if count > limit:
                trace_entry(self, "execution_budget", agent=agent, parent_agent=parent, reason="model_call_limit",
                            limit=limit, completed_requests=count-1)
                raise InvestigationLimit(f"{agent} reached its {limit}-request model budget.")
            if agent == "supervisor" and self.finish_supervisor:
                llm_request.config.tools = []
                llm_request.config.tool_config = None
                llm_request.append_instructions([
                    "Exact delegation requests have repeated. Finish your investigation notes from the evidence already collected. "
                    "State any objectives the specialists could not resolve and preserve the VERDICT format."
                ])
                trace_entry(self, "supervisor_finalization", agent=agent, reason="repeated_cached_delegation")
            history = [{"tool": part.function_response.name, "call_id": part.function_response.id}
                       for content in (getattr(llm_request, "contents", None) or []) for part in (content.parts or [])
                       if part.function_response]
            trace_entry(self, "model_call_started", agent=agent, parent_agent=parent, tool_history=history)

        return before_model

    def model_hooks(self, agent, limit, parent=None):
        def after_model(callback_context, llm_response):
            usage = llm_response.usage_metadata
            trace_entry(self, "model_call_finished", agent=agent, parent_agent=parent,
                        usage=usage.model_dump(exclude_none=True) if usage else None)

        return {"before_model_callback": self.model_limit(agent, limit, parent), "after_model_callback": after_model}

    def callbacks(self, agent, *, parent=None, delegates=False):
        from connections import unpack

        pending, active, completed, duplicates, retried, specialist_cache = {}, set(), {}, {}, set(), {}
        kind = "delegation" if delegates else "nested_mcp_call" if parent else "mcp_call"

        def before(tool, args, tool_context):
            key = getattr(tool_context, "function_call_id", None)
            arguments = sanitize(args, self.live)
            signature = (tool.name, json.dumps(args, sort_keys=True, separators=(",", ":"), default=str))
            previous = "pending" if signature in active else completed.get(signature)
            count = duplicates.get(signature, 0)
            if previous and (previous != "error" or signature in retried):
                stop = count >= 1 and not delegates
                trace_entry(self, "duplicate_query", agent=agent, parent_agent=parent, tool=tool.name, call_id=key,
                            arguments=arguments, prior_status=previous, termination=stop,
                            reused_call_id=specialist_cache[signature][0] if signature in specialist_cache else None)
                if delegates and signature in specialist_cache:
                    previous_id, previous_result = specialist_cache[signature]
                    duplicates[signature] = count + 1
                    if count >= 1:
                        self.finish_supervisor = True
                    return {"status": "cached_delegation", "previous_call_id": previous_id,
                            "previous_result": previous_result,
                            "message": "Reuse this result or ask a different scoped question if needed. You can finalize now."}
                if stop:
                    trace_entry(self, "execution_budget", agent=agent, parent_agent=parent, reason="duplicate_query")
                    raise InvestigationLimit(f"{agent} repeated a completed query after a duplicate response.")
                duplicates[signature] = count + 1
                return {"status": "duplicate_query", "message": "This exact request was already submitted. "
                        "Use the previous result, make a distinct request if evidence is still needed, or finish."}
            if previous == "error":
                retried.add(signature)
            active.add(signature)
            pending[key] = (monotonic(), signature, len(self), trace_entry(
                self, kind, agent=agent, parent_agent=parent, tool=tool.name, call_id=key,
                **({"delegation_id": key} if delegates else {}),
                argument_names=sorted(args), arguments=arguments,
            ))
            print(f"[{agent}] {kind} {tool.name} {json.dumps(arguments)}", file=sys.stderr)

        def after(tool, args, tool_context, tool_response):
            key = getattr(tool_context, "function_call_id", None)
            entry = pending.pop(key, None)
            if entry is None:
                return
            start, signature, trace_start, request = entry
            active.discard(signature)
            elapsed = round(monotonic() - start, 3)
            details = {"status": "ok", "evidence_ids": []}
            compact = None
            if not delegates:
                try:
                    data = unpack(tool_response) if "content" in tool_response or "structuredContent" in tool_response else tool_response
                    knowledge = tool.name in {"lookup_indicator", "get_technique", "search_techniques", "lookup_kev"}
                    delivered = data
                    omitted = 0
                    if self.prompt_version == "5" and not knowledge:
                        delivered, omitted = model_tool_result(data, self.live_scope, self.live_marker)
                        if delivered is not data:
                            compact = delivered
                    details = result_details(delivered, tool.name)
                    if omitted:
                        details["scope_excluded_count"] = omitted
                    if details["evidence_ids"]:
                        self.observations[key] = delivered.get("records", (delivered.get("data") or {}).get("affected_items", []))
                    if knowledge:
                        details["knowledge_provenance"] = data.get("provenance")
                        details["knowledge_version"] = data.get("dataset_version") or data.get("catalog_version")
                        details["technique_ids"] = [item["technique_id"] for item in
                                                    (data.get("records") or ([data["technique"]] if data.get("technique") else []))]
                        if tool.name == "lookup_indicator":
                            details["reputation"] = data.get("reputation")
                    if details["returned_record_count"] is not None or data.get("backend_queries") or knowledge:
                        self.tool_evidence.append({"agent": agent, "tool": tool.name, "call_id": key, "result": data})
                    if data.get("backend_queries") and "records" in data:
                        compact = {k: v for k, v in delivered.items() if k != "backend_queries"}
                        body = data["backend_queries"][0].get("body", {})
                        if "next_offset" not in compact:
                            next_offset = body.get("from", 0) + len(data["records"])
                            if 0 < next_offset <= 150 and next_offset < data.get("total_matches", 0):
                                compact["next_offset"] = next_offset
                        details["pagination"] = {"offset": body.get("from"), "limit": body.get("size"),
                                                 "next_offset": compact.get("next_offset")}
                        details["model_result_bytes"] = len(json.dumps(compact).encode("utf-8"))
                    if ref := verify_empty_search(self, request, details, data):
                        details["search_ref"] = ref
                        compact = {**(compact if compact is not None else delivered), "search_ref": ref}
                except (AttributeError, KeyError, TypeError, ValueError) as error:
                    details = {"status": "error", "error_type": type(error).__name__, "evidence_ids": [],
                               "error": sanitize(str(error), self.live, "request" if self.live else "")}
            elif isinstance(tool_response, dict) and tool_response.get("status") == "incomplete":
                details = {"status": "incomplete", "reason": tool_response["reason"],
                           "evidence_ids": tool_response.get("evidence_ids", [])}
            else:
                details["evidence_ids"] = sorted({ref for entry in self[trace_start:] if entry["type"] == "mcp_result"
                                                  and entry["agent"] == tool.name and entry.get("delegation_id") == key
                                                  for ref in entry["evidence_ids"]})
                if not self.live:
                    value = tool_response.get("result", tool_response) if isinstance(tool_response, dict) else tool_response
                    details["response_excerpt"] = str(value)[:400]
            if completed.get(signature) == "error" and details["status"] == "ok":
                duplicates.pop(signature, None)
            completed[signature] = details["status"]
            if delegates:
                specialist_cache[signature] = (key, tool_response)
                self.specialist_outputs[key] = tool_response
            request["status"] = details["status"]
            trace_entry(self, "specialist_result" if delegates else "mcp_result", call_id=key, agent=agent,
                        parent_agent=parent, tool=tool.name, seconds=elapsed,
                        **({"delegation_id": key} if delegates else {}), **sanitize(details, self.live))
            print(f"[{agent}] {tool.name} {details['status']} {elapsed}s IDs={','.join(details['evidence_ids'])}",
                  file=sys.stderr)
            return compact

        return {"before_tool_callback": before, "after_tool_callback": after}


# 4. Identify observable evidence dependencies after execution
CORRELATION_FIELDS = {"id", "evidence_id", "host", "hostname", "username", "process_id", "process_guid",
                      "parent_process_guid", "executable", "target_executable", "file_hash", "source_ip",
                      "destination_ip", "destination_port", "query_name", "domain", "correlation_id", "marker"}
CORRELATION_ALIASES = {"evidence_id": "id", "hostname": "host", "parent_process_guid": "process_guid",
                       "target_executable": "executable", "query_name": "domain"}


def correlation_values(value, field=""):
    if isinstance(value, dict):
        for key, item in value.items():
            yield from correlation_values(item, key)
    elif isinstance(value, list):
        for item in value:
            yield from correlation_values(item, field)
    elif field in CORRELATION_FIELDS and isinstance(value, (str, int)) and value not in ("[redacted]", "[unavailable]", ""):
        yield CORRELATION_ALIASES.get(field, field), str(value).casefold()


def annotate_queries(trace, initial):
    seed = {value for row in (initial or {}).get("alerts", []) for value in correlation_values(row)}
    seed_text = json.dumps(initial or {}, ensure_ascii=False).casefold()
    calls = {event.get("call_id"): event.get("arguments", {}) for event in trace
             if event["type"] in {"mcp_call", "nested_mcp_call"} and event.get("call_id")}
    seen, errors = {}, {}
    for event in trace:
        if event["type"] == "mcp_result":
            actor = (event.get("agent"), event.get("delegation_id"))
            errors[(actor, event.get("tool"))] = event.get("call_id") if event.get("status") == "error" else None
            observed = seen.setdefault(actor, {})
            for row in getattr(trace, "observations", {}).get(event.get("call_id"), []):
                for value in correlation_values(row):
                    if row.get("id") and value not in seed and not (len(value[1]) >= 5 and value[1] in seed_text):
                        observed.setdefault(value, (event.get("call_id"), str(row["id"])))
        elif event["type"] in {"mcp_call", "nested_mcp_call"}:
            actor = (event.get("agent"), event.get("delegation_id"))
            observed = seen.get(actor, {})
            args = event.get("arguments", {})
            values = set(correlation_values(args))
            if event.get("tool") == "search_query" and args.get("query"):
                from connectors.event_search_server import query_filters
                try:
                    for option in query_filters(args["query"]):
                        values.update(correlation_values(option.model_dump(exclude_none=True)))
                except ValueError:
                    pass
            links = [{"from_call_id": observed[key][0], "evidence_id": observed[key][1], "field": key[0], "value": key[1]}
                     for key in sorted(values & observed.keys())]
            pagination = args.get("offset", 0) if isinstance(args.get("offset"), int) else 0
            correction = errors.get((actor, event.get("tool")))
            after_error = "retry_after_error" if calls.get(correction) == args else "corrected_after_error"
            event.update(query_basis="pagination" if pagination else "retrieved_value" if links else
                         after_error if correction else
                         "initial_input" if values & seed else "unobserved", evidence_dependencies=links)
            if correction:
                event["previous_error_call_id"] = correction
        elif event["type"] == "duplicate_query":
            event["query_basis"] = "repeated"
