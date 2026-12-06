"""Select and compact corroborating Wazuh records for model input."""

# 1. Imports
import json
import re
from datetime import datetime, timedelta

GENERIC_GROUPS = {"local", "syslog", "soc_capstone", "audit", "windows", "linux"}
SIGNAL_FIELDS = {"srcip", "dstip", "srcuser", "dstuser", "user", "session", "session_id",
                 "process_guid", "file_hash", "sha256", "correlation_id"}
EVALUATION_FIELDS = {"provenance", "dataset", "case_id", "task", "initial_evidence_ids", "exact_lookup_ids",
                     "ground_truth", "expected_classification", "expected_answers"}
INGESTION_LOG = "/var/log/soc-lab/auth.log"
INGESTION_RULES = {"100101", "100102", "100103", "100104"}


def manual_ingestion(row):
    rule = row.get("rule", {})
    return (row.get("provenance") == "live_wazuh_simulated" or row.get("location") == INGESTION_LOG or
            (str(rule.get("id")) in INGESTION_RULES and "soc_capstone" in rule.get("groups", [])))


def ingestion_marker(row):
    value = (row.get("data") or {}).get("correlation_id")
    if value:
        return str(value)
    match = re.search(r"\bmarker=([A-Za-z0-9_-]{8,64})\b", row.get("full_log") or "")
    return match[1] if match else None


def investigator_record(row):
    """Withhold experimental metadata. Only mask labels on the known lab ingestion sensor."""
    result = {key: value for key, value in row.items() if key not in EVALUATION_FIELDS}
    if row.get("provenance") in {"synthetic", "indexed_synthetic"} and isinstance(result.get("source"), str):
        result["source"] = re.sub(r"\b(?:simulated\s+|fixtures?\b)", "", result["source"], flags=re.I).strip()
    if not manual_ingestion(row):
        return result
    if "rule" in result:
        result["rule"] = {**result["rule"]}
        if "description" in result["rule"]:
            description = re.sub(r"\bsimulated\s+|\s+in the SOC lab\b", "", result["rule"]["description"], flags=re.I)
            result["rule"]["description"] = description.strip()
        if "groups" in result["rule"]:
            result["rule"]["groups"] = ["network" if group == "network_simulation" else group
                                        for group in result["rule"]["groups"] if group != "soc_capstone"]
    if isinstance(result.get("data"), dict) and "soc_lab_event" in result["data"]:
        result["data"] = {("event_kind" if key == "soc_lab_event" else key): value
                          for key, value in result["data"].items()}
    if (result.get("decoder") or {}).get("name") == "soc-lab-auth":
        result.pop("decoder")
    if result.get("location") == INGESTION_LOG or result.get("source") == INGESTION_LOG:
        result.pop("location", None)
        result.pop("source", None)
        result["sensor"] = "authentication log"
    if (result.get("predecoder") or {}).get("program_name") == "soc-capstone":
        result["predecoder"] = {key: value for key, value in result["predecoder"].items() if key != "program_name"}
    for field in ("full_log", "previous_output", "log_excerpt"):
        if isinstance(result.get(field), str):
            text = re.sub(r"\s+simulated=true\b", "", result[field])
            result[field] = text.replace("soc-capstone: SOC-LAB-AUTH-", "authentication monitor: ")
    return result


def model_input(args, initial, records=None):
    if getattr(args, "prompt_version", None) != "5":
        return {"source": args.source, **initial, **({"evidence": records} if records is not None else {})}
    model = {"task": "Assess the selected observation, its supporting evidence, and the need for follow-up.",
             "initial_evidence_id": initial["alerts"][0]["id"],
             "alerts": [investigator_record(row) for row in initial["alerts"]]}
    model.update({key: initial[key] for key in ("time_range", "unavailable", "search_schema") if key in initial})
    if "questions" in initial:
        model["questions"] = [{"question_id": identifier, "question": question}
                              for identifier, question in initial["questions"].items()]
    if records is not None:
        model["evidence"] = [investigator_record(row) for row in records]
    return model


def model_tool_result(data, live_scope, live_marker=None):
    """Return the evidence view for ADK and the number of out-of-scope live rows."""
    holder = data if isinstance(data.get("records"), list) else data.get("data") or {}
    field = "records" if holder is data else "affected_items"
    rows = holder.get(field)
    if not isinstance(rows, list):
        return data, 0
    kept = [row for row in rows if (not live_scope or manual_ingestion(row) == (live_scope == "ingestion"))
            and (not live_marker or ingestion_marker(row) == live_marker)]
    clean = [investigator_record(row) for row in kept]
    omitted = len(rows) - len(kept)
    projected = {**holder, field: clean}
    if omitted:
        projected["scope_excluded_count"] = omitted
        if holder is data and not clean and projected.get("status") == "ok":
            projected["status"] = "empty"
    if holder is data:
        return {key: value for key, value in projected.items() if key not in EVALUATION_FIELDS}, omitted
    return {**data, "data": projected}, omitted


def http_authentication_gap(report, initial, observed):
    """A status code cannot substitute for account-correlated authentication evidence."""
    if not initial or report.get("classification") != "authentication_brute_force":
        return None
    seed = initial["alerts"][0]
    if "http_status" not in seed and not re.search(r'"\s+[1-5]\d\d\s+\d+', seed.get("full_log", "")):
        return None
    cited = {ref for section in ("findings", "timeline") for row in report[section] for ref in row["evidence_ids"]}
    attempts = {}
    for row in observed:
        agent = row.get("agent") or {}
        identity = (row.get("host") or agent.get("id"), row.get("username"), row.get("source_ip"))
        if str(row.get("id")) not in cited or not all(identity) or row.get("authentication_result") != "rejected":
            continue
        if row.get("protocol") != "http" and not row.get("http_path"):
            continue
        try:
            stamp = datetime.fromisoformat(row.get("@timestamp") or row.get("timestamp"))
        except (ValueError, TypeError):
            continue
        if stamp.tzinfo:
            attempts.setdefault(identity, set()).add(stamp)
    for stamps in attempts.values():
        ordered = sorted(stamps)
        if any(b - a <= timedelta(minutes=5) for a, b in zip(ordered, ordered[1:])):
            return None
    return "The cited HTTP records do not establish distinct rejected authentications tied to an account, host and source."


# 2. Stable signals and compact records
def signals(row):
    data = row.get("data", {})
    pairs = {(key, str(data[key]).casefold()) for key in SIGNAL_FIELDS if data.get(key)}
    pairs.update((key.casefold(), value.casefold()) for key, value in re.findall(
        r"\b(marker|correlation_id|session_id)=([A-Za-z0-9._:-]{4,80})\b", row.get("full_log", "")
    ))
    return pairs


def compact(row):
    rule = row.get("rule", {})
    data = row.get("data", {})
    sca = data.get("sca", {}).get("check", {})
    result = {
        "id": row["id"], "provenance": row.get("provenance", "live_wazuh"),
        "timestamp": row.get("timestamp", row.get("@timestamp")), "source": row.get("location"),
        "agent": row.get("agent", {}).get("name"),
        "rule": {key: rule[key] for key in ("id", "description", "groups", "level") if key in rule},
        "security_fields": {key: data[key] for key in SIGNAL_FIELDS if key in data},
        "sca_check": {key: sca[key] for key in ("id", "title", "result") if key in sca},
        "log_excerpt": (row.get("full_log") or "")[:700],
    }
    if manual_ingestion(row) and row.get("previous_output"):
        result["previous_output"] = row["previous_output"][:1600]
    return result


# 3. Rank contextual records and reserve the target
def select_live(initial, retrieved, context_tokens):
    target = initial["alerts"][0]
    rule = target.get("rule", {})
    groups = set(rule.get("groups", [])) - GENERIC_GROUPS
    target_signals = signals(target)
    target_time = datetime.fromisoformat(target["timestamp"].replace("Z", "+00:00"))
    candidates = []
    for row in retrieved:
        if not row.get("id") or row["id"] == target["id"]:
            continue
        common = groups & set(row.get("rule", {}).get("groups", []))
        shared = target_signals & signals(row)
        same_rule = bool(rule.get("id")) and rule["id"] == row.get("rule", {}).get("id")
        same_source = bool(target.get("location")) and target.get("location") == row.get("location")
        if not (common or shared or same_rule):
            continue
        timestamp = row.get("timestamp") or row.get("@timestamp")
        stamp = datetime.fromisoformat(timestamp.replace("Z", "+00:00")) if timestamp else None
        score = 10 * len(shared) + 4 * len(common) + 3 * same_rule + same_source
        seconds = abs((target_time - stamp).total_seconds()) if stamp else float("inf")
        candidates.append((-score, seconds, row["id"], compact(row)))
    selected = []
    target = compact(target)
    budget = max(0, min(12000, (context_tokens - 2600) * 2) - len(json.dumps(target).encode("utf-8")))
    for _, _, _, row in sorted(candidates, key=lambda record: record[:3]):
        size = len(json.dumps(row).encode("utf-8"))
        if size <= budget and len(selected) < 12:
            selected.append(row)
            budget -= size
    initial = {**initial, "alerts": [target]}
    if not selected:
        initial["unavailable"] = [*initial.get("unavailable", []), "No correlated contextual alert was retained."]
    return initial, selected
