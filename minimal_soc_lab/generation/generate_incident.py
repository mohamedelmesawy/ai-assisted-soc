"""Generate a fixture with the same prompt available for manual use."""

# 1. Imports
import argparse
import asyncio
from datetime import datetime
from ipaddress import IPv4Address, IPv4Network
import json
from pathlib import Path
import re
import sys
from uuid import uuid4

from jsonschema import validate as check_schema

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from connections import ROOT, loopback, setting
from models.llm import call_llm, model_settings


# 2. Format and validation
STRING = {"type": "string", "minLength": 1}
LIST = {"type": "array", "minItems": 1, "items": STRING}
LABELS = {"authentication": "authentication_brute_force", "phishing": "phishing", "malware": "suspected_malware",
          "exfiltration": "suspected_data_exfiltration", "multi_stage": "multi_stage", "benign": "benign"}
TASK = "Assess this alert, corroborate relevant findings, and identify what remains unknown."
TEST_NETS = tuple(map(IPv4Network, ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")))
ANSWER_WORDS = {"authentication": "brute force", "phishing": "phishing", "malware": "malware",
                "exfiltration": "exfiltration", "multi_stage": "multi stage", "benign": "benign"}


def object_schema(fields):
    return {"type": "object", "properties": fields, "required": list(fields), "additionalProperties": False}


SCHEMA = object_schema({
    "case": object_schema(dict(incident_id=STRING, initial_alert=STRING,
                               task={"type": "string", "enum": [TASK]},
                               initial_evidence_ids={**LIST, "maxItems": 1})),
    "evidence": {"type": "array", "minItems": 5, "maxItems": 8, "items": object_schema({
        **dict.fromkeys(("id", "kind", "timestamp", "asset", "source", "message"), STRING),
        "provenance": {"type": "string", "enum": ["synthetic"]},
        "group": {"type": "string", "enum": ["siem", "endpoint", "network", "email", "intel"]},
    })},
    "ground_truth": object_schema({
        "classification": {"type": "string", "enum": list(LABELS.values())},
        **dict.fromkeys(("evidence_ids", "response_recommendations", "recovery_checks", "unsupported_conclusions"), LIST),
    }),
})


def validate(bundle, slug, incident_type):
    check_schema(bundle, SCHEMA)
    scope_ids(bundle, slug)
    case, records, truth = (bundle[key] for key in ("case", "evidence", "ground_truth"))
    ids = {row["id"] for row in records}
    if len(ids) != len(records) or not all(key.startswith(slug + "-") for key in ids):
        raise ValueError("Evidence IDs must be unique and scoped to the case slug.")
    if case["incident_id"] != slug or truth["classification"] != LABELS[incident_type]:
        raise ValueError("Generated case ID or classification does not match the request.")
    if not set(case["initial_evidence_ids"]) <= {row["id"] for row in records if row["group"] == "siem"}:
        raise ValueError("Initial IDs must refer to generated SIEM records.")
    if not set(truth["evidence_ids"]) <= ids or not set(truth["evidence_ids"]) - set(case["initial_evidence_ids"]):
        raise ValueError("Answer key needs real evidence IDs beyond the initial alert.")
    lead = [row for row in records if row["id"] in case["initial_evidence_ids"]]
    lead_text = " ".join([case["initial_alert"], *(row["kind"] + " " + row["message"] for row in lead)])
    words = re.sub(r"[_-]+", " ", lead_text.casefold())
    if re.search(r"\b" + ANSWER_WORDS[incident_type] + r"\b", words):
        raise ValueError("The initial alert reveals its expected classification.")
    for addr in re.findall(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])", json.dumps(records)):
        if not any(IPv4Address(addr) in net for net in TEST_NETS):
            raise ValueError("Use only TEST-NET IPv4 addresses.")
    for row in records:
        if not row["timestamp"].endswith("Z"):
            raise ValueError("Evidence timestamps must be UTC.")
        datetime.fromisoformat(row["timestamp"])


def scope_ids(bundle, slug):
    records = bundle["evidence"]
    ids = {row["id"]: f"{slug}-e{index}" for index, row in enumerate(records, 1)}
    if len(ids) != len(records):
        raise ValueError("Generated evidence contains duplicate IDs.")
    for row in records:
        row["id"] = ids[row["id"]]
    for block, key in (("case", "initial_evidence_ids"), ("ground_truth", "evidence_ids")):
        bundle[block][key] = [ids.get(ref, ref) for ref in bundle[block][key]]


# 3. Generate and save
async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("incident_type", choices=LABELS)
    parser.add_argument("--difficulty", choices=("easy", "medium", "hard"), default="medium")
    parser.add_argument("--model")
    parser.add_argument("--allow-cloud", action="store_true")
    args = parser.parse_args()
    args.settings = json.loads((ROOT / "models/settings.json").read_text(encoding="utf-8"))
    args.settings["output_tokens"] = max(args.settings["output_tokens"], 3200)
    args.model = args.model or setting("MODEL_NAME", args.settings["model"])
    args.ollama_url = loopback(setting("OLLAMA_BASE_URL", args.settings["ollama_url"]))
    slug = f"generated_{uuid4().hex[:8]}"
    prompt = (ROOT / "generation/incident_prompt.md").read_text(encoding="utf-8")
    messages = [{"role": "system", "content": prompt}, {"role": "user", "content": (
        f"Incident type {args.incident_type}; difficulty {args.difficulty}; case slug {slug}."
    )}]
    raw, _, _ = await call_llm(messages, model_settings(args), SCHEMA)
    bundle = json.loads(raw)
    validate(bundle, slug, args.incident_type)
    folder = ROOT / "data" / slug
    folder.mkdir()
    with (ROOT / "evaluation/ground_truth" / (slug + ".json")).open("x", encoding="utf-8") as file:
        json.dump(bundle["ground_truth"], file, indent=2)
    (folder / "evidence.jsonl").write_text("".join(json.dumps(row) + "\n" for row in bundle["evidence"]),
                                           encoding="utf-8")
    (folder / "case.json").write_text(json.dumps(bundle["case"], indent=2) + "\n", encoding="utf-8")
    print(slug)


if __name__ == "__main__":
    asyncio.run(main())
