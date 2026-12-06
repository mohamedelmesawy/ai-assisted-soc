"""Compare independent experiment scripts with the same source and model."""

# 1. Imports
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from uuid import uuid4


# 2. Experiment entry points
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from connections import DEFAULT_PROMPT, DEFAULT_SKILLS, PROMPT_VERSIONS
from report import reference_issues

SCRIPTS = {"direct": "01_direct_llm.py", "single": "02_single_adk.py", "multi": "03_multi_adk.py"}


# 3. Score question answers and observed citations independently
def question_scores(answers, expected, verified, *, report=None, searches=None):
    submitted = {row["question_id"]: row for row in answers}
    scores = {}
    for question, key in expected.items():
        row = submitted.get(question, {"text": "", "evidence_ids": []})
        text = row["text"].casefold()
        matched = all(any(part.casefold() in text for part in group) for group in key["terms"])
        cited = set(row["evidence_ids"])
        supported = bool(cited & verified & set(key["evidence_ids"])) and cited <= verified
        if report is not None:
            support_valid = not reference_issues({"answers": [row]}, ("answers",), searches or {}, True)
            supported = support_valid and (supported or row.get("support_type") == "limitation" or bool(row.get("search_refs")))
        scores[question] = {"facts_match": matched, "support_verified": supported}
    return scores


def execution_metrics(events, run):
    calls = {"python": "python_mcp_call", "single_agent": "mcp_call", "nested": "nested_mcp_call",
             "delegation": "delegation", "specialist_results": "specialist_result", "duplicates": "duplicate_query"}
    observed = {key: sum(event["type"] == name for event in events) for key, name in calls.items()}
    observed["adaptive_queries"] = sum(event.get("query_basis") == "retrieved_value" for event in events)
    observed["pagination"] = sum(event.get("query_basis") == "pagination" for event in events)
    observed["corrected_queries"] = sum(event.get("query_basis") == "corrected_after_error" for event in events)
    observed["query_retries"] = sum(event.get("query_basis") == "retry_after_error" for event in events)
    observed["failed_searches"] = sum(event["type"] in {"mcp_result", "python_mcp_result"}
                                      and event.get("status") == "error" for event in events)
    observed["mitre_valid_ids"] = sum(row.get("id_valid") is True for row in run.get("attack_mapping_validation", []))
    observed["mitre_evaluated"] = sum(row.get("id_valid") is not None for row in run.get("attack_mapping_validation", []))
    observed["mitre_evidence_support"] = None
    observed["unsupported_claims"] = None
    return observed


# 4. Run experiments and score available answers
def main():
    registry = json.loads((ROOT / "datasets/registry.json").read_text(encoding="utf-8"))
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--source", choices=("local", "indexed", "live"), default="local")
    cli.add_argument("--case", help="Fixture case for local mode, defaults to authentication")
    cli.add_argument("--dataset", choices=registry)
    cli.add_argument("--alert-id", help="Exact indexed or live alert ID")
    cli.add_argument("--model")
    cli.add_argument("--skills", choices=("on", "off"), default=DEFAULT_SKILLS)
    cli.add_argument("--prompt-version", choices=PROMPT_VERSIONS, default=DEFAULT_PROMPT)
    cli.add_argument("--search-mode", choices=("structured", "generic"), default="structured")
    cli.add_argument("--allow-cloud", action="store_true")
    cli.add_argument("--architecture", action="append", choices=SCRIPTS)
    args = cli.parse_args()
    if args.dataset and args.source != "indexed":
        cli.error("--dataset requires --source indexed.")
    if args.source != "local" and (args.case or not (args.alert_id or args.dataset)):
        cli.error("Use --alert-id instead of --case for indexed and live modes.")
    if args.source == "local" and args.alert_id:
        cli.error("--alert-id is for indexed and live modes.")
    case = args.case or "authentication"
    options = ["--source", args.source, "--skills", args.skills, "--prompt-version", args.prompt_version,
               "--search-mode", args.search_mode, "--isolated-tickets"]
    if args.source == "local":
        options += ["--case", case]
    if args.alert_id:
        options += ["--alert-id", args.alert_id]
    if args.dataset:
        options += ["--dataset", args.dataset]
    if args.model:
        options += ["--model", args.model]
    if args.allow_cloud:
        options += ["--allow-cloud"]

    keys = ROOT / "evaluation" / "ground_truth"
    known_cases = {json.loads(path.read_text(encoding="utf-8"))["incident_id"]: path.parent.name
                   for path in (ROOT / "data").glob("*/case.json")}
    rows = []
    for architecture in args.architecture or SCRIPTS:
        script = ROOT / "experiments" / SCRIPTS[architecture]
        run = subprocess.run([sys.executable, str(script), *options], stdout=subprocess.PIPE,
                             text=True, encoding="utf-8", env={**os.environ, "PYTHONIOENCODING": "utf-8"})
        output = Path(run.stdout.strip().splitlines()[-1]) if run.stdout.strip() else None
        if not output or not (output / "run.json").is_file():
            rows.append({"architecture": architecture, "status": "no_artifact", "exit_code": run.returncode})
            continue
        row = json.loads((output / "run.json").read_text(encoding="utf-8"))
        report = row.pop("report")
        events = [json.loads(line) for line in (output / "trace.jsonl").read_text(encoding="utf-8").splitlines()]
        row["observed_execution"] = execution_metrics(events, row)
        row.update(classification_correct=None, evidence_coverage=None, run=str(output.relative_to(ROOT)),
                   exit_code=run.returncode)
        slug = case if args.source == "local" else known_cases.get(row["case_id"]) if args.source == "indexed" else None
        if args.dataset:
            slug = args.dataset if row.get("alert_id") == registry[args.dataset]["seed"] else None
        answer = keys / f"{slug}.json"
        if slug and answer.is_file():
            truth = json.loads(answer.read_text(encoding="utf-8"))
            expected = set(truth["evidence_ids"])
            retrieved = {ref for event in events if event["type"] in {"mcp_result", "python_mcp_result"}
                         for ref in event.get("evidence_ids", [])}
            row["retrieval_coverage"] = round(len(expected & retrieved) / len(expected), 3)
            if report:
                row["classification_correct"] = report["classification"] == truth["classification"]
                verified = set(row["citations"]) - set(row["citations_not_observed"])
                row["evidence_coverage"] = round(len(expected & verified) / len(expected), 3)
            if report and args.dataset:
                ratings = question_scores(report["answers"], truth["questions"], verified, report=report,
                                          searches=row.get("verified_empty_searches"))
                row["questions"] = ratings
                row["question_accuracy"] = round(sum(v["facts_match"] for v in ratings.values()) / len(ratings), 3)
                row["question_verified_accuracy"] = round(
                    sum(v["facts_match"] and v["support_verified"] for v in ratings.values()) / len(ratings), 3)
        if args.dataset:
            row["model_queries"] = sum(e["type"] in {"mcp_call", "nested_mcp_call"} and
                                       e["tool"] in {"search_events", "search_query", "search_network_events", "aggregate_events"}
                                       for e in events)
        rows.append(row)
        print(json.dumps(row), flush=True)

    output = ROOT / "outputs" / "benchmarks" / f"{args.source}-{uuid4().hex[:12]}.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")
    print(output)
    return int(any(row["exit_code"] for row in rows))


if __name__ == "__main__":
    sys.exit(main())
