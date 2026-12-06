"""Focused checks for bounded queries, source metadata and trigger semantics."""

# 1. Imports
from argparse import Namespace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch
import os
import unittest

from connections import DATASETS
from connectors.event_search_server import query_filters, search_body
from connectors.threat_intel_server import lookup_indicator
from datasets.import_dataset import validate_normalized
from investigation_trace import InvestigationTrace, annotate_queries, redact_artifact, trace_entry
from lab.watch_alerts import fresh_alerts
from models.llm import model_settings, public_model_settings, usage_summary
from prompts import guidance
from report import investigation_report, validate_report


# 2. Bound the generic grammar and preserve knowledge provenance
class SourceTests(unittest.TestCase):
    def test_compatible_endpoint_is_scoped_and_does_not_overwrite_openai(self):
        provider = {"api_base_env": "SOVEREIGNEG_BASE_URL", "api_key_env": "SOVEREIGNEG_API_KEY"}
        args = Namespace(model="sovereigneg/sample", allow_cloud=True, source="local",
                         settings={"temperature": 0, "output_tokens": 2600, "openai_compatible": {"sovereigneg": provider}})
        with patch.dict(os.environ, {"OPENAI_API_KEY": "dummy-openai-key", "SOVEREIGNEG_API_KEY": "dummy-separate-key",
                                    "SOVEREIGNEG_BASE_URL": "https://example.invalid/v1"}):
            config = model_settings(args)
            self.assertEqual(config["model"], "openai/sample")
            self.assertEqual(config["api_key"], "dummy-separate-key")
            self.assertEqual(config["api_base"], "https://example.invalid/v1")
            self.assertEqual(os.environ["OPENAI_API_KEY"], "dummy-openai-key")
            self.assertNotIn("api_key", public_model_settings(config))
            self.assertEqual(redact_artifact("endpoint returned dummy-separate-key"), "endpoint returned [redacted]")
            args.source, args.public_dataset = "indexed", True
            with self.assertRaises(ValueError):
                model_settings(args)

    def test_cloud_model_parameters_and_live_boundary(self):
        args = Namespace(model="openai/gpt-5-mini", allow_cloud=True, source="local",
                         settings={"temperature": 0, "output_tokens": 2600, "context_tokens": 12288})
        config = model_settings(args)
        self.assertEqual(config["reasoning_effort"], "minimal")
        self.assertNotIn("temperature", config)
        self.assertNotIn("num_ctx", config)
        args.source = "live"
        with self.assertRaises(ValueError):
            model_settings(args)

    def test_model_usage_counts_nested_calls_once_and_marks_missing_usage(self):
        events = [{"type": "model_call_started", "agent": actor} for actor in ("supervisor", "siem", "reporting")]
        events.extend([
            {"type": "model_call_finished", "usage": {"prompt_token_count": 100, "candidates_token_count": 20,
                                                       "total_token_count": 140}},
            {"type": "model_call_finished", "usage": {"prompt_token_count": 50, "candidates_token_count": 10}},
            {"type": "specialist_result", "usage": {"prompt_token_count": 50, "candidates_token_count": 10}},
        ])
        result = usage_summary("openai/gpt-5-mini", events)
        self.assertEqual((result["status"], result["attempted_calls"], result["observed_usage_calls"]), ("partial", 3, 2))
        self.assertEqual((result["input_tokens"], result["output_tokens"], result["total_tokens"]), (150, 50, 200))

    def test_generic_parse_reuses_structured_guards(self):
        spec = DATASETS["case_001"]
        options = query_filters('kind=dns AND host="WORKSTATION5" OR kind=network')
        self.assertEqual(len(options), 2)
        self.assertIn({"term": {"host": "workstation5"}}, search_body("case_001", spec, options[0])["query"]["bool"]["filter"])
        for text in ("index=other", "kind=dns OR", "kind=dns;", "host=other AND host=again", "script=anything"):
            with self.assertRaises(ValueError):
                query_filters(text)
        with self.assertRaises(ValueError):
            search_body("case_001", spec, query_filters("process_id=12")[0])

    def test_threat_intelligence_unknown_stays_unknown(self):
        known = lookup_indicator("ip", "192.0.2.37")
        self.assertEqual(known["provenance"], "local_manually_authored_simulation")
        self.assertEqual(lookup_indicator("ip", "192.0.2.99")["reputation"], "unknown")
        with self.assertRaises(ValueError):
            lookup_indicator("url", "https://tester:example@invalid.test/")

    def test_normalized_example_has_separate_namespace(self):
        path = Path("datasets/examples/normalized-auth.jsonl")
        self.assertEqual(validate_normalized("case_example", DATASETS["case_example"], path), path)
        with self.assertRaises(ValueError):
            validate_normalized("case_001", DATASETS["case_001"], path)


# 3. Freshness, duplicate claims and observable trace edges
class TriggerAndTraceTests(unittest.TestCase):
    def test_new_matching_alert_is_returned_once(self):
        start = datetime.now(UTC)
        location = "/var/log/target-ssh/auth.log"
        row = {"id": "1796042004.3560", "location": location, "agent": {"id": "001"}, "rule": {"id": "100105"},
               "timestamp": (start + timedelta(seconds=1)).isoformat()}
        historical = {**row, "id": "1796042004.2000", "timestamp": start.isoformat()}
        unrelated = {**row, "id": "1796042004.2222", "location": "outputs/report.json"}
        self.assertEqual(fresh_alerts([row, historical, unrelated, row], start, "100105", "001", location), [row["id"]])

    def test_trace_only_links_values_observed_before_query(self):
        trace = InvestigationTrace(Namespace(source="indexed"), "single")
        first = trace_entry(trace, "mcp_call", agent="analyst", arguments={"evidence_id": "EVT-000001"})
        trace_entry(trace, "mcp_result", agent="analyst", call_id="new")
        trace.observations["new"] = [{"id": "EVT-000002", "username": "example-user"}]
        next_call = trace_entry(trace, "mcp_call", agent="analyst", arguments={"filters": {"username": "example-user"}})
        page = trace_entry(trace, "mcp_call", agent="analyst", arguments={"offset": 10})
        annotate_queries(trace, {"alerts": [{"id": "EVT-000001"}]})
        self.assertEqual(first["query_basis"], "initial_input")
        self.assertEqual(next_call["evidence_dependencies"], [{"from_call_id": "new", "evidence_id": "EVT-000002",
                                                               "field": "username", "value": "example-user"}])
        self.assertEqual(page["query_basis"], "pagination")

    def test_skill_toggle_and_artifact_redaction(self):
        args = Namespace(source="indexed", skills="on", prompt_version="2")
        trace = InvestigationTrace(args)
        self.assertTrue(guidance(args, trace, "endpoint"))
        self.assertEqual(trace.skills, {"telemetry": "1.0"})
        args.skills = "off"
        self.assertFalse(guidance(args, trace, "endpoint"))
        args.prompt_version = "baseline"
        self.assertNotIn("attack_mappings", investigation_report(args)[1]["properties"])
        self.assertEqual(redact_artifact({'note': 'password="fake secret"', 'authorization': 'mock'}),
                         {'note': 'password="[redacted]"', 'authorization': '[redacted]'})

    def test_assessment_format_recovery_preserves_payload(self):
        import json

        _, schema = investigation_report(Namespace(source="local", prompt_version="2"))
        report = {key: [] if spec.get("type") == "array" else "draft"
                  for key, spec in schema["properties"].items() if key in schema["required"]}
        report.update(classification="benign", assessment={"severity": "Low", "hosts": "example-host",
                                                             "network_activity": [{"port": 22}]})
        draft, audit = validate_report(json.dumps(report), schema)
        self.assertEqual(draft["assessment"], {"severity": "low", "hosts": ["example-host"],
                                               "network_activity": ['{"port": 22}']})
        self.assertFalse(audit["added_inference"])
