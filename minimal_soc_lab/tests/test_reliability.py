"""Focused checks of the native Ollama transport and investigation limits."""

# 1. Imports
from argparse import Namespace
import json
import unittest
from unittest.mock import patch

import httpx
from mcp.shared.memory import create_connected_server_and_client_session

from connections import ARCHIVE_READER_ENV, options, unpack
from connectors.event_search_server import archive_server
from investigation_trace import InvestigationLimit, InvestigationTrace
from models.llm import model_settings
from report import RECORDED_SCHEMA, SCHEMA, investigation_report, validate_report


# 2. Model-specific request settings and tool-response association
class OllamaTests(unittest.TestCase):
    def test_native_history_preserves_evidence_and_links(self):
        common = {"temperature": 0, "output_tokens": 1800, "context_tokens": 8192,
                  "ollama_reasoning": {"gpt-oss": "low", "qwen3": "none"}}
        args = Namespace(settings=common, model="qwen3:8b", ollama_url="http://127.0.0.1:11434")
        self.assertEqual(model_settings(args)["reasoning_effort"], "none")
        args.model = "gpt-oss:20b"
        self.assertEqual(model_settings(args)["reasoning_effort"], "low")
        args.model = "qwen3-coder:latest"
        self.assertNotIn("reasoning_effort", model_settings(args))
        from litellm.llms.ollama.chat.transformation import OllamaChatConfig

        declaration = {"type": "function", "id": "call_1", "function": {
            "name": "get_event", "arguments": '{"evidence_id":"EVT-002451"}'}}
        reply = '{"records":[{"id":"EVT-002451"}]}'
        messages = [{"role": "user", "content": "Investigate."},
                    {"role": "assistant", "content": "", "tool_calls": [declaration]},
                    {"role": "tool", "tool_call_id": "call_1", "content": reply}]
        body = OllamaChatConfig().transform_request("qwen3-coder:latest", messages, {}, {}, {})
        self.assertEqual(body["messages"][1]["tool_calls"][0]["function"]["arguments"], {"evidence_id": "EVT-002451"})
        self.assertEqual(body["messages"][1]["tool_calls"][0]["id"], body["messages"][2]["tool_call_id"])
        self.assertEqual(body["messages"][2]["tool_name"], "get_event")
        self.assertEqual(body["messages"][2]["content"], reply)


# 3. Callback safety and independent specialist budgets
class CallbackTests(unittest.TestCase):
    def test_duplicates_do_not_block_pages_modified_filters_or_one_failed_retry(self):
        trace = InvestigationTrace(Namespace(source="indexed", dataset="case_001"), "multi")
        hooks = trace.callbacks("endpoint", parent="supervisor")
        before, after = hooks["before_tool_callback"], hooks["after_tool_callback"]
        tool = Namespace(name="search_events")
        context = Namespace(function_call_id="a")
        original = {"filters": {"host": "example", "kind": "process_create"}, "offset": 0}
        reordered = {"offset": 0, "filters": {"kind": "process_create", "host": "example"}}
        self.assertIsNone(before(tool, original, context))
        after(tool, original, context, {"status": "error"})
        self.assertIsNone(before(tool, original, context))
        self.assertEqual(before(tool, reordered, Namespace(function_call_id="b"))["status"], "duplicate_query")
        after(tool, original, context, {"status": "ok", "records": []})
        self.assertEqual(before(tool, reordered, context)["status"], "duplicate_query")
        self.assertIsNone(before(tool, {**original, "offset": 10}, Namespace(function_call_id="page")))
        self.assertIsNone(before(tool, {**original, "filters": {"host": "other"}}, context))
        with self.assertRaises(InvestigationLimit):
            before(tool, reordered, context)
        network = trace.callbacks("network", parent="supervisor")
        self.assertIsNone(network["before_tool_callback"](tool, original, context))
        self.assertEqual(trace[-1]["parent_agent"], "supervisor")

    def test_one_specialist_budget_does_not_consume_another(self):
        trace = InvestigationTrace(Namespace(source="indexed"), "multi")
        endpoint = trace.model_limit("endpoint", 1, "supervisor")
        network = trace.model_limit("network", 1, "supervisor")
        request = Namespace(config=Namespace(tools=[]))
        endpoint(None, request)
        with self.assertRaises(InvestigationLimit):
            endpoint(None, request)
        self.assertEqual(trace[-1]["reason"], "model_call_limit")
        self.assertEqual(trace[-1]["parent_agent"], "supervisor")
        network(None, request)

    def test_live_report_keeps_behavior_provenance_and_outcome_separate(self):
        prompt, schema = investigation_report(Namespace(source="live"))
        self.assertTrue({"security_behavior", "provenance", "compromise_status"} <= set(schema["required"]))
        archive_prompt, _ = investigation_report(Namespace(source="live", archive_event="archive:sample"))
        self.assertIn("An exercise can simulate a real security behavior", prompt)
        self.assertNotIn("An exercise can simulate a real security behavior", archive_prompt)

    def test_report_repair_keeps_answer_text_and_rejects_missing_fields(self):
        report = {key: [] if field["type"] == "array" else "unknown" for key, field in RECORDED_SCHEMA["properties"].items()}
        report["classification"] = "inconclusive"
        report["answers"] = [{"question_id": "Q1", "answer": "Retain this conclusion.", "evidence_ids": ["EVT-000001"]}]
        raw = json.dumps(report)
        recovered, audit = validate_report(raw, RECORDED_SCHEMA)
        self.assertEqual(recovered["answers"][0]["text"], report["answers"][0]["answer"])
        self.assertEqual(audit["original_status"], "invalid_report")
        with self.assertRaises(ValueError):
            validate_report(json.dumps({"classification": "benign"}), SCHEMA)
        recovered, audit = validate_report(raw.replace("unknown", "line1\nline2"), SCHEMA)
        self.assertEqual(recovered["executive_summary"], "line1\nline2")
        self.assertEqual(audit["method"], "parse_unescaped_control_character")

    def test_live_report_repairs_existing_values_without_inventing_fields(self):
        _, schema = investigation_report(Namespace(source="live"))
        report = {key: [] if field["type"] == "array" else "unknown" for key, field in schema["properties"].items()}
        report["classification"] = "inconclusive"
        report["answers"] = {key: report.pop(key) for key in ("security_behavior", "provenance", "compromise_status")}
        report["iocs"] = [{"type": "ip", "value": "192.0.2.37"}]
        recovered, audit = validate_report(json.dumps(report), schema)
        self.assertEqual(recovered["compromise_status"], report["answers"]["compromise_status"])
        self.assertEqual(json.loads(recovered["iocs"][0]), report["iocs"][0])
        self.assertFalse(audit["added_inference"])
        report["answers"].pop("compromise_status")
        with self.assertRaisesRegex(ValueError, "required property"):
            validate_report(json.dumps(report), schema)


# 4. Exact archive lookup and its strict projection
class ArchiveTests(unittest.IsolatedAsyncioTestCase):
    def test_archive_entry_point_does_not_resolve_the_live_alert_service(self):
        event = "wazuh-archives-4.x-2026.11.30:event-id"
        with patch("sys.argv", ["experiment", "--source", "live", "--archive-event", event]), \
             patch("connections.wazuh_url", side_effect=RuntimeError("unexpected alert service access")):
            self.assertEqual(options().archive_event, event)

    async def test_exact_archive_ids_only_and_no_raw_log(self):
        index = "wazuh-archives-4.x-2026.11.30"
        seen = []

        def backend(req):
            seen.append(req.url.path)
            return httpx.Response(200, json={"_index": index, "_id": "event-id", "_source": {
                "location": "/var/log/lab-nginx/access.log", "secret_extra": "omit",
                "agent": {"id": "001", "name": "endpoint", "ip": "private"},
                "full_log": 'host - - [time] "GET /?trace=course-marker HTTP/1.1" 200 100 "-" "client"',
            }})

        def client(credentials):
            self.assertEqual(credentials, ARCHIVE_READER_ENV)
            return httpx.Client(base_url="https://127.0.0.1", transport=httpx.MockTransport(backend))

        with patch("connectors.event_search_server.indexer_client", side_effect=client):
            async with create_connected_server_and_client_session(archive_server()) as session:
                bad = await session.call_tool("get_archive_event", {"evidence_id": "wazuh-alerts-4.x-2026.11.30:event-id"})
                self.assertTrue(bad.isError)
                good = await session.call_tool("get_archive_event", {"evidence_id": index + ":event-id"})
                data = unpack(good.model_dump(mode="json", exclude_none=True))
        self.assertEqual(seen, [f"/{index}/_doc/event-id"])
        self.assertEqual(data["records"], [{"id": index + ":event-id", "provenance": "live_wazuh_archive",
                         "agent": {"id": "001", "name": "endpoint"}, "location": "/var/log/lab-nginx/access.log",
                         "http_method": "GET", "http_path": "/", "http_status": 200, "marker": "course-marker"}])
