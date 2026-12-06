"""Focused report, evidence and watcher pagination checks."""

from datetime import UTC, datetime, timedelta
from contextlib import asynccontextmanager
import json
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

from google.adk.models.llm_request import LlmRequest
import httpx

from connections import evidence_session
from evidence import http_authentication_gap, model_tool_result
from investigation_trace import empty_searches, InvestigationTrace, verify_empty_search
from lab.watch_alerts import alert_pages
from report import constrain_native_citations, investigation_report, note_verdict, reference_issues, validate_report
from soar.response import response_decision


class CorrectiveReportTests(unittest.TestCase):
    def test_only_zero_match_queries_can_support_a_negative_finding(self):
        request = {"type": "mcp_call", "call_id": "c1", "tool": "get_local_endpoint",
                   "arguments": {"host": "example", "outcome": "accepted"}}
        details = {"status": "empty", "returned_record_count": 0, "total_matches": 0, "unavailable": None}
        trace = [request]
        self.assertIsNone(verify_empty_search(trace, request, {**details, "status": "error"}, {}))
        self.assertIsNone(verify_empty_search(trace, request, {**details, "status": "missing_field"}, {}))
        self.assertIsNone(verify_empty_search(trace, request, {**details, "total_matches": 10}, {}))
        self.assertIsNone(verify_empty_search(trace, request, {**details, "scope_excluded_count": 2}, {}))
        self.assertIsNone(verify_empty_search(trace, request, {**details, "unavailable": "No index"}, {}))
        self.assertIsNone(verify_empty_search(trace, request, details, {"data": {"total_failed_items": 1}}))
        ref = verify_empty_search(trace, request, details, {})
        trace.append({**details, "type": "mcp_result", "search_ref": ref, "call_id": "c1", "tool": request["tool"]})
        searches = empty_searches(trace)
        self.assertEqual(searches[ref]["scope"], request["arguments"])
        report = {
            "assessment": {"missing_evidence": ["Parent information is unavailable."]},
            "findings": [{"text": "No successful login matched this search.", "search_refs": [ref], "evidence_ids": []},
                         {"text": "A login was accepted.", "evidence_ids": []}],
            "answers": [{"text": "Parent information is unavailable.", "support_type": "limitation", "evidence_ids": []},
                        {"text": "A remote login matched.", "support_type": "limitation", "evidence_ids": []},
                        {"text": "Not confirmed. No matching network or DNS records were retrieved.",
                         "support_type": "limitation", "evidence_ids": []},
                        {"text": "Unconfirmed. No network or DNS records were successfully retrieved due to tool limits.",
                         "support_type": "limitation", "evidence_ids": []}],
        }
        self.assertEqual(reference_issues(report, ("findings", "answers"), searches, True), [
            {"section": "findings", "item": 1, "support_type": "observation"},
            {"section": "answers", "item": 1, "support_type": "limitation"},
            {"section": "answers", "item": 2, "support_type": "limitation"},
            {"section": "answers", "item": 3, "support_type": "limitation"},
        ])
        self.assertEqual(len(reference_issues(report, ("findings",), {}, True)), 2)

    def test_verdict_can_be_read_from_notes_or_explicit_json_without_inference(self):
        verdict = "benign | none | not_applicable | complete"
        values = ("benign", "none", "not_applicable", "complete")
        self.assertEqual(note_verdict(f"**VERDICT:** {verdict}\nDetail"), values)
        self.assertEqual(note_verdict(json.dumps({"verdict": verdict})), values)
        keys = ("classification", "detection_status", "compromise_status", "investigation_status")
        self.assertEqual(note_verdict(json.dumps({"verdict": dict(zip(keys, values))})), values)
        self.assertIsNone(note_verdict("This seems benign."))

    def test_synthetic_view_is_scoped_to_the_current_marker(self):
        def row(marker):
            return {"id": marker, "location": "/var/log/soc-lab/auth.log",
                    "data": {"correlation_id": marker, "soc_lab_event": "FAIL"},
                    "decoder": {"name": "soc-lab-auth"},
                    "full_log": f"soc-capstone: SOC-LAB-AUTH-FAIL marker={marker} simulated=true"}
        data = {"records": [row("current-marker"), row("earlier-marker")], "status": "ok", "total_matches": 2}
        projection, excluded = model_tool_result(data, "ingestion", "current-marker")
        self.assertEqual(excluded, 1)
        self.assertEqual([event["id"] for event in projection["records"]], ["current-marker"])
        self.assertNotIn("simulated", json.dumps(projection))
        self.assertNotIn("soc_lab_event", json.dumps(projection))
        self.assertIn("simulated", json.dumps(data))

    def test_premature_brace_changes_only_syntax(self):
        _, schema = investigation_report(SimpleNamespace(prompt_version="5", dataset=None))
        body = {"classification": "benign", "security_behavior": "Control", "detection_status": "none",
                "compromise_status": "not_applicable", "investigation_status": "complete", "executive_summary": "Control",
                "assessment": {"severity": "low", "confidence": "high", "missing_evidence": []},
                "findings": [{"text": "Event", "evidence_ids": ["R1"]}], "timeline": [],
                "uncertainties": [], "iocs": [], "detection_suggestions": [], "containment": [],
                "recovery": [], "attack_mappings": [], "answers": []}
        text = json.dumps(body).replace('"iocs":', '"iocs":')
        malformed = text.replace(', "iocs":', '}, "iocs":')
        fixed, audit = validate_report(malformed, schema)
        self.assertEqual(fixed, body)
        self.assertEqual(audit["method"], "remove_premature_closing_brace")
        self.assertFalse(audit["added_inference"])
        with self.assertRaises(ValueError):
            validate_report(text[:-12], schema)
        bounded = constrain_native_citations(schema, [{"id": "R1"}])
        self.assertEqual(bounded["$defs"]["Answer"]["properties"]["evidence_ids"]["items"]["enum"], ["R1"])

    def test_supported_reference_does_not_turn_http_codes_into_brute_force(self):
        row = {"id": "a", "http_status": 401, "http_path": "/rest/user/login", "source_ip": "192.0.2.4"}
        other = {**row, "id": "b"}
        report = {"classification": "authentication_brute_force", "detection_status": "supported",
                  "findings": [{"text": "Repeated requests", "evidence_ids": ["a", "b"]}], "timeline": []}
        gap = http_authentication_gap(report, {"alerts": [row]}, [row, other])
        self.assertIsNotNone(gap)
        result = response_decision({"schema_valid": True, "citations_valid": True,
                                    "verdict_consistent": True, "claim_support_reason": gap}, report)
        self.assertEqual(result[0], "human_review")


class PaginationTests(unittest.IsolatedAsyncioTestCase):
    async def test_one_live_mcp_handshake_retry_is_diagnostic_and_bounded(self):
        @asynccontextmanager
        async def transport(*args, **kwargs):
            yield object(), object(), None

        session = SimpleNamespace(initialize=AsyncMock())

        @asynccontextmanager
        async def session_factory(*args):
            yield session

        args = SimpleNamespace(source="live", mcp_url="http://127.0.0.1:18300/mcp")
        trace = InvestigationTrace(args)
        with (patch("connections.wazuh_headers", side_effect=[httpx.ConnectError("test transient failure"), {"ok": "yes"}]),
              patch("connections.streamable_http_client", transport),
              patch("connections.ClientSession", session_factory),
              patch("connections.asyncio.sleep", new=AsyncMock())):
            async with evidence_session(args, trace=trace) as observed:
                self.assertIs(observed, session)
        self.assertEqual([(row["stage"], row["attempt"], row["status"]) for row in trace
                          if row["type"] == "mcp_session"], [("authenticate", 1, "error"), ("initialize", 2, "ok")])
        session.initialize.assert_awaited_once()

    async def test_truncated_page_is_split_and_boundary_is_deduplicated(self):
        start = datetime(2026, 11, 30, tzinfo=UTC)
        rows = [(start + timedelta(seconds=i), {"id": str(i)}) for i in range(5)]

        async def query(session, tool, filters):
            lower = datetime.fromisoformat(filters["timestamp_start"])
            upper = datetime.fromisoformat(filters["timestamp_end"])
            hits = [row for time, row in rows if lower <= time <= upper]
            return {"data": {"affected_items": hits[:filters["limit"]], "total_affected_items": len(hits)}}

        audit = []
        with patch("lab.watch_alerts.call", side_effect=query):
            actual = await alert_pages(None, {}, start, start + timedelta(seconds=4), page_size=2, audit=audit)
        self.assertEqual([row["id"] for row in actual], [str(i) for i in range(5)])
        self.assertTrue(audit[0]["truncated"])


class DelegationTests(unittest.TestCase):
    def test_completed_delegation_is_reused_and_finalization_stays_bounded(self):
        trace = InvestigationTrace(SimpleNamespace(source="indexed"))
        callbacks = trace.callbacks("supervisor", delegates=True)
        tool = SimpleNamespace(name="siem")
        arguments = {"request": "Check the selected record"}
        original = SimpleNamespace(function_call_id="d1")
        self.assertIsNone(callbacks["before_tool_callback"](tool, arguments, original))
        callbacks["after_tool_callback"](tool, arguments, original, {"result": "Observed record"})
        for number in (2, 3):
            cached = callbacks["before_tool_callback"](tool, arguments, SimpleNamespace(function_call_id=f"d{number}"))
            self.assertEqual(cached["previous_call_id"], "d1")
            self.assertEqual(cached["previous_result"], {"result": "Observed record"})
        self.assertEqual(sum(row["type"] == "delegation" for row in trace), 1)
        request = LlmRequest()
        trace.model_limit("supervisor", 12)(None, request)
        self.assertEqual(request.config.tools, [])
        self.assertTrue(any(row["type"] == "supervisor_finalization" for row in trace))
