"""Regression checks for recorded search, field isolation and trace privacy."""

# 1. Imports
from argparse import Namespace
import json
import os
import unittest
from unittest.mock import patch

import httpx
from mcp.shared.memory import create_connected_server_and_client_session
from pydantic import ValidationError

from connections import DATASETS, RECORDED_READER_ENV, RECORDED_WRITER_ENV, stdio, unpack
from connectors.event_search_server import EventFilters, query_events, recorded_server, search_body
from datasets.import_dataset import normalize
from evaluation.benchmark import question_scores
from investigation_trace import InvestigationTrace, sanitize, trace_entry


# 2. Explicit scoped query and field tests
class RecordedTests(unittest.TestCase):
    def setUp(self):
        self.spec = DATASETS["case_001"]

    def test_search_uses_recorded_bounds_and_rejects_pid_without_host(self):
        body = search_body("case_001", self.spec, EventFilters(host="WORKSTATION5", process_id=1648))
        self.assertIn({"term": {"host": "workstation5"}}, body["query"]["bool"]["filter"])
        self.assertEqual(body["query"]["bool"]["filter"][1]["range"]["timestamp"]["gte"][:10], "2020-08-07")
        for filters in (EventFilters(process_id=1648), EventFilters(host="*"), EventFilters(start="now-24h")):
            with self.assertRaises(ValueError):
                search_body("case_001", self.spec, filters)
        with self.assertRaises(ValidationError):
            EventFilters(index="wazuh-alerts-*")

    def test_query_is_fixed_and_does_not_return_raw_or_answers(self):
        def backend(request):
            self.assertEqual(request.url.path, f"/{self.spec['index']}/_search")
            body = json.loads(request.content)
            self.assertNotIn("raw", body["_source"])
            self.assertEqual(body["query"]["bool"]["filter"][0], {"term": {"dataset": "case_001"}})
            return httpx.Response(200, json={"hits": {"total": {"value": 1}, "hits": [
                {"_source": {"id": "EVT-000001", "raw": {"Message": "restricted"}, "answer": "never expose"}}]}})
        body = search_body("case_001", self.spec, None)
        with httpx.Client(base_url="https://127.0.0.1", transport=httpx.MockTransport(backend)) as client:
            result = query_events(client, self.spec, body)
        self.assertEqual(result["records"], [{"id": "EVT-000001"}])

    def test_recorded_subprocess_receives_only_the_recorded_reader(self):
        args = Namespace(source="indexed", dataset="case_001")
        env = {"SOC_INDEXER_URL": "https://localhost:9200", RECORDED_READER_ENV[0]: "read-only",
               RECORDED_READER_ENV[1]: "example-read", RECORDED_WRITER_ENV[1]: "example-write"}
        with patch.dict(os.environ, env, clear=True):
            config = stdio(args)
        self.assertEqual(config.args[-1], "case_001")
        self.assertIn(RECORDED_READER_ENV[1], config.env)
        self.assertNotIn(RECORDED_WRITER_ENV[1], config.env)

    def test_normalization_keeps_raw_time_and_record_number(self):
        raw = {"EventID": 10, "RecordNumber": 42, "Channel": "Microsoft-Windows-Sysmon/Operational",
               "UtcTime": "2020-08-07 14:32:56.540", "@timestamp": "2020-08-07T14:32:57.589Z"}
        row = normalize(raw, 3, "case_001")
        self.assertEqual(row["id"], "EVT-000003")
        self.assertEqual(row["record_number"], 42)
        self.assertEqual(row["timestamp"], "2020-08-07T14:32:56.540000Z")
        self.assertEqual(row["raw"], raw)


# 3. Trace privacy and answer verification
class TraceTests(unittest.TestCase):
    def test_recorded_filters_retained_but_live_search_text_redacted(self):
        private = {"query": "private email or IP", "limit": 4, "token": "env-secret"}
        self.assertEqual(sanitize(private, live=True), {"query": "[redacted]", "limit": 4, "token": "[redacted]"})
        trace = InvestigationTrace(Namespace(source="indexed", dataset="case_001"))
        row = trace_entry(trace, "mcp_call", arguments=sanitize({"host": "WORKSTATION5", "api_key": "secret"}))
        self.assertEqual(row["run_id"], trace.run_id)
        self.assertEqual(row["arguments"], {"host": "WORKSTATION5", "api_key": "[redacted]"})

    def test_correct_answer_and_verified_support_are_separate(self):
        answers = [{"question_id": "Q1", "text": "example-host", "evidence_ids": ["EVT-000001"]}]
        key = {"Q1": {"terms": [["example-host"]], "evidence_ids": ["EVT-000001"]}}
        self.assertEqual(question_scores(answers, key, set())["Q1"],
                         {"facts_match": True, "support_verified": False})


# 4. Exercise the MCP schemas and dispatch against a mocked Indexer
class RecordedMcpTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_mcp_session_with_bounded_queries(self):
        host = "workstation.example"
        guid = "{297bc33e-65d0-5f2d-8207-000000000400}"
        sent = []

        def backend(request):
            body = json.loads(request.content)
            sent.append(body)
            self.assertEqual(request.url.path, "/soc-recorded-case-001-v1/_search")
            terms = body["query"]["bool"]["filter"]
            total = {"value": 1, "relation": "eq"}
            if body.get("aggs"):
                return httpx.Response(200, json={"hits": {"total": total, "hits": []},
                    "aggregations": {"values": {"buckets": [{"key": "Sysmon", "doc_count": 1}]}}})
            row = {"id": "EVT-002451", "host": host, "process_guid": guid, "kind": "process_access"}
            if any("should" in term.get("bool", {}) for term in terms):
                row = {"id": "EVT-000282", "host": host, "parent_process_guid": guid, "kind": "process_create"}
            if any("kind" in term.get("terms", {}) for term in terms):
                row.update(id="EVT-000007", kind="network")
            return httpx.Response(200, json={"hits": {"total": total, "hits": [{"_source": row}]}})

        def client(_credentials):
            return httpx.Client(base_url="https://127.0.0.1", transport=httpx.MockTransport(backend))

        scope = {"host": host, "process_guid": guid}
        checks = {"get_event": {"evidence_id": "EVT-002451"}, "search_events": {"filters": scope},
                  "get_process_tree": scope, "search_network_events": {"filters": scope},
                  "aggregate_events": {"group_by": "channel"}}
        with patch("connectors.event_search_server.indexer_client", side_effect=client):
            async with create_connected_server_and_client_session(recorded_server("case_001")) as session:
                self.assertEqual({tool.name for tool in (await session.list_tools()).tools}, set(checks))
                for tool, args in checks.items():
                    reply = await session.call_tool(tool, args)
                    data = unpack(reply.model_dump(mode="json", exclude_none=True))
                    self.assertEqual(data["total_matches"], 1)
                    if tool == "get_process_tree":
                        self.assertEqual(data["records"][0]["id"], "EVT-000282")
                        self.assertIn("parent are unavailable", data["unavailable"])
                invalid = await session.call_tool("search_events", {"filters": {"index": "wazuh-alerts-*"}})
                self.assertTrue(invalid.isError)
                self.assertTrue((await session.call_tool("search_network_events", {"limit": 1000})).isError)
        self.assertEqual(len(sent), 5)
