"""Source separation tests. The mocked read here checks filtering, not live availability."""

# 1. Imports
from argparse import Namespace
from datetime import UTC, datetime
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import AsyncMock, patch

from connections import REPLAY_ALERTS, REPLAY_EVENTS, initial_alert, options, stdio
from evidence import select_live
from lab.live_demo import simulated_lines
from lab.seed_wazuh import documents
from models.llm import model_settings
from investigation_trace import result_details
from soar import response


# 2. Source boundaries
class ReplayTests(unittest.TestCase):
    def test_seed_only_targets_dedicated_indexes_and_omits_answers(self):
        batch = list(documents("authentication"))
        self.assertEqual(len(batch), 4)
        self.assertEqual([action["index"]["_index"] for action, _ in batch].count(REPLAY_ALERTS), 1)
        for action, row in batch:
            self.assertIn(action["index"]["_index"], {REPLAY_ALERTS, REPLAY_EVENTS})
            self.assertEqual(action["index"]["_id"], row["id"])
            self.assertEqual(row["provenance"], "indexed_synthetic")
            self.assertNotIn("classification", row)

    def test_indexed_stdio_only_passes_reader_credentials(self):
        args = Namespace(source="indexed", alert_id="AUTH-SIEM-01")
        env = {"SOC_INDEXER_URL": "https://localhost:9200", "SOC_INDEXER_READER_USER": "replay_reader",
               "SOC_INDEXER_READER_PASSWORD": "reader-test", "SOC_INDEXER_WRITER_PASSWORD": "writer-test"}
        with patch.dict(os.environ, env, clear=True):
            self.assertNotIn("SOC_INDEXER_WRITER_PASSWORD", stdio(args).env)

    def test_local_configuration_ignores_live_service_url(self):
        with patch.dict(os.environ, {"MCP_URL": "http://not-loopback.invalid/mcp"}, clear=True), \
             patch("sys.argv", ["experiment", "--source", "local"]):
            args = options()
        self.assertEqual(args.case, "authentication")
        self.assertFalse(hasattr(args, "mcp_url"))


class AlertTests(unittest.IsolatedAsyncioTestCase):
    async def test_live_lookup_matches_id_and_excludes_tagged_replay(self):
        args = Namespace(source="live", alert_id="1795949602.1406024")
        replay = {"id": args.alert_id, "provenance": "indexed_synthetic"}
        nearby = {"id": "1795949602.1406025"}
        with patch("connections.call", new=AsyncMock(return_value={"data": {"affected_items": [replay, nearby]}})):
            with self.assertRaisesRegex(ValueError, "unavailable"):
                await initial_alert(None, args)
        real = {"id": args.alert_id}
        with patch("connections.call", new=AsyncMock(return_value={"data": {"affected_items": [real, nearby]}})):
            initial = await initial_alert(None, args)
        self.assertEqual(initial["alerts"], [{**real, "provenance": "live_wazuh"}])
        self.assertIn("Raw packets", initial["unavailable"])


# 3. Evidence selection and citations
class EvidenceTests(unittest.TestCase):
    def test_selection_keeps_target_and_shared_marker_but_excludes_unrelated_sca(self):
        base = {"timestamp": "2026-11-29T14:13:55Z", "location": "auth.log"}
        target = {**base, "id": "100.1", "rule": {"id": "100103", "groups": ["local", "authentication_failed"]},
                  "full_log": "marker=sample42"}
        sca = {**base, "id": "100.2", "rule": {"id": "19007", "groups": ["local", "sca"]}}
        flow = {**base, "id": "100.3", "rule": {"id": "100104", "groups": ["local", "network_simulation"]},
                "full_log": "marker=sample42"}
        initial, records = select_live({"alerts": [target]}, [target, sca, flow], 8192)
        self.assertEqual([row["id"] for row in initial["alerts"]], ["100.1"])
        self.assertEqual([row["id"] for row in records], ["100.3"])
        _, matching_sca = select_live({"alerts": [sca]}, [{**sca, "id": "100.4"}], 8192)
        self.assertEqual([row["id"] for row in matching_sca], ["100.4"])
        initial, records = select_live({"alerts": [target]}, [flow], 512)
        self.assertEqual(initial["alerts"][0]["id"], "100.1")
        self.assertFalse(records)

    def test_agent_and_process_ids_are_not_alert_ids(self):
        payload = {"data": {"affected_items": [{"id": "001", "pid": 42}]}}
        result = result_details(payload, "get_agent_processes")
        self.assertEqual(result["evidence_ids"], [])

    def test_companion_log_uses_same_marker_without_attempting_a_login(self):
        lines = simulated_lines("authentication", "a0b1c2d3e4f5", datetime.now(UTC))
        self.assertEqual(len(lines), 9)
        self.assertTrue(all("marker=a0b1c2d3e4f5" in line for line in lines))
        self.assertEqual(sum("SOC-LAB-AUTH-FAIL" in line for line in lines), 8)
        self.assertIn("SOC-LAB-AUTH-FLOW", lines[-1])

    def test_external_provider_needs_explicit_opt_in(self):
        args = Namespace(model="openai/test-model", allow_cloud=False,
                         settings={"temperature": 0, "output_tokens": 100})
        with self.assertRaisesRegex(ValueError, "--allow-cloud"):
            model_settings(args)


# 4. Human approval
class ApprovalTests(unittest.TestCase):
    def test_denial_wrong_phrase_and_duplicate_decision_never_touch_docker(self):
        with TemporaryDirectory() as temporary, patch.object(response, "containment") as docker:
            ticket = Path(temporary)
            response.save_json(ticket / "ticket.json", {"ticket_id": "approval-test"})
            denied = response.log_entry(ticket, "request", {"action": "isolate", "reason": "test"})
            response.decide(ticket, denied, False, "test-operator")
            with self.assertRaises(FileExistsError):
                response.decide(ticket, denied, False, "second-operator")
            unconfirmed = response.log_entry(ticket, "request", {"action": "restore", "reason": "test"})
            with patch("builtins.input", return_value="wrong phrase"):
                response.decide(ticket, unconfirmed, True, "test-operator")
            for request in (denied, unconfirmed):
                decision = json.loads((ticket / f"decision-{request}.json").read_text(encoding="utf-8"))
                self.assertFalse(decision["approved"])
            docker.assert_not_called()
