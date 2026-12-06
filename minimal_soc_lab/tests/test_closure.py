"""Regression checks for the closure report, evidence and response workflow."""

from argparse import Namespace
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from evidence import model_input, model_tool_result
from lab.watch_alerts import already_handled, final_receipt
from report import investigation_report
from soar.response import decide, log_entry, read_json, replace_json, response_decision, ticket_from_run


def observed_alert(event, account="reader", timestamp="2026-11-30T18:00:00Z"):
    return {"id": event, "timestamp": timestamp, "agent": {"id": "001"},
            "location": "/var/log/target-ssh/auth.log", "data": {"dstuser": account, "srcip": "192.0.2.44"}}


class EvidenceViewTests(unittest.TestCase):
    def test_canonical_report_fields_are_the_same_for_all_sources(self):
        sources = [("local", None), ("indexed", None), ("indexed", "case_001"), ("live", None)]
        schemas = [investigation_report(Namespace(source=source, dataset=dataset, prompt_version="5"))[1]
                   for source, dataset in sources]
        self.assertTrue(all(schema["required"] == schemas[0]["required"] for schema in schemas))
        self.assertEqual(schemas[2]["properties"]["answers"]["minItems"], 5)

    def test_projection_keeps_actual_scope_but_masks_manual_ingestion_label(self):
        real = {**observed_alert("one"), "full_log": "Accepted publickey for reader src=192.0.2.44"}
        manual = {"id": "two", "location": "/var/log/soc-lab/auth.log", "full_log": "FAIL marker=known simulated=true",
                  "previous_output": "FAIL marker=known simulated=true", "provenance": "live_wazuh_simulated"}
        live, excluded = model_tool_result({"data": {"affected_items": [real, manual]}}, "service")
        self.assertEqual(live["data"]["affected_items"], [real])
        self.assertEqual(excluded, 1)
        initial = {"alerts": [manual], "task": "The expected answer is benign", "provenance": "manual"}
        view = model_input(Namespace(source="live", prompt_version="5"), initial)
        self.assertIn("marker=known", view["alerts"][0]["full_log"])
        self.assertNotIn("simulated=true", str(view))
        self.assertNotIn("expected answer", str(view))
        self.assertIn("simulated=true", initial["alerts"][0]["full_log"])


class TicketTests(unittest.TestCase):
    report = {"classification": "authentication_brute_force", "detection_status": "supported",
              "compromise_status": "unconfirmed", "investigation_status": "incomplete",
              "assessment": {"severity": "medium", "confidence": "high"}, "executive_summary": "A repeated pattern was observed.",
              "detection_suggestions": ["Review observed authentication."], "containment": [], "recovery": []}

    def test_correlates_by_scope_and_window_and_retries_a_write(self):
        with TemporaryDirectory() as temporary:
            directory = Path(temporary)
            tickets = directory / "tickets"

            def submit(run_id, alert, destination=tickets):
                output = directory / run_id
                replace_json(output / "report.json", self.report)
                run = {"run_id": run_id, "initial_evidence_id": alert["id"], "source": "live",
                       "initial_evidence_type": "wazuh_alert", "data_provenance": "live_wazuh",
                       "case_id": alert["id"], "schema_valid": True, "citations_valid": True, "verdict_consistent": True,
                       "architecture": "single", "model": "gemma4:31b", "citations": [alert["id"]]}
                return ticket_from_run(output, run, {"alerts": [alert]}, destination)

            first = submit("one", observed_alert("e1"))
            blocked = directory / "blocked"
            blocked.touch()
            second = observed_alert("e2", timestamp="2026-11-30T18:04:00Z")
            self.assertEqual(submit("two", second, blocked)["ticket_status"], "failed")
            update = submit("two", second)
            self.assertEqual(update["ticket_status"], "updated")
            self.assertEqual(first["ticket_id"], update["ticket_id"])
            self.assertEqual(submit("two", second)["ticket_status"], "existing")
            self.assertEqual(submit("new-run", second)["ticket_id"], update["ticket_id"])
            unrelated = submit("three", observed_alert("e3", "separate"))
            self.assertNotEqual(unrelated["ticket_id"], first["ticket_id"])
            late = submit("four", observed_alert("e4", timestamp="2026-11-30T18:24:00Z"))
            self.assertNotEqual(late["ticket_id"], first["ticket_id"])
            ticket = read_json(Path(first["ticket_path"]))
            self.assertEqual(ticket["related_alert_ids"], ["e1", "e2"])

    def test_invalid_or_benign_reports_do_not_open_tickets(self):
        good = {"schema_valid": True, "citations_valid": True, "verdict_consistent": True}
        self.assertEqual(response_decision({**good, "citations_valid": False}, self.report)[0], "human_review")
        benign = {**self.report, "classification": "benign", "detection_status": "none"}
        self.assertEqual(response_decision(good, benign)[0], "human_review")
        self.assertEqual(response_decision(good, {**benign, "investigation_status": "complete"})[0], "no_ticket")

    def test_exact_operator_confirmation_records_mocked_execution(self):
        with TemporaryDirectory() as temporary, patch("soar.response.containment", return_value={"changed": True}) as action:
            folder = Path(temporary)
            replace_json(folder / "ticket.json", {"ticket_id": "unit-test"})
            request = log_entry(folder, "request", {"action": "isolate", "reason": "unit-test"})
            with patch("builtins.input", return_value=f"APPROVE {request}"), patch("soar.response.TICKETS", folder):
                result = decide(folder, request, True, "unit-operator")
            self.assertEqual(result["status"], "verified")
            action.assert_called_once_with("isolate")
            states = read_json(folder / "ticket.json")["response_history"]
            self.assertEqual([row["status"] for row in states], ["proposed", "approved", "executed"])


class WatchStateTests(unittest.TestCase):
    def test_new_retry_receipts_remain_eligible_and_old_completed_receipts_remain_claimed(self):
        with TemporaryDirectory() as temporary:
            path = Path(temporary) / "event.json"
            for status in ("running", "retry_pending"):
                replace_json(path, {"status": status, "attempts": 1})
                self.assertFalse(already_handled(path))
            replace_json(path, {"completed_utc": "2026-11-30T18:01:00Z", "exit_code": 0})
            self.assertTrue(already_handled(path))
            self.assertTrue(final_receipt({"status": "review_pending"}))
