import json
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import unittest

from artifact_reader import Catalog


class CatalogTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.roots = [self.root / name for name in ("minimal_soc_lab", "deepagents_soc", "minimal_deep_agent")]

    def save_run(self, root, name, architecture):
        location = root / "outputs/local" / name
        ticket = location / "tickets/ticket"
        ticket.mkdir(parents=True)
        data = {"run_id": "same-run", "architecture": architecture, "source": "local",
                "framework": "deepagents", "initial_evidence_id": "same-evidence",
                "response": {"ticket_id": "same-ticket"}}
        (location / "run.json").write_text(json.dumps(data), encoding="utf-8")
        (location / "trace.jsonl").write_text("", encoding="utf-8")
        (location / "input.json").write_text(json.dumps(
            {"initial": {"alerts": [{"id": "same-evidence", "message": root.name}]}}), encoding="utf-8")
        (ticket / "ticket.json").write_text(json.dumps({"ticket_id": "same-ticket", "run_id": "same-run",
                                                       "investigations": [{"run_id": "same-run"}]}), encoding="utf-8")

    def test_multiple_backends_keep_ticket_and_evidence_identity_scoped(self):
        for root, architecture in zip(self.roots, ("single", "deepagents_single", "minimal_deep_agent"), strict=True):
            self.save_run(root, "same-dir", architecture)
        store = Catalog(self.roots)
        store.scan()
        self.assertEqual(len(store.runs), 3)
        self.assertEqual(len(store.tickets), 3)
        for run in store.runs.values():
            self.assertEqual(run.load().seed["message"], run.store.backend.name)
            ticket = run.store.ticket_for(run)
            self.assertIs(ticket, store.tickets[ticket.key])
            self.assertIs(run, ticket.store.run_by_id(ticket.data["run_id"]))

    def test_exact_published_copy_uses_its_owner(self):
        self.save_run(self.roots[1], "copy", "deepagents_single")
        shutil.copytree(self.roots[1] / "outputs", self.roots[0] / "outputs")
        store = Catalog(self.roots)
        store.scan()
        self.assertEqual(len(store.runs), 1)
        self.assertEqual(len(store.tickets), 1)
        key = store.aliases["local/copy"]
        self.assertEqual(store.runs[key].path, self.roots[1] / "outputs/local/copy")
        self.assertEqual(store.resolve_ticket("same-ticket"), "deepagents_soc/same-ticket")
        self.assertEqual(store.resolve_ticket("deepagents_soc/same-ticket"), "deepagents_soc/same-ticket")
        self.assertIsNone(store.resolve_ticket("unknown-ticket"))
        self.assertTrue((self.roots[0] / "outputs/local/copy/run.json").exists())
        original_ticket = store.tickets["deepagents_soc/same-ticket"].path
        current_data = json.loads(original_ticket.read_text(encoding="utf-8"))
        original_ticket.write_text(json.dumps({**current_data, "status": "closed"}), encoding="utf-8")
        store.scan()
        self.assertEqual(store.resolve_ticket("same-ticket"), "deepagents_soc/same-ticket")

    def test_conflicting_published_ticket_does_not_select_unrelated_ticket(self):
        self.save_run(self.roots[1], "copy", "deepagents_single")
        shutil.copytree(self.roots[1] / "outputs", self.roots[0] / "outputs")
        self.save_run(self.roots[0], "unrelated", "single")
        store = Catalog(self.roots)
        store.scan()
        self.assertIsNone(store.resolve_ticket("same-ticket"))
        self.assertEqual(store.resolve_ticket("deepagents_soc/same-ticket"), "deepagents_soc/same-ticket")

    def test_renamed_project_preserves_historical_identifiers(self):
        self.save_run(self.roots[2], "omar_deepagents-old-id", "omar_deepagents")
        old_root = self.root / "omar_deepagents_soc" / "outputs"
        store = Catalog([self.roots[0], self.roots[1], old_root])
        store.scan()
        key = store.aliases["omar_deepagents_soc/local/omar_deepagents-old-id"]
        self.assertEqual(key, "minimal_deep_agent/local/omar_deepagents-old-id")
        self.assertEqual(store.runs[key].id, "same-run")
        self.assertEqual(store.runs[key].architecture, "minimal_deep_agent")
        self.assertEqual(store.resolve_ticket("omar_deepagents_soc/same-ticket"), "minimal_deep_agent/same-ticket")

    def test_same_metadata_without_same_evidence_is_not_a_published_copy(self):
        for root in self.roots[:2]:
            self.save_run(root, "same-dir", "deepagents_single")
        store = Catalog(self.roots)
        store.scan()
        self.assertEqual(len(store.runs), 2)


if __name__ == "__main__":
    unittest.main()
