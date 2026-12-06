"""Read allowlisted SOC artifacts and join relationships within a saved run."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import re

DEFAULT_ROOT = Path(__file__).resolve().parent.parent / "minimal_soc_lab"
LEGACY_DEEP_AGENT_ROOT = "omar_deepagents_soc"
DEEP_AGENT_ROOT = "minimal_deep_agent"
BACKENDS = {"minimal_soc_lab": "SOC Lab", "deepagents_soc": "Deep Agents",
            DEEP_AGENT_ROOT: "Minimal Deep Agent"}
SOURCES = {"local": "Local synthetic", "recorded": "Recorded", "indexed": "Indexed",
           "live": "Live Wazuh", "reference": "Upstream simulation"}
ARCHITECTURES = {"direct": "Direct LLM", "single": "Single Agent", "multi": "Multi-Agent",
                 "deepagents_single": "Deep Agents Single", "deepagents_multi": "Deep Agents Multi",
                 DEEP_AGENT_ROOT: "Minimal Deep Agent"}
PROVENANCE = {
    "upstream_simulated": "Upstream synthetic reference",
    "synthetic": "Local synthetic fixture",
    "indexed_synthetic": "Indexed synthetic fixture",
    "recorded_lab_telemetry": "Recorded lab telemetry",
    "live_wazuh_simulated": "Synthetic logs ingested into Wazuh",
    "live_wazuh_alert": "Wazuh alert from live service telemetry",
    "live_wazuh_archive": "Live service telemetry in the Wazuh archive",
}
CALL_TYPES = {"mcp_call", "nested_mcp_call", "python_mcp_call"}
RESULT_TYPES = {"mcp_result", "python_mcp_result"}
NATIVE_OPERATIONS = {"planning_result": "planning", "filesystem_result": "filesystem_call",
                     "response_stage_result": "response_stage"}
MODEL_START = "model_call_started"
MODEL_ENDS = {"model_call_finished", "model_call_error"}
MODEL_IDS = ("invocation_id", "model_call_id", "call_id")
JSON_FILES = {
    "run.json", "input.json", "report.json", "messages.json", "tool_evidence.json",
    "retrieved.json", "format_attempts.json", "specialist_results.json", "ticket.json",
    "stabilization-evaluation.json",
}
TEXT_FILES = {"trace.jsonl", "report.md", "raw.txt", "investigation.txt"}
TICKET_AUDIT = re.compile(r"(?:request|decision|result)-[0-9a-f]{32}\.json")

SECRET_KEY = re.compile(
    r"password|passwd|credential|secret|authorization|(?:api|private|access|client|ssh)[_ -]?key|"
    r"(?:access|refresh|auth|session|bearer)[_ -]?token|^token$|^cookie$|^set-cookie$", re.I,
)
PRIVATE_BLOCK = re.compile(
    r"<(?:think|analysis)>[\s\S]*?(?:</(?:think|analysis)>|\Z)|"
    r"-----BEGIN [^-\r\n]*PRIVATE KEY-----[\s\S]*?(?:-----END [^-\r\n]*PRIVATE KEY-----|\Z)", re.I,
)
SECRET_TEXT = re.compile(
    r"""(?ix)
    (\b(?:bearer|basic)[ \t]+)[a-z0-9._~+/=-]{8,}
    |(\b(?:[a-z0-9]+[_-])*(?:password|passwd|api[_-]?key|secret|access[_-]?token|refresh[_-]?token|authorization)
      ["']?\s*[:=]\s*)(?:(?:bearer|basic)\s+)?(?:"[^"\n]*"|'[^'\n]*'|[^\s,;&"'}\]]+)
    |(https?://)[^\s/@:]+:[^\s/@]+@
    |\b(?:sk-(?:proj-)?[A-Za-z0-9_-]{16,}|AKIA[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{20,})\b
    """,
)
# These fields describe security observations and cannot hold credential values.
SECURITY_METADATA = {"credential_access", "suspected_credential_access"}
HIDDEN_KEYS = {"thought", "thoughts", "thought_signature", "reasoning_content", "reasoning", "chain_of_thought"}


def safe_data(value):
    if isinstance(value, dict):
        if value.get("thought") is True or value.get("role") in ("analysis", "reasoning") or value.get("type") in ("reasoning", "thinking"):
            return "[hidden model reasoning]"
        return {
            key: "[redacted]" if SECRET_KEY.search(key) and not (key.casefold() in SECURITY_METADATA and isinstance(item, bool)) else safe_data(item)
            for key, item in value.items() if key.casefold() not in HIDDEN_KEYS
        }
    if isinstance(value, list):
        return [safe_data(item) for item in value]
    if isinstance(value, str):
        value = PRIVATE_BLOCK.sub("[redacted]", value)
        return SECRET_TEXT.sub(lambda match: (next((g for g in match.groups() if g), "") + "[redacted]"), value)
    return value


def obj(value):
    return value if isinstance(value, dict) else {}


def items(value):
    return value if isinstance(value, list) else []


def ids(value):
    return [str(item) for item in items(value) if isinstance(item, (str, int)) and str(item)]


def words(value):
    if value is None or value == "":
        return "Not recorded"
    if isinstance(value, bool):
        return "Yes" if value else "No"
    value = str(value).replace("_", " ")
    return value[:1].upper() + value[1:]


def stamp(value):
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return parsed.astimezone(timezone.utc) if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except (ValueError, OverflowError):
        return None


def alert_host(record):
    return record.get("host") or record.get("asset") or obj(record.get("agent")).get("name")


def record_id(record):
    return str(record.get("id") or record.get("evidence_id") or "")


def seed_label(run):
    if run.seed_id == "AUTH-SIEM-01":
        return "Local authentication" if run.source == "local" else "Indexed authentication"
    if run.seed_id == "R18-01":
        return "Adaptive evidence investigation"
    if run.seed_id == "EVT-002451" and run.source == "recorded":
        return "Recorded Windows credential access"
    return run.seed_id or words(run.meta.get("case_id"))


@dataclass
class Evidence:
    id: str
    versions: list[tuple[str, dict]]
    origins: list[int]

    @property
    def record(self):
        return self.versions[0][1] if self.versions else {}


@dataclass
class Pivot:
    links: list[dict]
    new_ids: list[str]

    @property
    def verified(self):
        return bool(self.new_ids)


@dataclass
class Ticket:
    path: Path
    data: dict
    scope: str
    store: Store

    @property
    def id(self):
        return str(self.data["ticket_id"])

    @property
    def key(self):
        return self.store.qualify(self.id)

    @property
    def attachments(self):
        return [row for row in items(self.data.get("investigations")) if isinstance(row, dict)]

    @property
    def latest(self):
        return next((row for row in self.attachments if row.get("run_id") == self.data.get("run_id")),
                    self.attachments[-1] if self.attachments else {})

    @property
    def provenance(self):
        partition = items(self.data.get("partition"))
        return partition[2] if len(partition) > 2 else self.data.get("data_provenance")

    @property
    def title(self):
        return str(self.data.get("title") or (words(self.latest["verdict"]) if self.latest.get("verdict") else None)
                   or self.data.get("scenario") or self.data.get("incident_id") or self.id)

    @property
    def alerts(self):
        return ids(self.data.get("related_alert_ids"))


class Store:
    def __init__(self, root: Path, namespace=""):
        root = root.expanduser().resolve()
        is_outputs = root.name == "outputs" or (
            not (root / "outputs").exists() and any((root / area).is_dir() for area in SOURCES)
        )
        self.backend = root.parent if root.name == "outputs" else root
        self.outputs = root if is_outputs else root / "outputs"
        self.namespace = namespace
        self.runs: dict[str, Run] = {}
        self.tickets: dict[str, Ticket] = {}
        self.receipts: dict[str, list[dict]] = defaultdict(list)
        self.benchmarks: dict[str, dict] = {}
        self.published_aliases: dict[str, str] = {}
        self.published_ticket_aliases: dict[str, set[str]] = defaultdict(set)
        self.skipped = 0

    @staticmethod
    def approved(path: Path, root: Path):
        try:
            return path.is_relative_to(root) and path.resolve() == path and path.is_file()
        except (OSError, RuntimeError, ValueError):
            return False

    def read(self, path: Path, *, issues=None):
        audit = TICKET_AUDIT.fullmatch(path.name) and path.parent.parent.name == "tickets"
        if (path.name not in JSON_FILES | TEXT_FILES and not audit) or not self.approved(path, self.outputs):
            return None
        try:
            return path.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeError):
            if issues is not None:
                issues.append(f"{path.name} could not be read.")
            return None

    def json(self, path: Path, *, issues=None):
        text = self.read(path, issues=issues)
        if text is None:
            return None
        try:
            return safe_data(json.loads(text))
        except (ValueError, RecursionError):
            if issues is not None:
                issues.append(f"{path.name} contains incomplete or malformed JSON.")
            return None

    def qualify(self, key):
        return f"{self.namespace}/{key}" if self.namespace else key

    def scan(self, published=None):
        self.runs.clear()
        self.tickets.clear()
        self.receipts.clear()
        self.published_aliases.clear()
        self.published_ticket_aliases.clear()
        self.skipped = 0
        benchmarks = self.json(self.outputs / "runtime" / "stabilization-evaluation.json")
        self.benchmarks = {
            row["run"]: row for row in items(benchmarks)
            if isinstance(row, dict) and isinstance(row.get("run"), str)
        }
        for area in SOURCES:
            for path in sorted((self.outputs / area).glob("*/run.json")):
                meta = obj(self.json(path))
                if not isinstance(meta.get("run_id"), str) or not meta["run_id"]:
                    self.skipped += 1
                    continue
                run = Run(self, path.parent, meta)
                canonical = (published or {}).get(run.relative_key)
                if canonical is not None:
                    try:
                        members = ("run.json", "input.json", "trace.jsonl")
                        if all(self.approved(run.path / name, self.outputs)
                               and canonical.store.approved(canonical.path / name, canonical.store.outputs)
                               and (run.path / name).read_bytes() == (canonical.path / name).read_bytes()
                               for name in members):
                            self.published_aliases[run.key] = canonical.key
                            self.add_published_ticket_aliases(run, canonical)
                            continue
                    except OSError:
                        pass
                self.runs[run.key] = run
                for ticket_path in sorted(path.parent.glob("tickets/*/ticket.json")):
                    self.add_ticket(ticket_path, "Experimental")
        for path in sorted((self.outputs / "tickets").glob("*/ticket.json")):
            self.add_ticket(path, "Operational")
        self.runs = dict(sorted(self.runs.items(), key=lambda pair: (pair[1].timestamp or "", pair[0]), reverse=True))
        self.tickets = dict(sorted(self.tickets.items(), key=lambda pair: str(pair[1].data.get("updated_at", "")), reverse=True))
        receipt_root = self.backend / ".lab" / "alert-triggers"
        for path in receipt_root.glob("**/*.json"):
            if not re.fullmatch(r"\d+(?:\.\d+)?\.json", path.name) or not self.approved(path, receipt_root):
                continue
            try:
                row = obj(json.loads(path.read_text(encoding="utf-8-sig")))
            except (OSError, ValueError):
                continue
            if row.get("alert_id"):
                fields = ("trigger_source", "started_utc", "updated_utc", "attempts", "status", "run_status", "model_calls")
                receipt = {key: row[key] for key in fields if key in row}
                receipt["run_directory"] = row.get("run_directory")
                self.receipts[str(row["alert_id"])].append(safe_data(receipt))

    def add_ticket(self, path, scope):
        ticket = obj(self.json(path))
        if isinstance(ticket.get("ticket_id"), str) and ticket["ticket_id"]:
            self.tickets[ticket["ticket_id"]] = Ticket(path, ticket, scope, self)

    def add_published_ticket_aliases(self, run, canonical):
        for path in run.path.glob("tickets/*/ticket.json"):
            ticket_id = obj(self.json(path)).get("ticket_id")
            if not isinstance(ticket_id, str):
                continue
            ticket = canonical.store.tickets.get(ticket_id)
            if (ticket and ticket.path.is_relative_to(canonical.path / "tickets")
                    and canonical.store.approved(ticket.path, canonical.store.outputs)):
                self.published_ticket_aliases[self.qualify(ticket_id)].add(ticket.key)

    def ticket_audit(self, ticket, reference):
        if isinstance(reference, str) and TICKET_AUDIT.fullmatch(reference):
            return self.json(ticket.path.parent / reference)
        return None

    def run_by_id(self, run_id):
        matches = [run for run in self.runs.values() if run.id == run_id]
        return matches[0] if len(matches) == 1 else None

    def ticket_for(self, run):
        ticket = self.tickets.get(run.response.get("ticket_id"))
        if ticket:
            return ticket
        # A path is matched against already-discovered tickets. It is never opened.
        path = str(run.response.get("ticket_path") or "").replace("\\", "/")
        for ticket in self.tickets.values():
            relative = "outputs/" + ticket.path.relative_to(self.outputs).as_posix()
            if path == relative or any(row.get("run_id") == run.id for row in ticket.attachments):
                return ticket
        return None


class Catalog:
    """Index configured backend stores while keeping each lookup within its owner."""

    def __init__(self, roots=None):
        if roots is None:
            roots = [DEFAULT_ROOT.parent / name for name in BACKENDS]
        roots = list(dict.fromkeys(self.artifact_root(root) for root in roots))
        self.stores = [
            Store(root, "" if index == 0 else f"{index}-{root.parent.name if root.name == 'outputs' else root.name}")
            for index, root in enumerate(roots)
        ]
        for index, store in enumerate(self.stores):
            if index and store.backend.name in BACKENDS and sum(
                other.backend.name == store.backend.name for other in self.stores
            ) == 1:
                store.namespace = store.backend.name
        self.runs = {}
        self.tickets = {}
        self.aliases = {}
        self.ticket_aliases = {}
        self.skipped = 0

    @staticmethod
    def artifact_root(root):
        root = root.expanduser().resolve()
        backend = root.parent if root.name == "outputs" else root
        if backend.name == LEGACY_DEEP_AGENT_ROOT and not backend.exists():
            renamed = backend.with_name(DEEP_AGENT_ROOT)
            if renamed.is_dir():
                return renamed / root.relative_to(backend)
        return root

    def resolve_ticket(self, key):
        matches = set(self.ticket_aliases.get(key, ()))
        if key in self.tickets:
            matches.add(key)
        return next(iter(matches)) if len(matches) == 1 else None

    def scan(self):
        published = {}
        for store in reversed(self.stores):
            store.scan(published if store.backend.name == "minimal_soc_lab" else None)
            if store.backend.name == "deepagents_soc":
                published.update((run.relative_key, run) for run in store.runs.values()
                                 if run.meta.get("framework") == "deepagents" and
                                 run.architecture in {"deepagents_single", "deepagents_multi"})
        self.runs = dict(sorted(
            ((key, run) for store in self.stores for key, run in store.runs.items()),
            key=lambda pair: (pair[1].timestamp or "", pair[0]), reverse=True,
        ))
        self.tickets = dict(sorted(
            ((ticket.key, ticket) for store in self.stores for ticket in store.tickets.values()),
            key=lambda pair: str(pair[1].data.get("updated_at", "")), reverse=True,
        ))
        self.aliases = {key: value for store in self.stores for key, value in store.published_aliases.items()}
        self.ticket_aliases = defaultdict(set)
        for store in self.stores:
            for key, targets in store.published_ticket_aliases.items():
                self.ticket_aliases[key].update(targets)
            if store.backend.name == DEEP_AGENT_ROOT:
                self.aliases.update((f"{LEGACY_DEEP_AGENT_ROOT}/{run.relative_key}", run.key)
                                    for run in store.runs.values())
                for ticket in store.tickets.values():
                    self.ticket_aliases[f"{LEGACY_DEEP_AGENT_ROOT}/{ticket.id}"].add(ticket.key)
        self.skipped = sum(store.skipped for store in self.stores)


class Run:
    def __init__(self, store: Store, path: Path, meta: dict):
        self.store, self.path, self.meta = store, path, meta
        self.relative_key = path.relative_to(store.outputs).as_posix()
        self.key = store.qualify(self.relative_key)
        self.id = meta["run_id"]
        self.architecture = str(meta.get("architecture") or "")
        if self.architecture == "omar_deepagents":
            self.architecture = DEEP_AGENT_ROOT
        self.provenance = meta.get("data_provenance")
        self.source = "recorded" if self.provenance == "recorded_lab_telemetry" else str(meta.get("source") or "")
        self.seed_id = str(meta.get("initial_evidence_id") or meta.get("alert_id") or meta.get("archive_event") or "")
        self.response = obj(meta.get("response"))
        self.report_summary = obj(meta.get("report"))
        self.usage = obj(meta.get("usage_summary")) or obj(meta.get("model_usage"))
        self.benchmark = store.benchmarks.get("outputs/" + self.relative_key, {})
        self.issues: list[str] = []
        self._loaded = False
        self._trace_loaded = False
        self.events: dict[int, dict] = {}
        self.parents: dict[int, int] = {}
        self._timestamp = None
        self._timestamp_checked = False

    def json(self, name):
        return self.store.json(self.path / name, issues=self.issues)

    def text(self, name):
        value = self.store.read(self.path / name, issues=self.issues)
        return safe_data(value)

    @property
    def timestamp(self):
        if self._timestamp_checked:
            return self._timestamp
        self._timestamp_checked = True
        found = next((self.meta[key] for key in ("timestamp_utc", "started_utc", "created_at")
                      if stamp(self.meta.get(key))), None)
        if not found:
            path = self.path / "trace.jsonl"
            try:
                if self.store.approved(path, self.store.outputs):
                    with path.open(encoding="utf-8-sig") as stream:
                        for line in stream:
                            try:
                                found = obj(json.loads(line)).get("timestamp_utc")
                            except ValueError:
                                continue
                            if stamp(found):
                                break
            except (OSError, UnicodeError):
                pass
        self._timestamp = stamp(found).isoformat() if stamp(found) else None
        return self._timestamp

    @property
    def case(self):
        return (self.source, str(self.meta.get("dataset") or ""), self.seed_id or str(self.meta.get("case_id") or self.id))

    @property
    def title(self):
        return seed_label(self)

    @property
    def display_title(self):
        if self.title != self.seed_id:
            return self.title
        rule = obj(self.seed.get("rule"))
        return str(rule.get("description") or self.title)

    @property
    def source_label(self):
        return SOURCES.get(self.source, words(self.source))

    @property
    def review(self):
        if self.response.get("decision") == "human_review" or self.response.get("ticket_status") == "review_pending":
            return True
        return False if self.response.get("decision") else None

    @property
    def tokens(self):
        return self.usage.get("total_tokens")

    @property
    def status(self):
        status = self.meta.get("execution_state")
        if status is None and self.meta.get("status") in ("execution_failed", "unavailable"):
            return "failed"
        return status

    @property
    def completeness(self):
        if self._loaded and self.report:
            return self.report.get("investigation_status")
        return self.report_summary.get("investigation_status")

    def load_trace(self):
        if self._trace_loaded:
            return
        self._trace_loaded = True
        text = self.store.read(self.path / "trace.jsonl", issues=self.issues)
        if text is None:
            return
        malformed = 0
        for number, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            try:
                event = obj(json.loads(line))
                if not isinstance(event.get("type"), str):
                    raise ValueError
                for key in (*MODEL_IDS, "delegation_id", "agent", "tool", "stage", "search_ref", "reused_call_id", "previous_error_call_id"):
                    if event.get(key) is not None and not isinstance(event[key], str):
                        event.pop(key)
                if not isinstance(event.get("attempt"), (int, str)):
                    event.pop("attempt", None)
                self.events[number] = obj(safe_data(event))
            except (ValueError, RecursionError):
                malformed += 1
        if malformed:
            self.issues.append(f"trace.jsonl has {malformed} unreadable line(s). Readable events are shown.")

    def load(self):
        if self._loaded:
            return self
        self._loaded = True
        self.load_trace()
        self.input = obj(self.json("input.json"))
        self.initial = obj(self.input.get("initial"))
        self.seeds = [row for row in items(self.initial.get("alerts")) if isinstance(row, dict)]
        self.seed = next((row for row in self.seeds if record_id(row) == self.seed_id),
                         self.seeds[0] if self.seeds else {})
        self.report = obj(self.json("report.json"))
        self.messages = self.json("messages.json")
        self.retrieved = obj(self.json("retrieved.json"))
        self.format_attempts = items(self.json("format_attempts.json"))
        self.specialists = obj(self.json("specialist_results.json"))
        self.tool_results = {
            row["call_id"]: row.get("result") for row in items(self.json("tool_evidence.json"))
            if isinstance(row, dict) and isinstance(row.get("call_id"), str)
        }
        self.calls, self.results, self.delegations, self.searches, self.pivots = {}, {}, {}, {}, {}
        self.empty = obj(self.meta.get("verified_empty_searches"))
        self.evidence: dict[str, Evidence] = {}
        self.index_trace()
        self.index_evidence()
        self.index_pivots()
        return self

    def index_trace(self):
        def unique_events(kinds, key):
            groups = defaultdict(list)
            for number, event in self.events.items():
                if event["type"] in kinds and event.get(key):
                    groups[event[key]].append(number)
            return {value: lines[0] for value, lines in groups.items() if len(lines) == 1}

        self.calls = unique_events(CALL_TYPES, "call_id")
        self.results = unique_events(RESULT_TYPES, "call_id")
        self.delegations = unique_events({"delegation"}, "delegation_id")
        self.searches = unique_events(RESULT_TYPES, "search_ref")
        native = unique_events(set(NATIVE_OPERATIONS.values()), "call_id")
        self.pairs, self.followups = {}, defaultdict(list)
        for number, event in self.events.items():
            delegation = self.delegations.get(event.get("delegation_id"))
            if delegation and delegation < number:
                self.parents[number] = delegation
            if event["type"] in RESULT_TYPES:
                start = self.calls.get(event.get("call_id"))
                if start and start < number and self.results.get(event["call_id"]) == number:
                    call = self.events[start]
                    if all(call.get(key) == event.get(key) for key in ("agent", "delegation_id", "tool")) and (
                        (call["type"] == "python_mcp_call") == (event["type"] == "python_mcp_result")
                    ):
                        self.pair(start, number)
            if event["type"] in NATIVE_OPERATIONS:
                start = native.get(event.get("call_id"))
                if start and start < number and start not in self.pairs:
                    before = self.events[start]
                    if before["type"] == NATIVE_OPERATIONS[event["type"]] and all(
                        before.get(key) == event.get(key) for key in ("agent", "delegation_id", "tool")
                    ):
                        self.pair(start, number)
            if event["type"] == "specialist_result" and delegation and delegation < number:
                start = self.events[delegation]
                if start.get("tool") == event.get("tool") and start.get("call_id") == event.get("call_id"):
                    if delegation not in self.pairs:
                        self.pairs[delegation], self.pairs[number] = number, delegation
            prior = self.calls.get(event.get("previous_error_call_id"))
            prior_result = self.events.get(self.pairs.get(prior), {})
            if prior and prior < number and prior_result.get("status") == "error":
                self.followups[prior].append(number)
        self.index_models()

    def pair(self, start, finish):
        self.parents[finish] = start
        self.pairs[start], self.pairs[finish] = finish, start

    def index_models(self):
        explicit, sequential = defaultdict(list), defaultdict(list)
        for number, event in self.events.items():
            if event["type"] not in MODEL_ENDS | {MODEL_START}:
                continue
            scope = (event.get("agent"), event.get("delegation_id"), event.get("stage"))
            identifier = next(((key, event[key]) for key in MODEL_IDS if event.get(key)), None)
            if identifier is None and event.get("attempt") is not None:
                identifier = ("attempt", event["attempt"])
            if identifier:
                explicit[scope, identifier].append(number)
            elif scope[0]:
                sequential[scope].append(number)

        def pair_if_ordered(lines):
            if len(lines) == 2 and self.events[lines[0]]["type"] == MODEL_START and self.events[lines[1]]["type"] in MODEL_ENDS:
                self.pair(*lines)

        unresolved = set()
        for (scope, _), lines in explicit.items():
            pair_if_ordered(lines)
            if lines[0] not in self.pairs:
                unresolved.add(scope)
        for scope, lines in sequential.items():
            if scope in unresolved:
                continue
            # A completed block is usable only when exactly one invocation was outstanding.
            pending, block = 0, []
            for number in lines:
                kind = self.events[number]["type"]
                if kind == MODEL_START:
                    pending += 1
                elif pending:
                    pending -= 1
                else:
                    continue
                block.append(number)
                if not pending:
                    pair_if_ordered(block)
                    block = []

    def operation(self, key):
        return self.calls.get(key) or self.delegations.get(key)

    def formatting_attempt(self, event):
        if event.get("stage") != "format":
            return {}
        return next((row for row in self.format_attempts if isinstance(row, dict)
                     and row.get("attempt") == event.get("attempt")), {})

    def index_evidence(self):
        def add(record, label, origin=None):
            if not isinstance(record, dict) or not record_id(record):
                return
            key = record_id(record)
            evidence = self.evidence.setdefault(key, Evidence(key, [], []))
            if (label, record) not in evidence.versions:
                evidence.versions.append((label, record))
            if origin and origin not in evidence.origins:
                evidence.origins.append(origin)

        for number, event in self.events.items():
            if event["type"] not in RESULT_TYPES:
                continue
            call = event.get("call_id")
            for row in items(obj(self.tool_results.get(call)).get("records")):
                add(row, "Tool response record", number)
            for key in ids(event.get("evidence_ids")):
                evidence = self.evidence.setdefault(key, Evidence(key, [], []))
                if number not in evidence.origins:
                    evidence.origins.append(number)
        for row in self.seeds:
            add(row, "Initial alert or seed")
        for row in items(self.retrieved.get("context")):
            add(row, "Saved retrieval record")
        for row in items(self.input.get("evidence")):
            add(row, "Normalized input")
        for result in self.specialists.values():
            for row in items(obj(result).get("partial_evidence")):
                add(row, "Specialist evidence projection")

    def index_pivots(self):
        seen = {record_id(row) for row in self.seeds}
        seen_at = {}
        for number, event in self.events.items():
            if event["type"] in RESULT_TYPES:
                seen_at[number] = set(seen)
                seen.update(ids(event.get("evidence_ids")))
        for number, event in self.events.items():
            if event["type"] not in CALL_TYPES or event.get("query_basis") != "retrieved_value":
                continue
            links = [link for link in items(event.get("evidence_dependencies")) if isinstance(link, dict)]
            end = self.pairs.get(number)
            result = self.events.get(end, {})
            new = [key for key in ids(result.get("evidence_ids")) if key not in seen_at.get(end, seen)]
            matched = False
            for link in links:
                prior_call = link.get("from_call_id")
                if not isinstance(prior_call, str):
                    continue
                previous = self.results.get(prior_call)
                if not previous or previous >= number or not link.get("value"):
                    continue
                key = str(link.get("evidence_id"))
                value = str(link["value"]).casefold()
                rows = items(obj(self.tool_results.get(prior_call)).get("records"))
                previous_ids = ids(self.events[previous].get("evidence_ids"))
                matched |= (key in previous_ids and any(
                    isinstance(row, dict) and record_id(row) == key and
                    value in json.dumps(row, ensure_ascii=False).casefold()
                    for row in rows
                ) and value in json.dumps(event.get("arguments"), ensure_ascii=False).casefold())
            self.pivots[number] = Pivot(links, new if matched and result.get("status") == "ok" and end > number else [])

    def counterpart(self, number):
        return self.pairs.get(number)
