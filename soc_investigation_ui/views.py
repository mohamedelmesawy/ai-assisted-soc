"""Shared, read-only viewers for the investigation and comparison pages."""

from collections import defaultdict
from contextlib import contextmanager
import json
import re

from nicegui import ui

from artifact_reader import (ARCHITECTURES, CALL_TYPES, MODEL_ENDS, MODEL_START, PROVENANCE, RESULT_TYPES,
                             alert_host, ids, items, obj, stamp, words)

TOOL_NAMES = {
    "get_local_alert": "Get local alert", "get_local_evidence": "Search local evidence",
    "get_local_endpoint": "Search endpoint events", "get_local_network": "Search network events",
    "get_local_siem": "Search SIEM events", "get_process_tree": "Process tree search",
    "lookup_indicator": "Indicator lookup", "search_techniques": "MITRE ATT&CK search",
    "get_technique": "MITRE ATT&CK technique", "search_network_events": "Network event search",
}
STEP_NAMES = {
    "run_started": ("Run started", "play_circle_outline"),
    "configuration": ("Run configuration", "tune"),
    "mcp_session": ("MCP connection", "link"),
    "python_mcp_call": ("Python retrieval", "download"),
    "python_mcp_result": ("Python retrieval result", "assignment_turned_in"),
    "schema_discovery": ("Schema discovery", "schema"),
    "agent_initialized": ("Agent initialized", "person_outline"),
    "tools_exposed": ("Tools exposed", "build"),
    "model_call_started": ("Model invocation", "memory"),
    "model_call_error": ("Model error", "error_outline"),
    "model_call_finished": ("Model result", "memory"),
    "mcp_call": ("Tool call", "search"),
    "nested_mcp_call": ("Tool call", "search"),
    "mcp_result": ("Tool result", "assignment_turned_in"),
    "delegation": ("Specialist delegation", "account_tree"),
    "specialist_result": ("Specialist result", "fact_check"),
    "planning": ("Native plan", "checklist"),
    "planning_result": ("Plan updated", "checklist"),
    "filesystem_call": ("Virtual filesystem", "folder_open"),
    "filesystem_result": ("Virtual file result", "folder_open"),
    "response_stage": ("Propose response", "assignment"),
    "response_stage_result": ("Staged response", "assignment_turned_in"),
    "duplicate_query": ("Duplicate operation guarded", "repeat"),
    "supervisor_finalization": ("Supervisor finalization", "flag"),
    "execution_budget": ("Execution limit", "timer"),
    "final_response": ("Model response saved", "subject"),
    "investigation_output": ("Investigation summary", "subject"),
    "report_formatting": ("Report formatting", "description"),
    "report_validation": ("Report and evidence validation", "verified"),
    "response_decision": ("Response decision", "confirmation_number"),
    "termination": ("Run ended", "stop_circle"),
}
VALIDATION = (
    ("Execution outcome", "execution"),
    ("Draft outcome", "status"), ("Schema validation", "schema_valid"),
    ("Evidence reference validation", "citations_valid"), ("Verdict consistency", "verdict_consistent"),
    ("Claim-support assessment", "claim_support"), ("Classification review", "classification_review"),
    ("Human validation", "human_validation"),
)


REPORT_REFERENCES = {"findings": "Finding", "timeline": "Timeline entry", "answers": "Question"}


def report_item_title(section, index, row):
    return f"{REPORT_REFERENCES[section]} {row.get('question_id') or index + 1}"


def validation_text(value):
    return "Valid" if value is True else "Invalid" if value is False else "Not recorded"


def fmt_time(value):
    parsed = stamp(value)
    return parsed.strftime("%d %b %Y, %H:%M:%S UTC") if parsed else words(value)


def fmt_seconds(value):
    return f"{value:,.1f} s" if isinstance(value, (float, int)) else "Not recorded"


def fmt_count(value):
    return f"{value:,}" if isinstance(value, int) else "Not recorded"


def tone(value):
    if value is True or value in ("ok", "valid", "completed", "complete", "created", "updated", "existing", "verified"):
        return "good"
    if value is False or value in ("failed", "error", "execution_failed", "invalid_report", "invalid", "unsupported"):
        return "bad"
    if value in ("pending", "needs_review", "review_pending", "human_review", "incomplete", "running"):
        return "warn"
    if value in ("info", "empty", "open", "approval_required"):
        return "info"
    return ""


def badge(value, label=None):
    return ui.label(label or words(value)).classes(f"pill {tone(value)}")


def btn(label, icon=None, action=None):
    return ui.button(label, icon=icon, on_click=action).props("flat dense no-caps color=primary")


def ref(label, action=None, problem=None):
    if problem:
        return ui.label(f"{label} · {problem}").classes("pill bad mono")
    return btn(str(label), action=action).classes("reference").tooltip(str(label))


def notice(message, severity=""):
    ui.label(message).classes(f"notice {severity}")


def subtitle(message):
    ui.label(message).classes("subsection")


def facts(rows, hide_missing=False):
    with ui.element("div").classes("facts"):
        for row in rows:
            name, value, *style = row
            if hide_missing and (value is None or value == ""):
                continue
            ui.label(name).classes("fact-name")
            shown = as_text(value) if isinstance(value, (dict, list)) else str(value) if value is not None and value != "" else "Not recorded"
            label = ui.label(shown).classes("fact-value" + (" mono" if style and style[0] else ""))
            if isinstance(value, str) and len(value) > 20 and "\n" not in value:
                label.tooltip(value)


def pre(text):
    with ui.element("pre"):
        ui.label(text).classes("block")


def as_text(value):
    return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, indent=2)


def large_data(value, label="Saved data", *, expanded=True):
    if value is None:
        notice(f"{label} was not recorded.")
        return
    text = as_text(value) if value != "" else '""'
    def copy():
        ui.clipboard.write(text)
        ui.notify("Copied")
    with ui.row().classes("items-center gap-1 w-full"):
        subtitle(label)
        ui.space()
        btn("Copy JSON" if not isinstance(value, str) else "Copy", "content_copy", copy)
        btn("Expand", "open_in_full", lambda: dialog(label, lambda: pre(text)))
    if expanded:
        pre(text)
    else:
        with ui.expansion("Show saved contents").classes("w-full"):
            pre(text)


def dialog(title, render):
    with ui.dialog() as popup, ui.card().classes("surface p-0 w-full gap-0"):
        with ui.row().classes("panel-head items-center"):
            ui.label(title).classes("section-title mono")
            ui.space()
            btn("Close", "close", popup.close)
        with ui.column().classes("detail").style("max-height: 74vh; overflow: auto"):
            render()
    popup.on("hide", lambda: popup.delete())
    popup.open()
    return popup


@contextmanager
def pane(title, icon=None, actions=None):
    with ui.column().classes("panel"):
        with ui.row().classes("panel-head items-center gap-2"):
            if icon:
                ui.icon(icon, size="17px").classes("section-icon")
            ui.label(title).classes("section-title")
            ui.space()
            if actions:
                actions()
        yield


def tabbed(views, selected=None, on_tab=None):
    @ui.refreshable
    def content():
        with ui.element("div").classes("panel-body").props('tabindex="0"'):
            with ui.column().classes("detail"):
                views[tabs.value]()
    with ui.tabs(value=selected if selected in views else next(iter(views)), on_change=lambda e: (on_tab(e.value) if on_tab else None, content.refresh())).props(
        'dense align="left" mobile-arrows no-caps active-color="primary" indicator-color="primary"'
    ) as tabs:
        for name in views:
            ui.tab(name)
    content()
    return tabs


def step_title(event):
    kind = event["type"]
    title = STEP_NAMES.get(kind, (words(kind), ""))[0]
    tool = event.get("tool")
    if kind == "delegation":
        return f"Delegation · {words(tool)}" if tool else title
    if kind in CALL_TYPES | RESULT_TYPES and tool:
        label = TOOL_NAMES.get(tool, words(tool))
        if kind == "python_mcp_call":
            return f"Python · {label}"
        if kind == "python_mcp_result":
            return "Python result"
        if kind == "mcp_result":
            return "Tool result"
        return label
    if kind == "model_call_started" and event.get("stage") == "format":
        return "Report generation · model invocation"
    return title


def step_type(event):
    if event["type"] == "response_decision" and event.get("retry"):
        return "Response retry"
    return STEP_NAMES.get(event["type"], (words(event["type"]), ""))[0]


def step_status(event):
    if event.get("error"):
        return "error"
    if event.get("type") == "report_validation":
        if False in (event.get("schema_valid"), event.get("citations_valid"), event.get("verdict_consistent")):
            return "invalid"
        if event.get("claim_support_reason"):
            return "needs_review"
        return "valid" if event.get("schema_valid") is True and event.get("citations_valid") is True else None
    return event.get("ticket_status") or event.get("status")


INITIALIZATION = {"run_started", "configuration", "mcp_session", "schema_discovery", "agent_initialized", "tools_exposed"}
REPORTING = {"report_formatting", "report_validation", "final_response", "investigation_output", "response_decision", "termination"}


def step_category(event):
    kind = event["type"]
    if kind in INITIALIZATION or kind.startswith("python_"):
        return "init"
    if kind in REPORTING or event.get("stage") == "format":
        return "report"
    if kind == MODEL_START or kind in MODEL_ENDS:
        return "model"
    if kind in {"delegation", "specialist_result"}:
        return "delegation"
    if kind in CALL_TYPES | RESULT_TYPES | {"duplicate_query", "planning", "planning_result",
                                         "filesystem_call", "filesystem_result", "response_stage",
                                         "response_stage_result"}:
        return "tool"
    return ""


class TraceExplorer:
    def __init__(self, run, on_select):
        self.run = run.load()
        self.on_select = on_select
        self.selected = None
        self.expanded = None
        self.query = ""
        self.kind = None
        self.agent = None
        self.filter = None
        self.tree = None
        self.detail_mode = "compact"

    def highlight(self, number):
        self.selected = number
        if self.tree is None:
            return
        self.tree.props["selected"] = number
        self.tree.props["nodes"] = self.nodes()
        expanded = set(self.tree.props.get("expanded", []))
        parent = self.run.parents.get(number)
        while parent:
            expanded.add(parent)
            parent = self.run.parents.get(parent)
        self.tree.props["expanded"] = self.expanded = sorted(expanded)

    def nodes(self):
        tree = defaultdict(list)
        filtering = self.query or self.kind or self.agent or self.filter
        include = set()
        for number, event in self.run.events.items():
            kind = event["type"]
            paired = self.run.events.get(self.run.counterpart(number), {})
            status = step_status(paired) or step_status(event) if kind in CALL_TYPES | {MODEL_START} else step_status(event)
            if number != self.selected:
                if not filtering and self.detail_mode == "compact" and kind in INITIALIZATION - {"schema_discovery", "tools_exposed"} and not event.get("error"):
                    continue
                text = f"#{number} {step_title(event)} {step_type(event)} {json.dumps(event, ensure_ascii=False)}".casefold()
                if self.query and self.query.casefold() not in text:
                    continue
                if (self.kind and kind != self.kind) or (self.agent and event.get("agent") != self.agent):
                    continue
                if self.filter == "errors" and tone(status) != "bad":
                    continue
                if self.filter == "tools" and kind not in CALL_TYPES | RESULT_TYPES:
                    continue
                if self.filter == "pivots" and number not in self.run.pivots:
                    continue
            include.add(number)
            if related := self.run.counterpart(number):
                include.add(related)
            parent = self.run.parents.get(number)
            while parent:
                include.add(parent)
                parent = self.run.parents.get(parent)
        for number, event in self.run.events.items():
            if number not in include:
                continue
            pivot = self.run.pivots.get(number)
            kind = event["type"]
            paired = self.run.events.get(self.run.counterpart(number), {})
            is_group = kind in CALL_TYPES | {MODEL_START, "delegation"} and bool(paired)
            result = paired if is_group else event
            status = step_status(result) or step_status(event)
            duration = result.get("seconds")
            count = result.get("returned_record_count")
            if count is None and status == "empty" and result.get("total_matches") == 0:
                count = 0
            usage = obj(result.get("usage"))
            tokens = usage.get("total_tokens", usage.get("total_token_count"))
            measures = [fmt_seconds(duration) if duration is not None else "",
                        f"{count} records" if count is not None else "",
                        f"{fmt_count(tokens)} tok" if tokens is not None else ""]
            label = "Empty result" if status == "empty" else words(status) if status else ""
            if kind in CALL_TYPES and not paired and not status:
                label = "Result not recorded"
            tree[self.run.parents.get(number)].append({
                "id": number, "label": step_title(event), "kind": step_type(event), "category": step_category(event),
                "group": is_group or kind == "delegation", "line": f"#{number}",
                "timestamp": fmt_time(event.get("timestamp_utc")),
                "icon": STEP_NAMES.get(event["type"], ("", "article"))[1],
                "agent": words(event["agent"]) if event.get("agent") else "",
                "status": label, "tone": tone(status),
                "pivot": ("Verified pivot" if pivot.verified else "Unverified pivot") if pivot else "",
                "measure": " · ".join(filter(None, measures)), "children": tree[number],
            })
        return tree[None]

    def show(self):
        if not self.run.events:
            with ui.column().classes("detail"):
                notice("Execution trace unavailable in the recorded artifacts.")
            return
        def select(number):
            if number is None:
                tree.props["selected"] = self.selected
                return
            self.selected = number
            self.on_select(number)
        def open_nodes(nodes, compact=False):
            return [node["id"] for node in nodes if node["children"] and not (
                compact and node["category"] in {"model", "report"} and node["tone"] != "bad"
            )] + [key for node in nodes for key in open_nodes(node["children"], compact)]
        def expand(all_nodes):
            self.expanded = open_nodes(tree.props["nodes"]) if all_nodes else []
            tree.props["expanded"] = self.expanded
        def change(field, value):
            setattr(self, field, value or "")
            tree.props["nodes"] = self.nodes()
            if field == "detail_mode":
                self.expanded = open_nodes(tree.props["nodes"], self.detail_mode == "compact")
                tree.props["expanded"] = self.expanded
                if self.selected:
                    self.highlight(self.selected)
            else:
                expand(True)
            empty.set_visibility(not tree.props["nodes"])

        with ui.column().classes("trace-controls"):
            with ui.element("div").classes("trace-selects"):
                ui.input(placeholder="Search trace", value=self.query, on_change=lambda e: change("query", e.value)).props(
                    'dense outlined debounce="200" aria-label="Search trace"').classes("min-w-0")
                types = sorted({e["type"] for e in self.run.events.values()})
                ui.select({k: STEP_NAMES.get(k, (words(k), ""))[0] for k in types}, value=self.kind or None,
                          label="Step type", clearable=True, on_change=lambda e: change("kind", e.value)).props("outlined dense")
                agents = sorted({e["agent"] for e in self.run.events.values() if isinstance(e.get("agent"), str)})
                ui.select({k: words(k) for k in agents}, value=self.agent or None, label="Agent", clearable=True,
                          on_change=lambda e: change("agent", e.value)).props("outlined dense")
            with ui.row().classes("items-center gap-1 w-full"):
                ui.select({"compact": "Compact", "detailed": "Detailed"}, value=self.detail_mode,
                          on_change=lambda e: change("detail_mode", e.value)).props(
                    'dense borderless options-dense aria-label="Trace detail"').classes("text-xs")
                btn("Expand all", action=lambda: expand(True))
                btn("Collapse all", action=lambda: expand(False))
                ui.space()
                ui.select({"all": "All steps", "errors": "Errors", "tools": "Tool calls", "pivots": "Adaptive pivots"},
                          value=self.filter or "all", on_change=lambda e: change("filter", e.value if e.value != "all" else None)).props(
                    'dense borderless options-dense aria-label="Trace filter"').classes("text-xs")

        with ui.element("div").classes("panel-body").props('tabindex="0"'):
            nodes = self.nodes()
            tree = self.tree = ui.tree(nodes, on_select=lambda e: select(e.value),
                                       on_expand=lambda e: setattr(self, "expanded", e.value)).classes("trace-tree")
            if self.expanded is None:
                self.expanded = open_nodes(nodes, self.detail_mode == "compact")
            tree.props["expanded"] = self.expanded
            if self.selected is not None:
                tree.props["selected"] = self.selected
            tree.add_slot("default-header", """
                <div class="trace-row" :class="[props.node.category, {group: props.node.group}]" :title="props.node.line + ' · ' + props.node.kind + ' · ' + props.node.timestamp">
                  <span class="trace-line mono">{{ props.node.line }}</span>
                  <i class="material-icons" aria-hidden="true">{{ props.node.icon }}</i>
                  <span class="trace-name">{{ props.node.label }}</span>
                  <span v-if="props.node.agent" class="trace-agent">{{ props.node.agent }}</span>
                  <span v-if="props.node.pivot" class="pill pivot">{{ props.node.pivot }}</span>
                  <span v-if="props.node.status" class="pill" :class="props.node.tone">{{ props.node.status }}</span>
                  <span v-if="props.node.measure" class="trace-number">{{ props.node.measure }}</span>
                </div>
            """)
            empty = ui.label("No trace steps match these filters.").classes("notice m-2").style("width: calc(100% - 16px)")
            empty.set_visibility(not nodes)


class RunViews:
    def __init__(self, run, select_step, open_run, open_ticket, show_report=None):
        self.run = run.load()
        self.select_step = select_step
        self.open_run = open_run
        self.open_ticket = open_ticket
        self.show_report = show_report
        self.report_target = None

    def evidence_link(self, key):
        if key in ids(self.run.meta.get("citations_not_observed")):
            ref(key, problem="evidence ID not observed by validation")
        elif key not in self.run.evidence:
            ref(key, problem="reference payload not recorded")
        else:
            ref(key, lambda: self.evidence_dialog(key))
            if not self.run.evidence[key].versions:
                ui.label("Record payload not saved").classes("caption")

    def evidence_dialog(self, key):
        evidence = self.run.evidence.get(key)
        if not evidence:
            notice("The recorded evidence reference has no matching payload.")
            return
        def render():
            record = evidence.record
            facts((
                ("Source", record.get("source") or PROVENANCE.get(record.get("provenance"), words(record.get("provenance"))) if record else None),
                ("Event timestamp", fmt_time(record.get("timestamp") or record.get("@timestamp"))),
                ("Event category", record.get("kind") or record.get("group")),
                ("Host / entity", alert_host(record) or record.get("domain") or record.get("username")),
            ))
            if evidence.origins:
                subtitle("Retrieval steps")
                with ui.row().classes("gap-2"):
                    for number in evidence.origins:
                        step = self.run.events[number]
                        ref(f"#{number} · {step.get('tool') or step_type(step)}", lambda n=number: go(n))
            for label, row in evidence.versions:
                large_data(row, label, expanded=label == evidence.versions[0][0])
            if not evidence.versions:
                notice("The trace records this ID. The corresponding record payload is unavailable.")
        def go(number):
            popup.close()
            self.select_step(number)
        popup = dialog(key, render)

    def search_link(self, key):
        known = key in self.run.searches or key in self.run.empty
        def open_search():
            if key in self.run.searches:
                self.select_step(self.run.searches[key])
            else:
                dialog(key, lambda: large_data(self.run.empty[key], "Recorded search scope"))
        ref(key, open_search, None if known else "invalid search reference · no verified search recorded").classes("search-reference")

    def references(self, row):
        evidence = ids(row.get("evidence_ids"))
        searches = ids(row.get("search_refs"))
        if evidence or searches:
            with ui.row().classes("gap-1 items-center"):
                if evidence:
                    ui.label("Evidence").classes("caption")
                    for key in evidence:
                        self.evidence_link(key)
                if searches:
                    ui.label("Empty searches").classes("caption")
                    for key in searches:
                        self.search_link(key)

    def initial_facts(self):
        run, seed = self.run, self.run.seed
        rule = obj(seed.get("rule"))
        data = obj(seed.get("data"))
        fields = obj(seed.get("security_fields"))
        if not seed:
            notice("Initial alert unavailable in the recorded artifacts.")
        with ui.row().classes("items-center gap-1"):
            badge("info", PROVENANCE.get(run.provenance, words(run.provenance)))
            if run.seed_id:
                self.evidence_link(run.seed_id)
        facts((
            ("Scenario", run.meta.get("case_id")),
            ("Event type", words(run.meta.get("initial_evidence_type")) if run.meta.get("initial_evidence_type") else None),
            ("Timestamp", fmt_time(seed.get("timestamp") or seed.get("@timestamp")) if seed else None),
            ("Data source", run.source_label), ("Wazuh rule", rule.get("id") or seed.get("rule_id"), True),
            ("Rule description", rule.get("description")), ("Host", alert_host(seed)),
            ("Username", seed.get("username") or fields.get("username") or data.get("dstuser") or data.get("srcuser")),
            ("Source address", seed.get("source_ip") or fields.get("source_ip") or data.get("srcip"), True),
            ("Destination", seed.get("destination_ip") or fields.get("destination_ip") or data.get("dstip"), True),
            ("Category", seed.get("kind") or seed.get("group")),
        ), hide_missing=True)
        if run.initial.get("task"):
            subtitle("Investigation objective")
            ui.label(run.initial["task"]).classes("wrap")
        if description := seed.get("message") or seed.get("full_log") or seed.get("log_excerpt"):
            subtitle("Observed input")
            ui.label(description).classes("wrap mono")
        if run.store.receipts.get(run.seed_id):
            with ui.expansion("Watcher receipt").classes("w-full"):
                large_data(run.store.receipts[run.seed_id], "Recorded watcher status")
        if run.initial.get("questions"):
            with ui.expansion("Investigation questions").classes("w-full"):
                facts(list(obj(run.initial["questions"]).items()))

    def initial_evidence(self):
        keys = dict.fromkeys([
            *[str(row.get("id") or row.get("evidence_id")) for row in self.run.seeds],
            *[str(row.get("id") or row.get("evidence_id")) for row in items(self.run.input.get("evidence")) if isinstance(row, dict)],
        ])
        available = [key for key in keys if key in self.run.evidence]
        if not available:
            notice("No initial evidence records are available.")
        for key in available:
            row = self.run.evidence[key].record
            with ui.column().classes("record"):
                self.evidence_link(key)
                ui.label(str(row.get("message") or row.get("kind") or alert_host(row) or fmt_time(row.get("timestamp")))).classes("wrap text-xs")

    def initial(self):
        tabbed({
            "Summary": self.initial_facts, "Initial evidence": self.initial_evidence,
            "Raw input": lambda: large_data(self.run.input, "Initial input"),
            "Model messages": lambda: large_data(self.run.messages, "Saved model messages"),
        })

    def evidence(self):
        @ui.refreshable
        def records(query=""):
            run = self.run
            query = query.casefold().strip()
            matching = [row for row in run.evidence.values()
                        if not query or query in (row.id + as_text(row.record)).casefold()]
            if not matching:
                notice("No evidence records match this search." if query else "No evidence records were saved.")
            for evidence in matching:
                row = evidence.record
                with ui.column().classes("record"):
                    with ui.row().classes("gap-2 items-center"):
                        self.evidence_link(evidence.id)
                        if category := row.get("kind") or row.get("group"):
                            badge(category)
                    details = [value for value in (
                        row.get("source") or PROVENANCE.get(row.get("provenance")),
                        fmt_time(row.get("timestamp") or row.get("@timestamp")) if row.get("timestamp") or row.get("@timestamp") else None,
                        alert_host(row),
                        self.run.events[evidence.origins[0]].get("tool") if evidence.origins else None,
                    ) if value]
                    if details:
                        ui.label(" · ".join(map(str, details))).classes("inline-meta")
        ui.input(placeholder="Search evidence by ID or content", on_change=lambda e: records.refresh(e.value or "")).props(
            'dense outlined debounce="180" aria-label="Search evidence"').classes("w-full")
        if self.run.empty:
            with ui.expansion(f"Verified empty searches ({len(self.run.empty)})").classes("w-full"):
                for key, search in self.run.empty.items():
                    with ui.column().classes("record"):
                        self.search_link(key)
                        facts((("Tool", obj(search).get("tool"), True), ("Status", words(obj(search).get("status"))),
                               ("Total matches", obj(search).get("total_matches"))))
                notice("Zero matches apply to the recorded search scope and available telemetry.")
        subtitle(f"Evidence records ({len(self.run.evidence)})")
        records()

    def step(self, number, selected="Overview"):
        run = self.run
        event = run.events.get(number)
        if not event:
            with ui.column().classes("detail"):
                notice("Select a trace step to inspect its saved details.")
            return
        kind = event["type"]
        paired_line = run.counterpart(number)
        paired = run.events.get(paired_line, {})
        is_tool = kind in CALL_TYPES | RESULT_TYPES
        is_model = kind in MODEL_ENDS | {MODEL_START}
        is_delegation = kind in {"delegation", "specialist_result"}
        call_event = paired if kind in RESULT_TYPES or kind in MODEL_ENDS or kind == "specialist_result" else event
        result = paired if kind in CALL_TYPES | {MODEL_START, "delegation"} else event
        pivot_line = paired_line if kind in RESULT_TYPES else number
        pivot = run.pivots.get(pivot_line)
        payload = run.tool_results.get(event.get("call_id")) if is_tool else None
        search = result.get("search_ref")
        scope = obj(run.empty.get(search)).get("scope")
        queries = result.get("backend_queries") or obj(payload).get("backend_queries")
        attempt = run.formatting_attempt(event)
        problems = result.get("error") or event.get("error") or attempt.get("error")
        arguments = call_event.get("arguments")

        def link(line, label=None):
            if line in run.events:
                ref(f"{label or step_title(run.events[line])} · #{line}", lambda: self.select_step(line))

        def call_links(row):
            for key, label in (("previous_error_call_id", "Previous failed call"), ("reused_call_id", "Reused operation")):
                reference = row.get(key)
                if reference:
                    target = run.operation(reference)
                    if target:
                        link(target, label)
                    else:
                        facts(((label, reference, True),))
            for line in run.followups.get(pivot_line, []):
                followup = run.events[line]
                outcome = run.events.get(run.counterpart(line), {})
                label = "Correction" if followup.get("query_basis") == "corrected_after_error" else "Follow-up"
                outcome_status = step_status(outcome)
                link(line, f"{label} · {words(outcome_status)}" if outcome_status else label)

        def tool_summary():
            if problems:
                notice(str(problems), "bad")
            with ui.row().classes("gap-2 items-center"):
                if search:
                    ui.label(f"Successful zero-match search · {search}").classes("subsection mono")
                call_links(call_event)
            facts((
                ("Tool", event.get("tool"), True),
                ("Search status", "Empty result" if result.get("status") == "empty" else words(result["status"]) if result.get("status") else None),
                ("Total matches", result.get("total_matches")),
                ("Records returned", result.get("returned_record_count")),
                ("Backend index", result.get("index"), True),
                ("Duration", fmt_seconds(result.get("seconds"))),
            ), hide_missing=True)
            self.references(result)
            if problems or selected == "Arguments":
                large_data(arguments, "Actual arguments")
            elif arguments is not None:
                with ui.expansion("Actual arguments").classes("w-full"):
                    large_data(arguments, "Tool arguments")
            if scope is not None:
                with ui.expansion("Recorded search scope").classes("w-full"):
                    large_data(scope, "Scope")
            if result.get("unavailable"):
                facts((("Recorded limitations", result["unavailable"]),))
            if kind in CALL_TYPES and not paired:
                notice("A matching tool result was not recorded.")

        def model_overview():
            facts((
                ("Model", event.get("model") or run.meta.get("model"), True),
                ("Recorded stage", words(event["stage"]) if event.get("stage") else None),
                ("Attempt", event.get("attempt")),
                ("Response format", call_event.get("response_format"), True),
                ("Duration", fmt_seconds(result.get("seconds"))),
                ("Finish reason", attempt.get("finish_reason") or result.get("finish_reason") or direct_response().get("finish_reason")),
                ("Schema validation", validation_text(attempt["schema_valid"]) if "schema_valid" in attempt else None),
            ), hide_missing=True)
            if problems:
                notice(str(problems), "bad")
            if result.get("usage") is not None:
                subtitle("Recorded usage")
                facts([(words(key), value) for key, value in obj(result["usage"]).items()])
            if kind == MODEL_START and run.meta.get("effective_model_configuration") is not None:
                with ui.expansion("Recorded run model configuration").classes("w-full"):
                    large_data(run.meta["effective_model_configuration"], "Model configuration")
            if kind in MODEL_ENDS and not paired:
                notice("A matching model invocation could not be established from the trace.")

        def direct_response():
            if is_model and run.architecture == "direct" and result.get("type") == "model_call_finished":
                responses = [row for line, row in run.events.items() if line > (paired_line if kind == MODEL_START else number)
                             and row["type"] == "final_response"]
                invocations = sum(row["type"] == MODEL_START for row in run.events.values())
                if invocations == 1 and len(responses) == 1:
                    return responses[0]
            return {}

        def model_input():
            if run.architecture == "direct" and run.messages is not None:
                large_data(run.messages, "Recorded model input")
            elif "tool_history" in call_event:
                notice("The trace records visible tool history for this invocation. The complete model input was not saved.")
                history = items(call_event.get("tool_history"))
                large_data(history, "Visible tool history", expanded=not history)
                for entry in history:
                    row = obj(entry)
                    key = row.get("call_id")
                    if isinstance(key, str):
                        known = run.results.get(key) or run.operation(key)
                        if known:
                            link(known, f"Recorded tool response · {row.get('tool') or key}")
            else:
                notice("Model input was not recorded for this invocation.")

        def model_output():
            saved = attempt.get("raw") if attempt else None
            if direct := direct_response():
                saved = run.text("raw.txt") if direct.get("artifact") == "raw.txt" else None
            large_data(saved, "Recorded model output")

        def delegation_details():
            facts((("Supervisor", call_event.get("agent")), ("Selected specialist", event.get("tool")),
                   ("Duration", fmt_seconds(result.get("seconds")) if result else None)), hide_missing=True)
            large_data(arguments, "Delegation request")
            details = obj(run.specialists.get(event.get("delegation_id")))
            if result.get("reason"):
                notice(str(result["reason"]), "warn" if result.get("status") != "ok" else "")
            for line, child in run.events.items():
                if child["type"] == "execution_budget" and child.get("delegation_id") == event.get("delegation_id") and event.get("delegation_id"):
                    link(line, "Execution limit")
            self.references(result)
            if result.get("response_excerpt") is not None:
                large_data(result["response_excerpt"], "Specialist response excerpt")
            if details:
                large_data(details, "Recorded specialist result", expanded=False)

        def overview():
            ui.label(step_title(event)).classes("section-title")
            status = step_status(result) or step_status(event)
            if status:
                badge(status, "Empty result" if status == "empty" else None)
            if is_tool:
                tool_summary()
            elif is_model:
                model_overview()
            elif is_delegation:
                delegation_details()
            elif kind == "tools_exposed":
                tools = items(event.get("tools"))
                subtitle(f"Available tools ({len(tools)})" if event.get("tools") is not None else "Available tools")
                notice("Tool declarations are capabilities recorded at initialization. Executed operations appear in the trace.")
                if tools:
                    with ui.row().classes("gap-1"):
                        for tool in tools:
                            ui.label(str(tool)).classes("pill info mono")
                elif event.get("tools") is not None:
                    ui.label("No tools were exposed.")
            elif kind == "agent_initialized":
                declarations = next((line for line, row in run.events.items() if line > number and row["type"] == "tools_exposed"
                    and all(row.get(key) == event.get(key) for key in ("agent", "delegation_id"))), None)
                link(declarations, "Recorded tools")
                facts((("Provider", run.meta.get("provider")), ("Run model", run.meta.get("model"), True)), hide_missing=True)
            elif kind == "report_validation":
                self.validation(event=event)
            elif kind == "response_decision":
                ticket = run.store.ticket_for(run)
                facts((("Response decision", words(event.get("decision"))),
                       ("Ticket outcome", words(event.get("ticket_status"))),
                       ("Human review", "Pending" if event.get("decision") == "human_review" else None),
                       ("Human approval", words(ticket_approval(ticket)) if ticket and ticket_approval(ticket) else None)),
                      hide_missing=True)
                if event.get("reason"):
                    notice(str(event["reason"]))
                if ticket and event.get("ticket_id") == ticket.id:
                    ref(ticket.id, lambda: self.open_ticket(ticket.key))
            elif kind == "duplicate_query":
                if event.get("reason"):
                    notice(str(event["reason"]))
                facts((("Tool", event.get("tool"), True), ("Prior operation status", event.get("prior_status")),
                       ("Stopped by guard", words(event["termination"]) if "termination" in event else None)), hide_missing=True)
                call_links(event)
                large_data(event.get("arguments"), "Guarded arguments", expanded=False)
            elif kind == "report_formatting":
                if problems:
                    notice(str(problems), "warn")
                facts((("Formatting attempts", event.get("attempts")), ("Model", run.meta.get("model"), True)), hide_missing=True)
                for line, row in run.events.items():
                    if row["type"] == MODEL_START and row.get("stage") == "format":
                        link(line, f"Formatting attempt {row.get('attempt')}")
            else:
                if problems:
                    notice(str(problems), "bad")
                keys = ("trigger", "prompt_version", "search_mode", "skills_mode", "skills", "stage", "attempt",
                        "collections", "read_only", "reason", "limit", "completed_requests", "characters", "finish_reason")
                details = [(words(key), event[key]) for key in keys if event.get(key) is not None]
                if event.get("seconds") is not None:
                    details.append(("Duration", fmt_seconds(event["seconds"])))
                if details:
                    facts(details)
            if pivot:
                badge("verified" if pivot.verified else "incomplete",
                      "Verified adaptive pivot" if pivot.verified else "Adaptive pivot unverified")
                self.dependencies(pivot, call_event)
            with ui.column().classes("step-provenance"):
                facts((
                    ("Trace line", f"#{number}", True), ("Event type", step_type(event)),
                    ("Agent", event.get("agent")), ("Parent agent", event.get("parent_agent")),
                    ("Recorded at", fmt_time(event["timestamp_utc"]) if event.get("timestamp_utc") else None),
                    ("Call ID", event.get("call_id"), True), ("Delegation ID", event.get("delegation_id"), True),
                ), hide_missing=True)
                with ui.row().classes("gap-1"):
                    link(paired_line)
                    parent = run.parents.get(number)
                    if parent != paired_line:
                        link(parent, "Parent step")
            with ui.expansion("Raw Event").classes("w-full"):
                large_data(event, "Recorded trace event")

        def tool_output():
            if search:
                subtitle(f"Successful zero-match search · {search}")
                notice("The result covers the recorded scope and available telemetry.")
            elif problems:
                notice(str(problems), "bad")
            if payload is not None:
                large_data(payload, "Actual tool response", expanded=False)
            elif result:
                notice("The tool response payload was not saved. The recorded result summary follows.")
            large_data(result or None, "Recorded result", expanded=False)
            self.references(result)

        views = {"Overview": overview}
        if is_tool:
            if arguments is not None:
                views["Arguments"] = lambda: large_data(arguments, "Tool arguments")
            if queries or "backend_query_available" in result:
                views["Query"] = lambda: large_data(queries or None, "Recorded backend query")
            if result or payload is not None:
                views["Output"] = tool_output
            if pivot:
                views["Dependencies"] = lambda: self.dependencies(pivot, call_event)
        elif is_model:
            if kind == MODEL_START:
                views["Input"] = model_input
            elif call_event.get("tool_history"):
                views["Tool history"] = model_input
            if kind in MODEL_ENDS or attempt or direct_response():
                views["Output"] = model_output
        elif kind == "report_formatting":
            views["Attempts"] = self.formatting
        elif kind in {"final_response", "investigation_output"}:
            filename = event.get("artifact")
            if filename in ("raw.txt", "investigation.txt"):
                views["Output"] = lambda: large_data(run.text(filename), "Recorded output")
        if len(views) == 1:
            with ui.element("div").classes("panel-body").props('tabindex="0"'):
                with ui.column().classes("detail"):
                    overview()
        else:
            tabbed(views, selected=selected)

    def dependencies(self, pivot, event):
        facts((("Query basis", words(event.get("query_basis"))),))
        for key, label in (("previous_error_call_id", "Previous failed call"), ("reused_call_id", "Reused operation")):
            if event.get(key):
                target = self.run.operation(event[key])
                if target:
                    ref(f"{label} · {event[key]}", lambda n=target: self.select_step(n))
                else:
                    facts(((label, event[key], True),))
        if not pivot:
            history = event.get("tool_history")
            if history:
                large_data(history, "Recorded prior tool responses", expanded=False)
            else:
                notice("Adaptive pivot unavailable for this step.")
            return
        if not pivot.links:
            notice("The trace flags a retrieved-value query. Its prior evidence was not recorded.", "warn")
        for link in pivot.links:
            with ui.column().classes("record"):
                subtitle("Earlier evidence → discovered value")
                if link.get("evidence_id"):
                    self.evidence_link(str(link["evidence_id"]))
                facts((("Field", link.get("field"), True), ("Identifier", link.get("value"), True)))
                previous = self.run.results.get(link.get("from_call_id")) if isinstance(link.get("from_call_id"), str) else None
                if previous:
                    ref(f"Earlier retrieval · #{previous}", lambda n=previous: self.select_step(n))
        if pivot.verified:
            subtitle("Follow-up result → newly returned evidence")
            with ui.row().classes("gap-1"):
                for key in pivot.new_ids:
                    self.evidence_link(key)
        else:
            notice("New evidence from the recorded dependency could not be verified.", "warn")

    def reference_issues(self, rows):
        for value in items(rows):
            issue = obj(value)
            section, index = issue.get("section"), issue.get("item")
            if section not in REPORT_REFERENCES or not isinstance(index, int) or index < 0:
                continue
            entries = items(self.run.report.get(section))
            row = obj(entries[index]) if index < len(entries) else {}
            kind = issue.get("support_type")
            evidence, searches = ids(row.get("evidence_ids")), ids(row.get("search_refs"))
            if kind == "observation":
                label = "Observation support reference issue"
                reason = ("No supporting evidence ID was cited." if row and not evidence else
                          "The observation cites an empty-search reference." if searches else
                          "The recorded check does not specify a more precise cause.")
            elif kind == "empty_search":
                label = "Empty-search support reference issue"
                if row and not searches:
                    reason = "No empty-search reference was cited."
                elif any(key not in self.run.empty for key in searches):
                    reason = "A cited search reference is outside the recorded verified empty-search list."
                elif evidence:
                    reason = "The answer cites evidence IDs for an empty-search claim."
                else:
                    reason = "The recorded check does not specify a more precise cause."
            elif kind == "limitation":
                label = "Limitation support issue"
                reason = "The backend flagged this limitation. The recorded check does not specify a more precise cause."
            else:
                label = "Recorded support issue"
                reason = "The validation artifact does not identify a more precise cause."
            yield section, index, row, f"{label}. {reason}"

    def validation(self, navigate=None, event=None):
        run = self.run
        checks = run.meta if event is None else event
        rows = [
            (label, validation_text(checks.get(key)) if key in {"schema_valid", "citations_valid", "verdict_consistent"}
             else words(checks[key]))
            for label, key in VALIDATION if checks.get(key) is not None
        ]
        if event is None:
            rows += [("Backend execution state", words(run.status)),
                     ("Model-reported investigation completeness", words(run.completeness)),
                     ("Human review required", words(run.review)),
                     ("Final review or ticket outcome", words(run.response.get("ticket_status")))]
        if rows:
            facts(rows)
        if reason := checks.get("claim_support_reason"):
            notice(f"Claim-support assessment · {reason}", "warn")
        errors = checks.get("support_reference_errors") if event is None else event.get("support_errors")
        for section, index, row, message in self.reference_issues(errors):
            label = report_item_title(section, index, row)
            with ui.column().classes("record report-issue"):
                subtitle(label)
                notice(message, "bad")
                if text := row.get("text"):
                    ui.label(str(text)).classes("report-copy wrap")
                    self.references(row)
                if row:
                    action = navigate or self.open_report_item
                    btn(f"Open {label} in report", "arrow_forward", lambda s=section, i=index: action(s, i))
        if event is None and isinstance(run.meta.get("citations_not_observed"), list):
            unobserved = ids(run.meta["citations_not_observed"])
            if unobserved:
                with ui.row().classes("items-center gap-1"):
                    for key in unobserved:
                        self.evidence_link(key)
            else:
                ui.label("No unobserved evidence IDs were reported by validation.").classes("caption")
        verified = run.empty if event is None else obj(event.get("verified_empty_searches"))
        if verified:
            with ui.row().classes("gap-2 items-center"):
                subtitle("Verified empty searches")
                for key in verified:
                    self.search_link(key)
        if event is None:
            if run.response.get("reason"):
                notice(run.response["reason"], "warn" if run.review else "")
            for field, label in (("first_parse_error", "Initial parse error"), ("report_format_error", "Formatting error"),
                                 ("termination_reason", "Termination reason"), ("error", "Execution error")):
                if run.meta.get(field):
                    facts(((label, run.meta[field]),))
            for issue in dict.fromkeys(run.issues):
                notice(issue, "warn")
        mappings = checks.get("attack_mapping_validation") if event is None else event.get("attack_mappings")
        if mappings:
            with ui.expansion("ATT&CK mapping validation").classes("w-full"):
                large_data(mappings, "Recorded mapping assessment")

    def open_report_item(self, section, index):
        self.report_target = (section, index)
        if self.show_report:
            self.show_report()
        else:
            dialog("Structured report", self.structured)

    def structured(self):
        run, report = self.run, self.run.report
        if not report:
            notice("Structured report was not recorded. Raw output and Validation show the saved outcome.", "warn")
            return
        if run.meta.get("claim_support_reason"):
            notice(run.meta["claim_support_reason"], "warn")
        if run.meta.get("citations_valid") is False:
            notice("Evidence reference validation failed. Affected report items are marked below when identified.", "bad")
        assessment = obj(report.get("assessment"))
        summary = report.get("executive_summary")
        fields = ("classification", "detection_status", "compromise_status", "investigation_status")
        machine_summary = isinstance(summary, str) and "|" in summary and (
            [part.strip() for part in summary.split("|")] == [report.get(key) for key in fields]
        )
        if summary:
            ui.label("Executive summary").classes("report-heading")
            if machine_summary:
                facts([(label, words(report.get(key))) for label, key in zip(
                    ("Model-reported verdict", "Detection assessment", "Compromise status", "Model-reported completeness"), fields
                )])
            else:
                ui.label(str(summary)).classes("report-copy wrap")
        ui.label("Security assessment").classes("report-heading")
        facts((("Model-reported verdict", words(report["classification"]) if report.get("classification") and not machine_summary else None),
               ("Severity", assessment.get("severity")), ("Confidence", assessment.get("confidence")),
               ("Compromise", words(report["compromise_status"]) if report.get("compromise_status") else None),
               ("Model-reported completeness", words(run.completeness)),
               ("Backend execution state", words(run.status)),
               ("Detection assessment", words(report["detection_status"]) if report.get("detection_status") else None),
               ("Security behavior", report.get("security_behavior"))), hide_missing=True)
        sections = [
            ("Findings", "findings", report.get("findings")), ("Timeline", "timeline", report.get("timeline")),
            ("Investigation questions", "answers", report.get("answers")), ("Indicators", "iocs", report.get("iocs")),
            ("MITRE ATT&CK mappings", "attack_mappings", report.get("attack_mappings")),
            ("Limitations and missing evidence", "uncertainties", report.get("uncertainties")),
            ("Missing evidence", "missing_evidence", assessment.get("missing_evidence")),
            ("Recommendations", "detection_suggestions", report.get("detection_suggestions")),
            ("Containment", "containment", report.get("containment")), ("Recovery", "recovery", report.get("recovery")),
        ]
        errors = {(section, index): message for section, index, _, message
                  in self.reference_issues(run.meta.get("support_reference_errors"))}
        target = self.report_target
        self.report_target = None
        focused = None
        for label, key, entries in sections:
            if not entries:
                continue
            ui.label(label).classes("report-heading")
            for index, entry in enumerate(entries if isinstance(entries, list) else [entries]):
                row = obj(entry)
                with ui.column().classes("record report-record").props('tabindex="-1"') as card:
                    if target == (key, index):
                        focused = card
                        card.classes("report-focus")
                    if key in REPORT_REFERENCES or row.get("technique_id"):
                        subtitle(str(row.get("technique_id") or report_item_title(key, index, row)))
                    if issue := errors.get((key, index)):
                        notice(issue, "bad")
                    if row:
                        if row.get("timestamp"):
                            ui.label(fmt_time(row["timestamp"])).classes("caption")
                        content = row.get("text") or row.get("description") or row.get("name")
                        if content:
                            ui.label(str(content)).classes("report-copy wrap")
                        details = [(words(k), v) for k, v in row.items()
                                   if k not in {"question_id", "technique_id", "timestamp", "evidence_ids", "search_refs", "text", "description", "name"} and v is not None]
                        if details:
                            facts(details)
                        self.references(row)
                        if row.get("support_type") == "limitation":
                            badge("info", "Recorded investigation limitation")
                    else:
                        ui.label(str(entry)).classes("report-copy wrap" + (" mono" if key == "iocs" else ""))
        if run.response:
            ui.label("Response decision").classes("report-heading")
            facts((("Decision", words(run.response.get("decision"))),
                   ("Final review or ticket outcome", words(run.response.get("ticket_status")))))
            if run.response.get("reason"):
                ui.label(str(run.response["reason"])).classes("report-copy wrap")
        if focused:
            ui.run_javascript(f"setTimeout(() => {{ const el = document.getElementById({json.dumps(focused.html_id)}); el?.scrollIntoView({{block: 'center'}}); el?.focus({{preventScroll: true}}); }}, 120)")

    def formatting(self):
        run = self.run
        if not run.format_attempts:
            notice("Separate formatting attempts were not recorded.")
        for attempt in run.format_attempts:
            row = obj(attempt)
            subtitle(f"Formatting attempt {row.get('attempt')}")
            starts = [(line, event) for line, event in run.events.items() if event["type"] == MODEL_START
                      and event.get("stage") == "format" and event.get("attempt") == row.get("attempt")]
            start_line, started = starts[0] if len(starts) == 1 else (None, {})
            result = run.events.get(run.counterpart(start_line), {})
            usage = obj(result.get("usage"))
            facts((("Model", started.get("model") or run.meta.get("model"), True),
                   ("Response format", started.get("response_format"), True),
                   ("Schema validation", validation_text(row.get("schema_valid"))),
                   ("Duration", fmt_seconds(result["seconds"]) if result.get("seconds") is not None else None),
                   ("Total tokens", usage.get("total_tokens", usage.get("total_token_count"))),
                   ("Finish reason", row.get("finish_reason")), ("Recovery", row.get("recovery")),
                   ("Verdict preserved", words(row["verdict_preserved"]) if "verdict_preserved" in row else None)),
                  hide_missing=True)
            if start_line:
                ref(f"Model invocation · #{start_line}", lambda n=start_line: self.select_step(n))
            if row.get("error"):
                notice(str(row["error"]), "warn")
            large_data(row.get("raw"), "Recorded formatting output", expanded=False)

    def report(self, selected="Structured", on_tab=None):
        def markdown():
            value = self.run.text("report.md")
            if not value:
                notice("Original Markdown was not recorded.")
                return
            value = value.replace("<", "&lt;")
            value = re.sub(r"!?\[([^\]\n]*)\]\([^\r\n]*?\)", r"\1", value)
            ui.markdown(value, sanitize=True, extras=["fenced-code-blocks", "tables"]).classes("markdown-read")

        def navigate(section, index):
            self.report_target = (section, index)
            tabs.value = "Structured"

        def raw():
            large_data(self.run.text("raw.txt"), "Saved raw output")
            if self.run.report:
                with ui.expansion("Saved structured report").classes("w-full"):
                    large_data(self.run.report, "Recorded report JSON")

        tabs = tabbed({
            "Structured": self.structured, "Original Markdown": markdown, "Raw output": raw,
            "Validation": lambda: self.validation(navigate), "Formatting": self.formatting,
        }, selected, on_tab)

    def ticket(self):
        run = self.run
        ticket = run.store.ticket_for(run)
        with ui.row().classes("items-center gap-2"):
            badge(run.response.get("ticket_status"))
            if ticket:
                btn("Open in Tickets", "open_in_new", lambda: self.open_ticket(ticket.key))
        if run.response.get("reason"):
            notice(str(run.response["reason"]), "warn" if run.review else "")
        if run.meta.get("initial_response") and run.meta["initial_response"] != run.response:
            facts((("Initial outcome", words(obj(run.meta["initial_response"]).get("ticket_status"))),
                   ("Latest outcome", words(run.response.get("ticket_status")))))
        if ticket:
            def open_evidence(linked, key):
                if linked.key == run.key:
                    self.evidence_dialog(key)
                else:
                    self.open_run(linked.key, evidence=key)
            ticket_details(ticket, run.store, self.open_run, open_evidence)
        elif run.response.get("ticket_id"):
            notice("The referenced ticket file is unavailable.", "warn")
        elif not run.response:
            notice("No response decision was recorded for this run.")
        else:
            notice("No ticket is linked to this investigation.")


def ticket_approval(ticket):
    data = ticket.data
    recorded = data.get("approval_status") or next(
        (obj(entry).get("status") for entry in reversed(items(data.get("response_history")))
         if obj(entry).get("status") in ("approved", "denied")), None
    )
    return recorded or (data["response_status"] if data.get("response_status") in
                        {"proposed", "approved", "denied", "approval_required", "pending"} else None)


def ticket_details(ticket, store, open_run, open_evidence=None):
    latest, data = ticket.latest, ticket.data
    history = items(data.get("response_history"))
    approval = ticket_approval(ticket)
    subtitle(ticket.title)
    if data.get("incident_id"):
        ui.label(f"Incident {data['incident_id']}").classes("mono caption")
    with ui.row().classes("items-center gap-1"):
        ui.label(ticket.id).classes("mono caption")
        badge(data.get("status"))
        badge(ticket.scope)
    facts((
        ("Verdict", words(latest.get("verdict"))), ("Severity", words(latest.get("severity"))),
        ("Compromise", words(latest.get("compromise_status"))), ("Confidence", words(latest.get("confidence"))),
        ("Created", fmt_time(data.get("created_at") or data.get("time"))), ("Updated", fmt_time(data.get("updated_at"))),
        ("Provenance", PROVENANCE.get(ticket.provenance, words(ticket.provenance))),
        ("Response status", words(data.get("response_status"))), ("Human approval", words(approval)),
    ))
    if latest.get("summary"):
        subtitle("Incident summary")
        ui.label(str(latest["summary"])).classes("wrap")
    subtitle("Related alerts")
    if not ticket.alerts:
        notice("No related alert IDs are recorded.")
    for alert in ticket.alerts:
        attach = next((row for row in ticket.attachments if row.get("initial_evidence_id") == alert), {})
        linked = store.run_by_id(attach.get("run_id"))
        if linked:
            ref(alert, lambda key=linked.key: open_run(key))
        else:
            ui.label(alert).classes("mono")
    subtitle("Related investigations")
    with ui.element("div").classes("ticket-attachments"):
        for row in ticket.attachments:
            run = store.run_by_id(row.get("run_id"))
            with ui.column().classes("record"):
                if run:
                    ref(f"{ARCHITECTURES.get(run.architecture, words(run.architecture))} · {run.id}", lambda key=run.key: open_run(key))
                else:
                    ui.label(words(row.get("run_id"))).classes("mono")
                facts((("Initial evidence", row.get("initial_evidence_id"), True), ("Verdict", words(row.get("verdict"))),
                       ("Compromise", words(row.get("compromise_status"))), ("Completeness", words(row.get("investigation_status")))))
                keys = ids(row.get("evidence_ids"))
                if keys:
                    with ui.row().classes("gap-1"):
                        for key in keys:
                            if run and open_evidence:
                                ref(key, lambda k=key, linked=run: open_evidence(linked, k))
                            elif run:
                                ref(key, lambda k=key, linked=run: open_run(linked.key, evidence=k))
                            else:
                                ui.label(key).classes("mono caption")
                sections = [("Follow-up and missing information", row.get("follow_up"))]
                recommendations = row.get("recommendations")
                if isinstance(recommendations, dict):
                    sections.extend((f"{words(kind)} recommendations", values) for kind, values in recommendations.items())
                else:
                    sections.append(("Recommendations", recommendations))
                for name, values in sections:
                    if values:
                        subtitle(name)
                        for value in values if isinstance(values, list) else [values]:
                            ui.label(str(value)).classes("wrap text-xs")
    subtitle("Ticket history")
    operations = []
    attached_ids = {row.get("run_id") for row in ticket.attachments}
    for run in store.runs.values():
        if run.id not in attached_ids and run.response.get("ticket_id") != ticket.id:
            continue
        run.load_trace()
        for event in run.events.values():
            if event.get("type") == "response_decision" and event.get("ticket_id") == ticket.id:
                operations.append((str(event.get("timestamp_utc") or ""), run, event))
    if not operations:
        notice("No ticket operation events were saved. The ticket timestamps appear above.")
    for when, run, event in sorted(operations, key=lambda row: row[0]):
        with ui.row().classes("items-center gap-2"):
            badge(event.get("ticket_status"))
            ui.label(fmt_time(when)).classes("caption")
            ref(run.id, lambda key=run.key: open_run(key))
    subtitle("Response history")
    if not history:
        notice("No response history entries are recorded.")
    for entry in history:
        entry = obj(entry)
        with ui.column().classes("record"):
            facts((("Status", words(entry.get("status"))), ("Time", fmt_time(entry.get("time")))))
            if artifact := entry.get("artifact"):
                large_data(store.ticket_audit(ticket, artifact), "Saved response record", expanded=False)
