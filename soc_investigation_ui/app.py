"""Local NiceGUI workbench for saved Agentic SOC investigations."""

from __future__ import annotations

import argparse
from collections import Counter
import json
import os
from pathlib import Path
from urllib.parse import urlencode

from nicegui import ui

from artifact_reader import ARCHITECTURES, BACKENDS, CALL_TYPES, MODEL_START, PROVENANCE, Catalog, words
from views import (RunViews, TraceExplorer, badge, btn, dialog, fmt_count, fmt_seconds, fmt_time,
                   notice, pane, ticket_details, validation_text)

TITLE = "Agentic SOC Workbench"
STYLE = Path(__file__).with_name("style.css").read_text(encoding="utf-8-sig")
ROOTS = None
NAV = {"Overview": "/", "Investigations": "/investigations", "Tickets": "/tickets", "Compare": "/compare"}
BASELINE_ARCHITECTURES = ("direct", "single", "multi")
ARCH_SHORT = {"direct": "Direct", "single": "Single", "multi": "Multi",
              "deepagents_single": "Deep Agents Single", "deepagents_multi": "Deep Agents Multi"}



def architecture(key):
    return ARCHITECTURES.get(key, words(key))


def open_run(key, evidence=None):
    params = {"run": key}
    if evidence:
        params["evidence"] = evidence
    ui.navigate.to(f"/investigations?{urlencode(params)}")


def open_ticket(key):
    ui.navigate.to(f"/tickets?{urlencode({'ticket': key})}")


def title(label, description):
    with ui.column().classes("gap-1 w-full"):
        ui.label(label).classes("page-title")
        ui.label(description).classes("page-subtitle")


def select(label, options, value, change):
    def choose(event):
        if event.value is not None:
            tooltip.set_text(str(options.get(event.value, event.value)))
            change(event.value)

    control = ui.select(options, label=label, value=value, with_input=True, on_change=choose).props(
        f'outlined dense options-dense aria-label="{label}"').classes("w-full min-w-0")
    tooltip = ui.tooltip(str(options.get(value, value)))
    tooltip.props["target"] = f"#{control.html_id}"
    return control


def table(columns, rows, open_row, page_size=8):
    headings = [{"name": name, "label": label, "field": name, "align": "left", "sortable": True,
                 "headerStyle": f"width:{width}"} for name, label, width in columns]
    grid = ui.table(columns=headings, rows=rows, row_key="key", pagination={"rowsPerPage": page_size}).classes(
        "data-table").props('dense flat :rows-per-page-options="[5,8,15,30]"')
    grid.on("rowClick", lambda event: open_row(event.args), js_handler="(_event, row) => emit(row.key)")
    if rows and "incident_id" in rows[0]:
        grid.add_slot("body-cell-title", '''<q-td :props="props"><div>{{ props.value }}</div>
            <div class="mono caption">{{ props.row.incident_id }}</div></q-td>''')
    return grid


def ticket_rows(store):
    return [{"key": ticket.key, "id": ticket.id, "title": ticket.title, "incident_id": ticket.data.get("incident_id"),
             "scope": ticket.scope, "backend": backend_label(ticket.store),
             "verdict": words(ticket.latest.get("verdict")), "severity": words(ticket.latest.get("severity")),
             "compromise": words(ticket.latest.get("compromise_status")), "status": words(ticket.data.get("status")),
             "alerts": len(ticket.alerts), "runs": len(ticket.attachments),
             "provenance": PROVENANCE.get(ticket.provenance, words(ticket.provenance)),
             "created": fmt_time(ticket.data.get("created_at")), "updated": fmt_time(ticket.data.get("updated_at"))}
            for ticket in store.tickets.values()]


def backend_label(store):
    return BACKENDS.get(store.backend.name, store.backend.name)


class Workbench:
    def __init__(self, page, run_key=None, ticket_id=None, evidence_id=None):
        self.store = Catalog(ROOTS)
        self.store.scan()
        self.page, self.run_key, self.ticket_id = page, self.store.aliases.get(run_key, run_key), ticket_id
        self.evidence_id = evidence_id
        self.run = None
        self.trace = None
        self.views = None
        self.mode = "investigate"
        self.left_open, self.right_open = True, True
        self.split_sizes = {}
        self.inspector = "Step"
        self.step_tab = "Overview"
        self.report_tab = "Structured"
        self.refresh_step = None
        self.compare_case = None
        self.compare_keys = {}
        self.ticket_search = ""
        self.body = None

    def show(self):
        ui.colors(primary="#356ba8", secondary="#566c82")
        ui.add_css(STYLE)
        ui.add_head_html("""<meta http-equiv="Content-Security-Policy" content="object-src 'none'; img-src 'self' data: blob:; base-uri 'self'">""")
        with ui.element("header").classes("topbar"):
            with ui.row().classes("nav-inner"):
                with ui.row().classes("items-center gap-2 no-wrap"):
                    ui.icon("policy", size="22px").classes("brand-icon")
                    ui.label(TITLE).classes("brand")
                with ui.row().classes("nav-links"):
                    for label, path in NAV.items():
                        if label == self.page:
                            ui.link(label, path).classes("nav-link active").props('aria-current="page"')
                        else:
                            ui.link(label, path).classes("nav-link")
                ui.space()
                with ui.row().classes("connection"):
                    self.connection_dot = ui.element("span").classes("dot" if self.store.runs else "dot off")
                    self.connection = ui.label("Local artifacts" if self.store.runs else "No local runs")
                btn("Refresh", "refresh", self.refresh).props('aria-label="Refresh artifacts"').tooltip("Rescan saved runs and tickets")
        with ui.column().classes("page-shell") as self.body:
            self.render()

    def render(self):
        if not any(store.outputs.is_dir() for store in self.store.stores):
            notice("Configured artifact directories are unavailable.", "warn")
        if self.store.skipped:
            notice(f"{self.store.skipped} run(s) have unreadable metadata. Refresh after the backend finishes saving them.", "warn")
        {"Overview": self.overview, "Investigations": self.investigations,
         "Tickets": self.tickets, "Compare": self.compare}[self.page]()

    def redraw(self):
        self.body.clear()
        with self.body:
            self.render()

    def refresh(self):
        inspected = self.trace.selected if self.trace else None
        self.store.scan()
        self.run = None
        self.trace = None
        self.connection.set_text("Local artifacts" if self.store.runs else "No local runs")
        self.connection_dot.classes(remove="off", add="off" if not self.store.runs else "")
        self.refresh_step = inspected
        self.redraw()
        ui.notify(f"{len(self.store.runs)} runs · {len(self.store.tickets)} tickets", type="info")

    def overview(self):
        runs = list(self.store.runs.values())
        tickets = list(self.store.tickets.values())
        title("Overview", "Saved investigation runs, validation outcomes, and incident tickets.")
        architectures = Counter(run.architecture for run in runs)
        metrics = [
            ("Investigation runs", len(runs)),
            *[(architecture(key), architectures[key]) for key in ARCHITECTURES],
            ("Backend completed", sum(run.status == "completed" for run in runs)),
            ("Backend incomplete", sum(run.status == "incomplete" for run in runs)),
            ("Human review required", sum(run.review is True for run in runs)),
            ("Schema-valid reports", sum(run.meta.get("schema_valid") is True for run in runs)),
            ("Evidence references valid", sum(run.meta.get("citations_valid") is True for run in runs)),
            ("Verified adaptive runs", sum(any(p.verified for p in run.load().pivots.values()) for run in runs)),
            ("Open operational tickets", sum(t.scope == "Operational" and t.data.get("status") == "open" for t in tickets)),
            ("Open experimental tickets", sum(t.scope == "Experimental" and t.data.get("status") == "open" for t in tickets)),
        ]
        with ui.element("div").classes("metrics"):
            for label, number in metrics:
                with ui.column().classes("surface metric gap-1"):
                    ui.label(fmt_count(number)).classes("metric-number")
                    ui.label(label).classes("caption")
        with ui.column().classes("surface table-card gap-0"):
            with pane("Recent investigations", "manage_search",
                      lambda: btn("Browse investigations", "arrow_forward", lambda: ui.navigate.to("/investigations"))):
                if not runs:
                    with ui.column().classes("detail"):
                        notice("No investigation runs have been saved.")
                else:
                    columns = [
                        ("title", "Investigation", "16%"), ("date", "Timestamp", "12%"), ("source", "Data source", "7%"),
                        ("arch", "Architecture", "8%"), ("model", "Model", "9%"), ("verdict", "Model-reported verdict", "11%"),
                        ("complete", "Backend state", "8%"), ("schema", "Schema validation", "6%"),
                        ("references", "Evidence reference validation", "8%"),
                        ("ticket", "Review or ticket outcome", "9%"), ("seconds", "Runtime", "6%"),
                    ]
                    rows = []
                    for run in runs:
                        rows.append({
                            "key": run.key, "title": run.display_title, "date": fmt_time(run.timestamp), "source": run.source_label,
                            "arch": architecture(run.architecture), "model": run.meta.get("model") or "Unavailable",
                            "verdict": words(run.report_summary.get("classification")), "complete": words(run.status),
                            "schema": validation_text(run.meta.get("schema_valid")),
                            "references": validation_text(run.meta.get("citations_valid")),
                            "ticket": words(run.response.get("ticket_status")), "seconds": fmt_seconds(run.meta.get("seconds")),
                        })
                    table(columns, rows, open_run, 5)
        with ui.column().classes("surface table-card gap-0"):
            with pane("Recent tickets", "confirmation_number",
                      lambda: btn("Browse tickets", "arrow_forward", lambda: ui.navigate.to("/tickets"))):
                if not tickets:
                    with ui.column().classes("detail"):
                        notice("No tickets have been saved.")
                else:
                    table([("title", "Incident", "25%"), ("scope", "Scope", "13%"), ("status", "Status", "11%"),
                           ("alerts", "Alerts", "9%"), ("runs", "Runs", "9%"), ("updated", "Updated", "33%")],
                          ticket_rows(self.store), open_ticket, 5)

    def investigations(self):
        runs = list(self.store.runs.values())
        if not runs:
            title("Investigations", "Inspect initial input, trace steps, evidence, reports, and tickets.")
            notice("No saved investigation runs were found.")
            return
        active = self.store.runs.get(self.run_key, runs[0])
        if self.run is not active:
            self.run = active.load()
            self.trace = TraceExplorer(active, self.select_step)
            first_tool = next((line for line, row in active.events.items() if row["type"] in CALL_TYPES and active.counterpart(line)), None)
            self.trace.selected = self.refresh_step if self.refresh_step in active.events else first_tool or next(iter(active.events), None)
            self.refresh_step = None
            self.views = RunViews(active, self.select_step, open_run, open_ticket, self.show_structured_report)
        self.run_key = active.key
        with ui.row().classes("w-full items-start justify-between gap-3"):
            with ui.column().classes("gap-1 min-w-0 max-w-full"):
                ui.label(active.display_title).classes("page-title wrap")
                with ui.row().classes("inline-meta"):
                    if active.seed_id:
                        ui.label(active.seed_id).classes("mono")
                        ui.label("·").props('aria-hidden="true"')
                    ui.label(fmt_time(active.timestamp))
                    ui.label("·").props('aria-hidden="true"')
                    ui.label(f"Artifact schema {active.meta.get('artifact_schema_version') or 'unavailable'}")
            with ui.row().classes("items-center gap-1"):
                btn("Workspace", "view_column", lambda: self.set_mode("investigate")).classes(
                    "bg-blue-1" if self.mode == "investigate" else "")
                btn("Review layout", "view_week", lambda: self.set_mode("review")).classes(
                    "bg-blue-1" if self.mode == "review" else "")
        self.run_selectors(runs, active)
        with ui.element("div").classes("surface strip"):
            summary = active.report or active.report_summary
            values = [
                ("Model-reported verdict", words(summary.get("classification")), None),
                ("Compromise", words(summary.get("compromise_status")), summary.get("compromise_status")),
                ("Model-reported completeness", words(active.completeness), active.completeness),
                ("Backend execution state", words(active.status), active.status),
                ("Schema validation", validation_text(active.meta.get("schema_valid")), active.meta.get("schema_valid")),
                ("Evidence reference validation", validation_text(active.meta.get("citations_valid")), active.meta.get("citations_valid")),
                ("Duration", fmt_seconds(active.meta.get("seconds")), None),
                ("Tokens", fmt_count(active.tokens), None),
                ("Review or ticket outcome", words(active.response.get("ticket_status")), active.response.get("ticket_status")),
            ]
            for label, value, state in values:
                with ui.element("div").classes("strip-item"):
                    ui.label(label).classes("caption")
                    with ui.element("div").classes("strip-value"):
                        badge(state, value) if state is not None else ui.label(value)
        if active.issues:
            notice(" ".join(dict.fromkeys(active.issues)), "warn")
        self.workspace()
        if self.evidence_id:
            key, self.evidence_id = self.evidence_id, None
            ui.timer(0.25, lambda: self.views.evidence_dialog(key), once=True)

    def run_selectors(self, runs, active):
        backends = {run.store.namespace: backend_label(run.store) for run in runs}
        all_runs = runs
        runs = [run for run in runs if run.store is active.store]
        sources = {run.source: run.source_label for run in runs}
        scoped = [run for run in runs if run.source == active.source]
        cases = {case_key(run): case_label(run) for run in scoped}
        same_case = [run for run in scoped if run.case == active.case]
        architectures = {run.architecture: architecture(run.architecture) for run in same_case}
        same_arch = [run for run in same_case if run.architecture == active.architecture]
        models = {model_key(run): run.meta.get("model") or "Unavailable" for run in same_arch}
        attempts = [run for run in same_arch if model_key(run) == model_key(active)]
        with ui.element("div").classes("surface controls" + (" multi-backend" if len(backends) > 1 else "")):
            if len(backends) > 1:
                def change_backend(value):
                    matching = [run for run in all_runs if run.store.namespace == value]
                    target = next((run for run in matching if run.case == active.case), matching[0])
                    self.select_run(target.key)
                select("Backend", backends, active.store.namespace, change_backend)
            select("Data source", sources, active.source,
                   lambda value: self.select_run(next(run.key for run in runs if run.source == value)))
            select("Incident or scenario", cases, case_key(active),
                   lambda value: self.select_run(next(run.key for run in scoped if case_key(run) == value)))
            select("Architecture", architectures, active.architecture,
                   lambda value: self.select_run(next(run.key for run in same_case if run.architecture == value)))
            select("Model", models, model_key(active),
                   lambda value: self.select_run(next(run.key for run in same_arch if model_key(run) == value)))
            select("Investigation run", {run.key: run_label(run, index == 0) for index, run in enumerate(attempts)},
                   active.key, self.select_run).classes("mono")

    def select_run(self, key):
        if key == self.run_key or key not in self.store.runs:
            return
        self.run_key = key
        self.inspector = "Step"
        self.step_tab = "Overview"
        self.report_tab = "Structured"
        url = f"/investigations?{urlencode({'run': key})}"
        ui.run_javascript(f"history.replaceState(null, '', {json.dumps(url)})")
        self.redraw()

    def set_mode(self, mode):
        if mode != self.mode:
            self.mode = mode
            self.redraw()

    def select_step(self, number, tab="Overview"):
        self.trace.highlight(number)
        if self.mode != "investigate" or not self.right_open:
            def render():
                with ui.column().classes("panel").style("height:min(65vh,600px)"):
                    self.views.step(number, tab)
            dialog("Trace step", render)
            return
        self.step_tab = tab
        self.inspector = "Step"
        self.inspector_content.refresh()

    def show_structured_report(self):
        self.report_tab = "Structured"
        if self.mode == "investigate" and self.right_open:
            self.inspector = "Report"
            self.inspector_content.refresh()
        else:
            dialog("Structured report", self.views.structured)

    def toggle_panel(self, name):
        setattr(self, name, not getattr(self, name))
        self.redraw()

    def split(self, key, first, second, value, limits):
        with ui.splitter(value=self.split_sizes.get(key, value), limits=limits,
                         on_change=lambda e: self.split_sizes.update({key: e.value})).classes("w-full h-full") as split:
            with split.before:
                first()
            with split.after:
                second()

    def workspace(self):
        def trace_panel(maximized=False):
            def actions():
                if not maximized and self.mode == "investigate":
                    if not self.left_open:
                        btn("Initial input", "first_page", lambda: self.toggle_panel("left_open"))
                    if not self.right_open:
                        btn("Inspector", "last_page", lambda: self.toggle_panel("right_open"))
                btn("", "fullscreen_exit" if maximized else "fullscreen",
                    lambda: self.set_mode(self.return_mode if maximized else self.maximize("trace"))).props(
                    f'aria-label="{"Restore workspace" if maximized else "Maximize trace"}"').tooltip(
                    "Restore workspace" if maximized else "Maximize trace")
            with pane(f"Trace Explorer · {len(self.run.events)} steps", "account_tree", actions):
                self.trace.show()

        def report_panel(maximized=False):
            with pane("Final report", "description",
                      lambda: btn("", "fullscreen_exit" if maximized else "fullscreen",
                                  lambda: self.set_mode(self.return_mode if maximized else self.maximize("report"))).props(
                                      f'aria-label="{"Restore workspace" if maximized else "Maximize report"}"').tooltip(
                                          "Restore workspace" if maximized else "Maximize report")):
                self.views.report(self.report_tab, lambda tab: setattr(self, "report_tab", tab))

        def ticket_panel():
            with pane("Ticket", "confirmation_number"):
                with ui.element("div").classes("panel-body"):
                    with ui.column().classes("detail"):
                        self.views.ticket()

        def initial_panel():
            with pane("Initial input", "input", lambda: btn("", "first_page", lambda: self.toggle_panel("left_open")).props(
                'aria-label="Collapse initial input"').tooltip("Collapse initial input")):
                self.views.initial()

        @ui.refreshable
        def inspector():
            def show_tab(event):
                self.inspector = event.value
                inspector.refresh()
            def contents():
                if self.inspector == "Step":
                    self.views.step(self.trace.selected, self.step_tab)
                elif self.inspector == "Report":
                    self.views.report(self.report_tab, lambda tab: setattr(self, "report_tab", tab))
                else:
                    with ui.element("div").classes("panel-body").props('tabindex="0"'):
                        with ui.column().classes("detail"):
                            (self.views.evidence if self.inspector == "Evidence" else self.views.ticket)()
            def inspector_actions():
                if self.inspector == "Report":
                    btn("", "fullscreen", lambda: self.set_mode(self.maximize("report"))).props(
                        'aria-label="Maximize report"').tooltip("Maximize report")
                btn("", "last_page", lambda: self.toggle_panel("right_open")).props(
                    'aria-label="Collapse inspector"').tooltip("Collapse inspector")
            with pane("Inspector", "fact_check", inspector_actions):
                with ui.tabs(value=self.inspector, on_change=show_tab).props(
                    'dense align="left" mobile-arrows active-color="primary" indicator-color="primary"'):
                    for label in ("Step", "Evidence", "Report", "Ticket"):
                        ui.tab(label)
                contents()

        self.inspector_content = inspector
        maximized = self.mode in {"trace", "report"}
        classes = "surface workspace w-full" + (" fixed inset-0 z-50" if maximized else "")
        with ui.element("section").classes(classes).props('aria-label="Investigation workspace"'):
            if self.mode == "trace":
                trace_panel(True)
            elif self.mode == "report":
                report_panel(True)
            elif self.mode == "review":
                self.split("review-main", trace_panel, lambda: self.split("review-detail", report_panel, ticket_panel, 58, (30, 67)), 42, (30, 60))
            elif self.left_open and self.right_open:
                self.split("initial", initial_panel,
                           lambda: self.split("inspector", trace_panel, inspector, 61, (37, 70)), 23, (15, 41))
            elif self.left_open:
                self.split("initial", initial_panel, trace_panel, 23, (15, 41))
            elif self.right_open:
                self.split("trace-only", trace_panel, inspector, 61, (32, 73))
            else:
                trace_panel()

    def maximize(self, name):
        self.return_mode = self.mode
        return name

    def tickets(self):
        title("Tickets", "Review operational tickets and experimental outcomes, including related alerts and investigations.")
        rows = ticket_rows(self.store)
        if not rows:
            notice("No saved ticket files were found.")
            return
        if self.ticket_id is None:
            self.ticket_id = rows[0]["key"]
        @ui.refreshable
        def detail():
            ticket = self.store.tickets.get(self.store.resolve_ticket(self.ticket_id))
            if not ticket:
                notice("The requested ticket is unavailable or ambiguous.", "warn")
                return
            with ui.column().classes("surface gap-0"):
                with pane("Ticket details", "assignment"):
                    with ui.column().classes("detail ticket-detail"):
                        ticket_details(ticket, ticket.store, open_run)
        def select_ticket(key):
            self.ticket_id = key
            url = f"/tickets?{urlencode({'ticket': key})}"
            ui.run_javascript(f"history.replaceState(null, '', {json.dumps(url)})")
            detail.refresh()
            ui.run_javascript("document.querySelector('.ticket-detail')?.closest('.surface')?.scrollIntoView({block:'nearest', behavior:'smooth'})")
        with ui.row().classes("w-full items-center gap-3"):
            ui.input(placeholder="Search tickets by ID, incident, status or provenance", value=self.ticket_search,
                     on_change=lambda e: filter_tickets(e.value or "")).classes("w-full max-w-lg").props(
                'dense outlined debounce="180" aria-label="Search tickets"')
            operational = sum(ticket.scope == "Operational" for ticket in self.store.tickets.values())
            badge("info", f"{operational} operational")
            badge(None, f"{len(rows) - operational} experimental")
        columns = [
            ("id", "Ticket ID", "12%"), ("title", "Incident", "10%"), ("scope", "Scope", "8%"),
            ("backend", "Backend", "8%"),
            ("verdict", "Classification", "9%"), ("severity", "Severity", "5%"), ("compromise", "Compromise", "7%"),
            ("status", "Status", "5%"), ("alerts", "Alerts", "5%"), ("runs", "Runs", "5%"),
            ("provenance", "Provenance", "12%"), ("created", "Created", "11%"), ("updated", "Updated", "11%"),
        ]
        with ui.column().classes("surface table-card"):
            grid = table(columns, rows, select_ticket, 5)
            grid.add_slot("body-cell-id", '<q-td :props="props"><span class="mono">{{ props.value }}</span></q-td>')
        def filter_tickets(value):
            self.ticket_search = value
            grid.set_filter(value)
        filter_tickets(self.ticket_search)
        detail()

    def compare(self):
        title("Compare architectures", "Compare saved runs for the same data source, dataset, and seed event.")
        grouped = {}
        for run in self.store.runs.values():
            grouped.setdefault(case_key(run), []).append(run)
        if not grouped:
            notice("No saved scenarios are available for comparison.")
            return
        if self.compare_case not in grouped:
            self.compare_case = max(grouped, key=lambda key: len({run.architecture for run in grouped[key]}))
        available = grouped[self.compare_case]
        available_architectures = {run.architecture for run in available}
        columns = {key: label for key, label in ARCHITECTURES.items()
                   if key in BASELINE_ARCHITECTURES or key in available_architectures}
        columns.update({run.architecture: architecture(run.architecture) for run in available
                        if run.architecture not in columns})
        def change_case(key):
            self.compare_case = key
            self.compare_keys = {}
            self.redraw()
        def choose(arch, key):
            self.compare_keys[arch] = key
            results.refresh()
        with ui.row().classes("surface p-3 gap-3 items-center"):
            badge("info", f"{len(available_architectures)} architectures available")
            select("Scenario or event", {key: case_label(runs[0], include_source=True) for key, runs in grouped.items()},
                   self.compare_case, change_case).classes("max-w-xl")
        with ui.element("div").classes("compare-grid"):
            for arch, name in columns.items():
                matching = [run for run in available if run.architecture == arch]
                if not matching:
                    self.compare_keys.pop(arch, None)
                    with ui.column().classes("surface detail"):
                        notice(f"No {name} run was saved for this event.")
                    continue
                if self.compare_keys.get(arch) not in {run.key for run in matching}:
                    self.compare_keys[arch] = matching[0].key
                select(name, {run.key: run_label(run, index == 0) for index, run in enumerate(matching)},
                       self.compare_keys[arch], lambda key, a=arch: choose(a, key)).classes("mono")

        @ui.refreshable
        def results():
            chosen = {key: self.store.runs[value].load() for key, value in self.compare_keys.items()
                if key in columns and value in self.store.runs}
            runtime = {key: run.meta.get("seconds") for key, run in chosen.items()}
            tokens = {key: run.tokens for key, run in chosen.items()}
            tools = {key: trace_count(run, CALL_TYPES) for key, run in chosen.items()}
            with ui.element("div").classes("compare-grid"):
                for name, data, formatter in (("Runtime", runtime, fmt_seconds), ("Tokens", tokens, fmt_count),
                                               ("Total retrieval and tool calls", tools, fmt_count)):
                    self.comparison_chart(name, {key: data.get(key) for key in columns}, formatter)
            matrix = ui.element("div").classes("surface matrix")
            if len(columns) > len(BASELINE_ARCHITECTURES):
                matrix.style(
                    f"grid-template-columns:minmax(130px,.82fr) repeat({len(columns)},minmax(105px,1fr));overflow-x:auto;"
                )
            with matrix:
                for label in ("Metric", *columns.values()):
                    ui.label(label).classes("matrix-cell matrix-head")
                metrics = [
                    ("Model", lambda r: r.meta.get("model")),
                    ("Model-reported verdict", lambda r: words((r.report or r.report_summary).get("classification"))),
                    ("Compromise status", lambda r: words((r.report or r.report_summary).get("compromise_status"))),
                    ("Schema validation", lambda r: validation_text(r.meta.get("schema_valid"))),
                    ("Evidence reference validation", lambda r: validation_text(r.meta.get("citations_valid"))),
                    ("Claim-support assessment", lambda r: words(r.meta.get("claim_support"))),
                    ("Backend execution state", lambda r: words(r.status)),
                    ("Model-reported investigation completeness", lambda r: words(r.completeness)),
                    ("Recorded benchmark evidence coverage", coverage),
                    ("Distinct retrieved evidence records", lambda r: fmt_count(len({e.id for e in r.evidence.values() if e.origins})) if r.events else "Not recorded"),
                    ("Verified adaptive pivots", lambda r: fmt_count(sum(p.verified for p in r.pivots.values())) if r.events else "Not recorded"),
                    ("Model calls", lambda r: fmt_count(trace_count(r, {MODEL_START}))),
                    ("Python retrieval calls", lambda r: fmt_count(trace_count(r, {"python_mcp_call"}))),
                    ("Agent-selected MCP tool calls", lambda r: fmt_count(trace_count(r, CALL_TYPES - {"python_mcp_call"}))),
                    ("Total retrieval and tool calls", lambda r: fmt_count(trace_count(r, CALL_TYPES))),
                    ("Delegation attempts", lambda r: fmt_count(trace_count(r, {"delegation"}))),
                    ("Successful specialist results", lambda r: fmt_count(trace_count(r, {"specialist_result"}, status="ok"))),
                    ("Planning calls", lambda r: fmt_count(trace_count(r, {"planning"}))),
                    ("Virtual filesystem calls", lambda r: fmt_count(trace_count(r, {"filesystem_call"}))),
                    ("Guarded duplicate operations", lambda r: fmt_count(trace_count(r, {"duplicate_query"}))),
                    ("Runtime", lambda r: fmt_seconds(r.meta.get("seconds"))),
                    ("Total tokens", lambda r: fmt_count(r.tokens)),
                    ("Input tokens", lambda r: fmt_count(r.usage.get("input_tokens", r.usage.get("prompt_tokens")))),
                    ("Output tokens", lambda r: fmt_count(r.usage.get("output_tokens", r.usage.get("completion_tokens")))),
                    ("Final review or ticket outcome", lambda r: words(r.response.get("ticket_status"))),
                ]
                for label, measure in metrics:
                    ui.label(label).classes("matrix-cell metric-name")
                    for arch in columns:
                        value = measure(chosen[arch]) if arch in chosen else None
                        ui.label(str(value) if value is not None else "Not recorded").classes("matrix-cell")
            ui.label("Trace comparison").classes("section-title")
            with ui.element("div").classes("compare-grid compare-traces"):
                for arch, label in columns.items():
                    with ui.column().classes("surface gap-0"):
                        run = chosen.get(arch)
                        with pane(label, "account_tree", (lambda r=run: btn("Open run", "open_in_new", lambda: open_run(r.key))) if run else None):
                            if run:
                                self.comparison_trace(run)
                            else:
                                with ui.column().classes("detail"):
                                    notice("No run available.")
        results()

    def comparison_trace(self, run):
        def inspect(number, tab="Overview"):
            def render():
                with ui.column().classes("panel").style("height:min(65vh,600px)"):
                    views.step(number, tab)
            dialog(architecture(run.architecture), render)
        views = RunViews(run, inspect, open_run, open_ticket)
        TraceExplorer(run, inspect).show()

    def comparison_chart(self, name, data, formatter):
        largest = max([value for value in data.values() if isinstance(value, (int, float))] or [0])
        with ui.column().classes("surface chart").props(f'aria-label="{name} comparison"'):
            ui.label(name).classes("subsection")
            for key, value in data.items():
                label = ARCH_SHORT.get(key, architecture(key))
                with ui.element("div").classes("chart-row"):
                    ui.label(label)
                    with ui.element("div").classes("bar-track"):
                        if isinstance(value, (int, float)):
                            width = value / largest * 100 if largest else 0
                            ui.element("div").classes("bar-fill").style(f"width:{width:.2f}%")
                    ui.label(formatter(value)).classes("caption")


def model_key(run):
    return str(run.meta.get("model") or "unavailable")


def case_key(run):
    return json.dumps(run.case, ensure_ascii=False)


def case_label(run, include_source=False):
    label = run.title if run.title == run.seed_id else f"{run.title} · {run.seed_id}"
    return f"{run.source_label} · {label}" if include_source else label


def run_label(run, latest=False):
    return f"{'Latest · ' if latest else ''}{run.id} · {fmt_time(run.timestamp)}"


def coverage(run):
    saved = run.benchmark.get("evidence_coverage")
    return f"{saved:.0%}" if isinstance(saved, (int, float)) else "Not recorded"


def trace_count(run, kinds, status=None):
    if not run.events:
        return None
    return sum(event["type"] in kinds and (status is None or event.get("status") == status)
               for event in run.events.values())


@ui.page("/", title=TITLE)
def overview():
    Workbench("Overview").show()


@ui.page("/investigations", title=TITLE)
def investigations(run: str | None = None, evidence: str | None = None):
    Workbench("Investigations", run_key=run, evidence_id=evidence).show()


@ui.page("/tickets", title=TITLE)
def tickets(ticket: str | None = None):
    Workbench("Tickets", ticket_id=ticket).show()


@ui.page("/compare", title=TITLE)
def compare():
    Workbench("Compare").show()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, action="append",
                        help="Backend directory or outputs directory. Repeat to select multiple roots.")
    parser.add_argument("--port", type=int, default=8080, help="Local HTTP port")
    settings = parser.parse_args()
    ROOTS = settings.artifacts or ([Path(os.environ["SOC_ARTIFACT_PATH"])] if "SOC_ARTIFACT_PATH" in os.environ else None)
    ui.run(host="127.0.0.1", port=settings.port, title=TITLE, dark=False, reload=False, show=False)

