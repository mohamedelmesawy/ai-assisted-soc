# Investigation output artifacts

## Discover runs

Find `outputs/<source>/<architecture>-<run-id>/run.json`. Artifact schema 1.6 separates `execution_state`, `schema_valid`, `citations_valid`, `verdict_consistent`, investigation completeness and the response decision. A running placeholder appears before inference. A report can leave a compromise outcome unresolved while still supporting an incident ticket. Runs stopped by an execution budget route to review.

| File | Contents |
| --- | --- |
| run.json | Run ID, model/provider and configuration without secrets, source and seed, skill/prompt versions, validation, response, duration and total observed usage. |
| input.json | Selected original seed and retained evidence. |
| trace.jsonl | Python reads, native model invocations, calls, returned IDs, delegation, validation, outcome and termination. Preserve line order. |
| tool_evidence.json | Observed structured MCP results keyed by native call ID. When supplied, this includes the actual backend query. |
| messages.json and retrieved.json | Direct model's visible input and the retained private retrieval when available. |
| investigation.txt and format_attempts.json | ADK investigator notes and each tool-free formatting response with parsing or validation errors. |
| specialist_results.json | Completed specialist output keyed by delegation call ID. |
| raw.txt and report.json | Final structured generation and optional parsed report. Invalid drafts remain in raw.txt. |
| report.md | Human-readable review and attribution. |

`status` preserves the draft outcome, such as `invalid_report`, `execution_failed` or `recovered_report`. `execution_state` distinguishes running, completed, incomplete and failed. `report.investigation_status` is the model's assessment of whether it resolved the important questions. `claim_support` remains unreviewed automatically. `usage_summary` aggregates observable supervisor and specialist model usage, with absence marked separately.

## Trace relationships

| Events | How to join and display |
| --- | --- |
| mcp_session, python_mcp_call, python_mcp_result | Live handshake status and duration, then initial or prefetch reads paired by call_id. |
| mcp_call, nested_mcp_call, mcp_result | Pair by `call_id`. Display observed status, arguments, returned counts, IDs, duration and backend requests when available. A scope exclusion is a returned record outside the selected provenance. |
| delegation, specialist_result | Group by `delegation_id`. Show the objective, bounded errors and returned evidence IDs. |
| model_call_started, model_call_finished | Model invocation, tool response IDs visible in session history, and actual provider counters. |
| duplicate_query, supervisor_finalization, execution_budget | Duplicate blocking, saved result IDs reused by the supervisor and execution limit exits. |
| report_formatting, report_validation, response_decision, termination | Formatting attempts, evidence validation, response and final state. |

`query_basis` distinguishes a seed-supported query, retrieved-value dependency, pagination, corrected/retried request and an unobserved basis. Verify an adaptive pivot using both the earlier returned value and the later response. GenSecAI usually does not expose backend DSL. Recorded Indexer and archive requests expose it when observed. Live argument values and private DSL terms can be redacted. Keep private evidence local. A Wazuh rule ID and an ATT&CK technique ID are different from record IDs.

## Tickets and operator audit

`run.json.response` and the `response_decision` trace event record whether a ticket was created, updated, already present, failed, unnecessary or pending review. After a retry, `initial_response` retains the original decision and `response` shows the latest outcome. Follow the recorded ticket path. `ticket.json` has related events and per-run attachments with verdict, confidence, evidence IDs, compromise, recommendations and timestamps. Benchmark tickets live inside the run folder.

`response_history` lists proposed, approved, denied, executed and operator-check outcomes. Each entry links its request, decision or result file. Join them with the investigation trace for an ordered view. Recommendations by themselves supply no execution evidence.

Watcher receipts and checkpoints are separate under `.lab/alert-triggers`. They store the cutoff, successful search boundary, pending IDs, attempts and run/ticket outcome. The polling query uses a 30-second overlap. Records indexed later than that overlap can require manual replay. A truncated search retains its checkpoint for review. Previous experiments use older schemas. [Final results and current UI examples](final_results.md)

## Evidence and error fields

- The initial evidence file includes the discovered search schema for the ADK runs. A schema-discovery trace event identifies the scope and discovery status. Mapping snapshots expose only selected field types. Known absent fields, invalid requests, successfully empty results and connector errors retain distinct outcomes.
- Observations cite record IDs in `evidence_ids`. Empty searches cite `search_refs` using run-local IDs from `verified_empty_searches`. A supplied search reference can imply the `empty_search` type when the type is omitted. Display the tool and saved scope with each verified zero. Unsupported filters, partial pages and unavailable sources have no such reference. An answer marked `limitation` states the unavailable detail explicitly.
- `first_attempt_schema_valid`, `first_parse_error`, `report_recovery` and `format_attempt_count` track format quality. Delimiter repair uses no model tokens. The optional format-correction call is included in `usage_summary`. If a repair candidate still fails validation, it remains available without a validated report. A formatter verdict mismatch routes to review.
- claim_support_reason can route a report to review even if its references are real. The corrective HTTP check requires cited, account-correlated authentication observations before a brute-force verdict based on a web seed can route to a ticket. The raw model verdict stays visible.
- The watcher pages by UTC windows, and records the number of backend reads, records and truncated subqueries in last_scan. The cursor advances only after the full window is read. A replayed page can return a boundary ID twice, and the watcher deduplicates by alert ID before the durable pending queue is committed.
