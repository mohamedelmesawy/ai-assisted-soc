# Agentic SOC Workbench

A local NiceGUI application for reviewing saved Agentic SOC Lab investigations. It reads the lab's artifact files directly and has no controls that start investigations, execute responses, or change tickets.

## Install and start

Use Python 3.12 and an isolated virtual environment. From the `soc_investigation_ui` directory:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

Open [http://127.0.0.1:8080](http://127.0.0.1:8080). With the virtual environment active, the startup command is `python app.py`.

The default catalog reads the sibling `minimal_soc_lab/outputs`, `deepagents_soc/outputs`, and `minimal_deep_agent/outputs` directories directly. To select specific backends, output directories, or snapshots, pass one `--artifacts` option per root.

```powershell
python app.py --artifacts "D:\Lab\minimal_soc_lab" --artifacts "D:\Lab\minimal_deep_agent"
python app.py --artifacts "D:\Lab\saved-outputs" --port 8081
```

`SOC_ARTIFACT_PATH` selects a single root when `--artifacts` is omitted. The server binds to `127.0.0.1`.

## Navigate

- **Overview** summarizes saved runs, backend execution states, validation and ticket counts. Select a row to open an investigation or ticket.
- **Investigations** filters runs by backend, source, incident, architecture, model and attempt. Use **Compact** for key operations or **Detailed** for every readable trace line. Expand grouped invocations to inspect their recorded results. The Inspector shows fields for the selected event, links failed calls to recorded corrections, and keeps the original line under **Raw Event**. Use **Report** for the original and structured reports and **Evidence** for records and verified empty searches. Click an evidence ID to see its record and retrieval steps. Drag the dividers, use the panel controls to focus the trace or report, or switch to **Review layout**.
- **Tickets** searches the operational and experimental ticket files. Related alerts and run IDs open the matching investigation. Ticket history includes separately recorded creation, update and retry events.
- **Compare** groups runs by source, dataset and seed, then lets you choose one attempt per architecture. Model calls, Python retrieval, agent-selected MCP calls, delegation attempts, successful specialist results, and duplicate guards are counted from trace events. Recorded benchmark evidence coverage and distinct retrieved records have separate rows. Click any trace independently to inspect its steps.
- **Refresh** rescans the configured location and preserves the selected run or ticket if it remains available.

## Artifact boundaries and limitations

- The current lab uses artifact schema 1.6. Historical snapshots can omit fields or use earlier schemas. Invalid drafts and incomplete or failed executions remain inspectable when the saved artifacts include them.
- Reports use `report.json` for the structured view. The raw output and original Markdown use their respective files. Displayed text is sanitized. Known credential patterns and private model reasoning fields are redacted, so copied text can differ from the source file.
- Some connectors omit backend queries or full tool responses. The UI displays saved summaries and available evidence. Model calls use recorded IDs or formatting attempt numbers when available. Calls without IDs are grouped only when line order within the same agent, delegation and stage leaves one invocation outstanding. Ambiguous events remain individually inspectable.
- A verified adaptive pivot requires the recorded dependency, the earlier returned value and newly returned evidence. A follow-up that only rechecks the previous record appears as unverified.
- Each backend owns its runs and tickets. Ticket links stay within the owning backend. A byte-identical published Deep Agents copy resolves to its source run when both roots are configured.
- The current SOC Lab output directory contains 35 original investigations and 11 previously published Deep Agents copies. Opening this directory alone shows all 46. With the original Deep Agents root present, the copies resolve to that root, including both published ticket links. Minimal Deep Agent also accepts run and ticket bookmarks that use its former backend name.
- Overview uses backend `execution_state` for completed and incomplete runs. Model-reported completeness is displayed separately from backend execution, schema validation, reference validation, and claim support. Validation issues link to the affected report item when the saved report identifies it. Human review counts reflect the recorded response decision. Operational scope means the shared ticket store and can include synthetic telemetry.
- No model, Wazuh or MCP connection is needed to use this workbench. Refresh is manual.
