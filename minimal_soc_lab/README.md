# Minimal Agentic SOC Lab

Direct LLM retrieves a fixed evidence set in Python. Single Agent selects read-only MCP tools in one Google ADK session. Multi-Agent uses the native ADK supervisor to coordinate specialists and verify their work. All three use LiteLLM and share a report, validation and response workflow. [Final results](docs/final_results.md) · [Architecture](docs/architecture.md) · [UI artifacts](docs/output_artifacts.md)

## Setup and model

From the standalone lab directory, use Python 3.12. Docker Compose v2 is needed for indexed and live investigations.

```powershell
$py = '..\.venv\Scripts\python.exe'
& $py -m pip check
netstat.exe -ano | Select-String ':11434.*LISTENING' | ForEach-Object {
    $columns = $_.Line.Trim() -split '\s+'
    [pscustomobject]@{Address=$columns[1]; Owner=(Get-Process -Id $columns[-1]).ProcessName}
}
(Invoke-RestMethod 'http://127.0.0.1:11434/api/tags').models | Select-Object name
(Invoke-RestMethod 'http://[::1]:11434/api/tags').models | Select-Object name
```

The default is `ollama_chat/gemma4:31b` at `http://127.0.0.1:11434`, prompt 5 (revision 5.3), with versioned skills enabled. Verify that SSH owns both loopback bindings. For a fresh Python installation, use `py -3.12 -m venv ..\.venv` and install `requirements.txt`. OpenAI and SovereignEG remain configuration options. Cloud runs require explicit authorization and approved data sources. [Model settings](models/settings.json)

## Path 1 · Local cases

Select `authentication`, `case_018` (adaptive evidence), `malware` (process) or `case_041` (single rejection). The local MCP reads the seed and supports bounded filters by host, username, source, event kind, outcome, time and correlation ID. The evaluator reads the answer key separately.

```powershell
& $py experiments/01_direct_llm.py --source local --case authentication
& $py experiments/02_single_adk.py --source local --case case_018
& $py experiments/03_multi_adk.py --source local --case malware
& $py evaluation/benchmark.py --source local --case case_041
```

## Path 2 · Recorded evidence

The pinned OTRF dataset `case_001` holds 6,026 Windows records and starts at Sysmon event `EVT-002451`. The recorded MCP accesses a scoped Indexer projection. The report identifies the start as a recorded seed.

```powershell
& $py lab/probe_event_search.py --dataset case_001
& $py evaluation/benchmark.py --source indexed --dataset case_001 --alert-id EVT-002451
```

For a fresh dedicated Indexer, run `& $py datasets/import_dataset.py --dataset case_001 --provision --download --index` after SOC setup. Use `--search-mode generic` to select the bounded query grammar for recorded agents. [Dataset provenance](docs/datasets.md) · [MCP contracts](docs/mcp_tools.md)

## Path 3 · Indexed fixtures and optional manual ingestion

The indexed fixture path reads dedicated synthetic replay indexes, separate from recorded and live Wazuh data.

```powershell
& $py lab/seed_wazuh.py --case authentication --preview
& $py lab/probe_mcp.py --source indexed --alert-id AUTH-SIEM-01
& $py evaluation/benchmark.py --source indexed --alert-id AUTH-SIEM-01
```

For a new replay index, run `& $py lab/seed_wazuh.py --case authentication` after provisioning. The optional `lab/live_demo.py --kind authentication` writes simulated entries to a dedicated collector log. Wazuh can detect those entries. Run metadata retains their origin, and the investigator view removes the experiment label. This is a separate exercise from SSH service testing.

## Path 4 · Live Wazuh investigation

The three Compose projects are `minimal-soc` (Wazuh and MCP), `minimal-soc-targets` (collector, Nginx, Juice Shop and SSH) and `minimal-soc-attackbox` (optional internal diagnostic client). Nginx publishes only loopback port 18088. Dashboard, Indexer and MCP bind to loopback on 9443, 19200 and 18300. [Topology](docs/architecture.md#2-docker-and-network-isolation)

```powershell
docker compose up -d --wait
docker compose -f docker-compose.targets.yml up -d
docker compose -f docker-compose.attack.yml up -d
& $py lab/probe_mcp.py --source live --agent-id 001

& $py lab/target_smoke.py ssh-normal
& $py lab/target_smoke.py ssh
& $py lab/target_smoke.py web-normal
& $py lab/target_smoke.py web-rejection
```

The commands above use the configured lab. First-time setup uses the [standalone bootstrap](docs/final_demo.md#fresh-standalone-bootstrap). The Dashboard signs in as `admin` using the standalone `INDEXER_ADMIN_PASSWORD` in the local `.env`. Use the generated public CA for local trust. Use the exact Wazuh alert `id` or archive `index:document` printed in the proof.

```powershell
$alert = Read-Host 'Exact Wazuh alert id'
& $py experiments/02_single_adk.py --source live --alert-id $alert
$archive = Read-Host 'Exact archive index:document id'
& $py experiments/01_direct_llm.py --source live --archive-event $archive
```

Single and Multi have bounded live archive searches by time, account, source and authentication outcome. Direct makes a tool-free request after fixed Python retrieval. The isolated target defaults to keys and has an explicit option for an authorized password login on its internal network. Genuine repeated SSH authentication and correlation remain pending manual verification. [Live reproduction, isolated SSH and watcher setup](docs/final_demo.md)

## Validation, tickets and watcher state

All modes follow seed → evidence → structured report → validation → response decision → artifacts. Observations cite record IDs. Zero-match statements cite the corresponding completed search and its recorded scope. Telemetry gaps go in the limitation fields. A supported, cited suspicious incident can open a ticket before compromise is confirmed. A valid and complete benign report leaves no ticket. Invalid references, unsupported conclusions and runs stopped by execution limits go to review. Benchmark tickets stay inside each run. Ordinary tickets go to `outputs/tickets`.

Repeated runs for the same event attach to the same ticket. Different genuine alerts correlate only with the same observed host, account, source, sensor and verdict within 20 minutes of the case anchor. Manual ingestion uses its distinct provenance and marker. An operator can retry a failed write from the saved structured report. Consequential actions retain separate request, approval and execution records.

```powershell
& $py soar/response.py retry '<architecture-run-id>'
& $py soar/response.py show '<ticket-id>'
& $py lab/watch_alerts.py --enable --architecture direct --rule-id 100103 --agent-id 001 --location /var/log/soc-lab/auth.log --seconds 160
```

The watcher's first startup establishes a cutoff. Later sessions resume the same selection from `.lab/alert-triggers`. Pending IDs are persisted before the search cursor advances. Oversized Wazuh responses are paged by timestamp. A failed child investigation has one bounded retry, and transient MCP initialization has its own bounded connection retry. Keep watcher state when archiving run artifacts. [Synthetic intake and restart reproduction](docs/final_demo.md#automatic-investigation-from-synthetic-ingestion)

## Working files

- Read `run.json`, `trace.jsonl`, `report.json`, `report.md` and `raw.txt` in the printed run directory. Format failures keep the raw draft, and factual support still needs review.
- Prepare the offline ATT&CK catalog on a fresh workstation with `& $py connectors/mitre_server.py --download`. The local reputation connector returns training context and reports unknown indicators. Use `& $py lab/probe_extensions.py` for contract checks.
- Run `& $py -m unittest discover -s tests -q` for regressions. Use `--skills off` for a controlled comparison. [Skills and sources](docs/investigation.md)
- On connection failure, check Compose status, scoped reader/TLS settings and both SSH bindings. For a failed ticket write or incomplete run, inspect the saved decision and raw artifact. Keep private telemetry and local state on the workstation.

## Search schema and report format

The ADK agents receive a one-time field and parameter inventory. To capture the allowlisted field types from the existing standalone Indexer, run the read-only tool from the lab directory. Use the ordinary scoped reader for searches. Refresh the snapshot when a mapping changes.

```powershell
& $py lab/probe_event_search.py --capture-schema
```

Direct requests a Pydantic-generated JSON schema constrained to its supplied record IDs. Single and Multi use native ADK and MCP during investigation, then ask the same model for a tool-free structured report. Both drafts and any bounded formatting retry are saved. Pydantic validation, citation validation, investigation quality and execution status are reported separately. [Stabilization results](docs/final_results.md) · [Artifact contract](docs/output_artifacts.md)
