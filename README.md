# Agentic AI for SOC Operations

Agentic SOC is a local cybersecurity graduation project that connects Wazuh detections to AI-assisted investigation, evidence validation, and incident triage. The read-only SOC Workbench lets analysts inspect the evidence, investigation steps, reports, and tickets that the system saved.

## Objectives

- Collect and correlate security telemetry in an isolated, reproducible lab.
- Investigate the same alert with fixed evidence retrieval, one tool-using agent, or a supervisor with specialists.
- Produce evidence-linked reports, create or update local cases when warranted, and keep consequential response actions subject to analyst approval.

## Architecture

![Agentic SOC architecture showing Wazuh collection and detection, scoped MCP and model access, report validation, local ticketing, and a read-only Workbench](lab_guide/assets/figure-5.svg)

The Wazuh Agent collects target telemetry. The Manager applies rules, and Filebeat sends alerts and enabled archives to the Indexer. A scoped watcher can dispatch matching alerts to an investigation. The backend retrieves evidence, calls the configured model, validates the structured report, and records the response decision. The Workbench reads the saved run and ticket artifacts. See the [backend architecture](minimal_soc_lab/docs/architecture.md) for the network and evidence-source details.

| Investigation mode | How it works |
| --- | --- |
| **Direct LLM** | Python retrieves the initial evidence and a fixed set of related records, then asks the model for a structured assessment in a tool-free call. |
| **Single Agent** | One Google ADK analyst selects read-only MCP tools as new evidence changes the investigation. |
| **Multi-Agent** | An ADK Supervisor delegates scoped questions to SIEM, Endpoint, Network, Threat Intelligence, or Reporting specialists and combines their findings. |

**Stack.** Python 3.12, Docker Compose, Wazuh and Filebeat, Model Context Protocol (MCP), Google ADK, LiteLLM, Ollama with Gemma 4 31B over an SSH-forwarded endpoint, Pydantic, and NiceGUI.

## SOC Workbench

![SOC Workbench showing a saved adaptive evidence investigation, its trace, and the Inspector view of a verified pivot](presentation/assets/adaptive-1080p.png)

Use **Investigations** to follow a saved run from initial evidence to report, **Tickets** to review case history, and **Compare** to align attempts for the same seed. The Workbench can open saved investigations while the SOC and model are stopped.

## Daily startup

Run these PowerShell commands from `_graduation_project` on a configured workstation. For first-time setup and the SSH tunnel, use the [hands-on guide](lab_guide/Agentic_SOC_Hands_On_Guide.pdf).

~~~powershell
Set-Location .\minimal_soc_lab
$py = '..\.venv\Scripts\python.exe'

# Standalone SOC and target services
docker compose up -d --wait
docker compose -f docker-compose.targets.yml up -d

# Optional diagnostic client
docker compose -f docker-compose.attack.yml up -d

# Verify the active SSH-forwarded Ollama model and the read-only MCP tools
(Invoke-RestMethod 'http://127.0.0.1:11434/api/tags').models | Select-Object name
& $py lab/probe_mcp.py --source live --agent-id 001
~~~

Expect `gemma4:31b` in the Ollama inventory and a successful MCP probe for the enrolled `linux-endpoint`. Substitute the endpoint's actual Wazuh agent ID if it differs from `001`.

In a separate PowerShell terminal, start from `_graduation_project` and use the prepared Workbench environment from the [UI README](soc_investigation_ui/README.md).

~~~powershell
Set-Location .\soc_investigation_ui
.\.venv\Scripts\python.exe app.py
~~~

| Local URL | Service |
| --- | --- |
| `http://127.0.0.1:8080` | Agentic SOC Workbench |
| `https://127.0.0.1:9443` | Wazuh Dashboard |
| `https://127.0.0.1:19200` | Wazuh Indexer API |
| `http://127.0.0.1:18300/mcp` | Authenticated GenSecAI Wazuh MCP endpoint |
| `http://127.0.0.1:18088` | Nginx proxy for the Juice Shop target |
| `http://127.0.0.1:11434` | Ollama API through the SSH tunnel |

## Project structure

~~~text
_graduation_project/
├── README.md
├── minimal_soc_lab/       Backend, standalone Compose files, evidence, and run artifacts
├── soc_investigation_ui/  Read-only Workbench
├── presentation/          Offline HTML presentation and existing visual assets
├── report/                Submission report
├── lab_guide/             Training and live demonstration guide
├── .venv/                 Parent Python environment used by the backend
└── .git/                  Repository metadata
~~~

The original capstone is still present beside the active project. The [cleanup inventory](CLEANUP_INVENTORY.md) records which items are historical and which documentation or runtime dependencies need to be retained.
