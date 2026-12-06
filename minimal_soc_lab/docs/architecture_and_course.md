# Architecture and course map

## V1.1 evidence paths

~~~mermaid
%%{init: {"theme": "base", "themeVariables": {"primaryColor": "#e7f0ff", "primaryTextColor": "#13243b", "lineColor": "#396087", "background": "#ffffff"}}}%%
flowchart LR
  O[Public recording ZIP] -->|pinned checksum and original events| P[Operator importer]
  P --> R[Dedicated recorded index]
  R -->|approved field projection| E[Read-only Event Search MCP]
  S[Synthetic replay indexes] --> X[Replay MCP]
  L[Wazuh alert indexes] --> G[GenSecAI MCP]
  A[Optional live archive indexes] --> V[Scoped archive marker lookup]
  F[Synthetic files] --> M[Local fixture MCP]
  E --> I[Selected investigation]
  X --> I
  G --> I
  V -.->|explicit live opt-in| I
  M --> I
  I --> D[Private trace and draft]
  D --> B[Evaluator]
  K[Separate answer key] --> B
~~~

## Standalone networks

~~~mermaid
%%{init: {"theme": "base", "themeVariables": {"primaryColor": "#e7f0ff", "primaryTextColor": "#13243b", "lineColor": "#396087", "background": "#ffffff"}}}%%
flowchart LR
  H[Host loopback] -->|18088| W[Nginx]
  H -->|9443| D[Dashboard]
  H -->|19200 HTTPS| I[Indexer]
  H -->|18300| M[GenSecAI MCP]
  subgraph E[Internal exercise network]
    W -->|optional proxy| J[Juice Shop]
    W -->|shared read-only log mount| L[Linux endpoint]
  end
  subgraph N[Internal telemetry network]
    L --> G[Wazuh Manager]
    G --> I
    M --> G
    M --> I
    D --> I
  end
~~~

The web container also joins the host-access bridge. Juice Shop joins only the internal exercise network. Wazuh servers join the telemetry network while published host services bind to loopback.

## Standalone infrastructure

```mermaid
flowchart LR
  W[Nginx] -->|shared access log| E[Linux endpoint]
  E --> M[Wazuh Manager]
  M --> I[Wazuh Indexer]
  D[Wazuh Dashboard] --> I
  D --> M
  G[GenSecAI MCP] --> M
  G --> I
  A[Host experiments] -->|live read-only MCP| G
  A -->|indexed MCP stdio over verified HTTPS| I
  A -->|local MCP stdio| F[Synthetic fixture files]
```

Compose owns the six services. The optional CISA KEV helper and fixture and replay MCP processes run as Python stdio subprocesses. The replay writer has separate credentials and is available through the operator seed script. See [installation and source selection](../README.md).

## Experiment entry points

| Script | Model receives | Observable activity |
| --- | --- | --- |
| `01_direct_llm.py` | One prepared evidence bundle and a JSON schema | Python MCP retrieval and provider usage |
| `02_single_adk.py` | The initial alert, a prompt and the selected MCP tool union | Native ADK calls and responses |
| `03_multi_adk.py` | The initial alert, a coordination prompt and four specialist tool definitions | Parent ADK delegation requests and specialist results |

The supervisor decides whether to delegate. Internal specialist MCP calls are unavailable in the parent trace. A delegated textual result can cite IDs, but those IDs are counted as verified only if the corresponding source records were visible to the parent run.

## Course requirements

| Week | Practice and deliverables |
| --- | --- |
| 1 | Run the three architectures against the same local model. Review the model, prompts and tool calls in each script. [Setup](../README.md#2-first-time-setup) |
| 2 | Replay or generate authentication, phishing, malware, exfiltration, combined and benign evidence. Review report timelines, IOC context, uncertainty and evidence links. [Evaluation](results.md) |
| 3 | Use operator tickets to record escalation, approval decisions, recovery, and human review of a draft. [Phishing](../soar/playbooks/phishing.md) · [Malware](../soar/playbooks/malware.md) · [Brute force](../soar/playbooks/brute_force.md) · [Exfiltration](../soar/playbooks/exfiltration.md) |
| 4 | Run the combined case, review the executive briefing and timeline, and substantiate proposed containment and recovery. [Benchmark](../README.md#11-benchmark-and-evaluation) |

The analyst reviews all drafts before operational use. Live telemetry stays on the lab host with the default Ollama provider. Keep captures, secret files and operator tickets out of a distribution copy.
