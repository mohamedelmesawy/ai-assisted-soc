# Lab architecture

The experiments are independent entry points. Each selects one evidence source and writes a local audit trail. Operator review uses the separate SOAR CLI.

## 1. Overview

```mermaid
%%{init: {"theme":"neutral"}}%%
flowchart LR
  Source[Evidence source] --> Experiment[Investigation experiment]
  Experiment --> Model[Selected LiteLLM provider]
  Experiment --> Draft[Draft and trace]
  Draft --> Validate[Structured validation]
  Validate --> Ticket[Conditional JSON ticket]
  Validate --> Review[Analyst review]
  Ticket --> Approval[Operator approval for response actions]
```

## 2. Docker and network isolation

```mermaid
%%{init: {"theme":"neutral"}}%%
flowchart LR
  subgraph SOC["SOC project"]
    Indexer["Wazuh Indexer"]
    Manager["Wazuh Manager and Filebeat"] -->|Alerts and archives| Indexer
    MCP["GenSecAI MCP"] --> Manager
    MCP --> Indexer
    Dashboard["Wazuh Dashboard"] --> Indexer
  end
  subgraph Targets["Targets project"]
    Nginx["Nginx reverse proxy"] --> Juice["Juice Shop"]
    Nginx -->|Access log| Collector["Wazuh Agent"]
    SSH["SSH target"] -->|Auth log| Collector
  end
  subgraph AttackBox["AttackBox project"]
    Client["Diagnostic client"]
  end
  Client -->|Internal exercise network| Nginx
  Client -->|Internal exercise network| SSH
  Collector -->|Internal monitoring network| Manager
  Browser["Loopback browser"] -->|18088| Nginx
  Browser -->|9443 HTTPS| Dashboard
  Experiment["Python or native ADK"] -->|18300| MCP
  Experiment --> Reader["Scoped recorded and archive MCP"]
  Reader -->|19200 HTTPS| Indexer
```

The SOC uses a private core network and publishes Dashboard, Indexer and MCP to loopback only. The collector sends events through the separate internal monitoring network. Targets and AttackBox share the internal exercise network. Nginx is the only published target. Manager JSON archives and Filebeat archive indexing run in the SOC. The archive-only workflow selects one indexed document by exact ID. Read-only Indexer identities retain their scopes.

## 3. Evidence sources

```mermaid
%%{init: {"theme":"neutral"}}%%
flowchart LR
  Files[Local case JSON and JSONL] --> Local[Local MCP]
  Synth[Synthetic replay indexes] --> Replay[Replay MCP]
  ReplayData[Recorded Windows index] --> Recorded[Recorded MCP]
  Management[Wazuh alerts and inventory] --> Wazuh[Wazuh MCP]
  Archives[Wazuh archives] --> Archive[Archive MCP]
  Local --> Selection[Selected source]
  Replay --> Selection
  Recorded --> Selection
  Wazuh --> Selection
  Archive --> Selection
```

## 4. Direct LLM

```mermaid
%%{init: {"theme":"neutral"}}%%
flowchart LR
  Input[Initial alert or seed ID] --> Python[Python retrieves and selects evidence]
  Python --> LLM[One tool-free model request]
  LLM --> Validate[Structured validation and saved draft]
```

## 5. Single Agent

```mermaid
%%{init: {"theme":"neutral"}}%%
flowchart LR
  Initial[Initial evidence] --> Analyst[Native ADK analyst]
  Analyst <-->|Model-selected read| Tools[Read-only MCP toolsets]
  Analyst --> Draft[Draft and execution trace]
```

## 6. Multi-Agent

```mermaid
%%{init: {"theme":"neutral"}}%%
flowchart LR
  Target[Initial evidence] --> Supervisor[Native ADK supervisor]
  Supervisor <--> SIEM[SIEM]
  Supervisor <--> Endpoint[Endpoint]
  Supervisor <--> Network[Network]
  Supervisor <--> Intelligence[Threat Intelligence]
  Supervisor <--> Reporting[Reporting]
  Supervisor --> Draft[Draft and execution trace]
```

## 7. Knowledge and tool boundaries

```mermaid
%%{init: {"theme":"neutral"}}%%
flowchart LR
  Agent[Single analyst or scoped specialist] --> Search[Evidence MCP]
  Agent --> MITRE[ATT&CK MCP]
  Agent --> Intel[Threat Intelligence MCP]
  MITRE --> STIX[Pinned Enterprise STIX bundle]
  Intel --> Catalog[Local simulated indicators]
  Search --> Rows[Scoped evidence source]
```

Only the evaluation program reads the answer keys. Skills add role guidance independently of the selected evidence source. ATT&CK validation checks an ID against the official offline release. Claims still need evidence review.

## 8. Alert trigger

```mermaid
%%{init: {"theme":"neutral"}}%%
flowchart LR
  Service[Target service log] --> Agent[Wazuh collector]
  Agent --> Manager[Manager detection]
  Manager --> Alert[Indexed Wazuh alert]
  Alert --> Gate[Operator-enabled rule and sensor selection]
  Gate --> Fresh[Persistent cutoff and pending alerts]
  Fresh --> Run[Selected experiment and durable receipt]
  Run --> Response[Validated report and ticket decision]
```

## 9. Tracing and output

```mermaid
%%{init: {"theme":"neutral"}}%%
flowchart LR
  Reads[Python and model tool activity] --> Trace[trace.jsonl]
  Agents[Delegations and specialist results] --> Trace
  Model[Final model response] --> Raw[raw.txt]
  Raw --> Validator[Schema and reference validation]
  Validator --> Reports[report.json and report.md]
  Validator --> Run[run.json]
  Trace --> Run
```

The recorded parent and call IDs establish relationships between observed events. A future viewer can reconstruct the chronology from the files. [Artifact reference](output_artifacts.md).
