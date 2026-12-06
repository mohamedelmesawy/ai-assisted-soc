# Recorded investigation and live telemetry

## Choose a dataset

From the standalone lab, use its configured Python environment.

```powershell
& $py datasets/import_dataset.py --dataset case_001 --download
# Provision and load only on the authorized standalone Indexer.
docker compose -p minimal-soc up -d
& $py datasets/import_dataset.py --provision
& $py datasets/import_dataset.py --dataset case_001 --index
& $py lab/probe_event_search.py --dataset case_001
& $py experiments/01_direct_llm.py --source indexed --dataset case_001
& $py experiments/02_single_adk.py --source indexed --dataset case_001
& $py experiments/03_multi_adk.py --source indexed --dataset case_001
foreach ($trial in 1..3) {
    & $py evaluation/benchmark.py --source indexed --dataset case_001 --alert-id EVT-002451 --model qwen3:8b
}
```

`--source indexed --dataset case_001` selects the separate index `soc-recorded-case-001-v1` and defaults to seed ID `EVT-002451`. Use `--alert-id EVT-######` for another event. Without `--dataset`, the existing local, indexed and live commands retain their source selection. Download and normalization need no Docker access. Ignored data directories hold the original ZIP and normalized JSONL. A separate writer loads records, and a read-only role permits only the normalized fields. All Indexer requests verify the standalone CA.

## Event search tools

Run the independent probe to get the MCP input schemas and representative valid and invalid call results. Omitted dates use the actual capture interval. Search pages allow up to 25 records and offsets up to 150. The search reports timeouts or incomplete shards and returns an empty result when nothing matches. Aggregate results contain up to 12 groups.

| Tool | Input | Purpose |
| --- | --- | --- |
| `get_event` | `evidence_id` | Retrieve one stable event. |
| `search_events` | `filters`, `limit`, `offset` | Search approved fields by exact value. PID requires a host. |
| `get_process_tree` | `host`, `process_guid`, `limit` | Read process creation, children and a confirmed parent when available. |
| `search_network_events` | `filters`, `limit`, `offset` | Search recorded connections, binds and DNS. Use host and GUID to correlate. |
| `aggregate_events` | `group_by`, `filters` | Group by host, channel, event ID, kind, destination IP or destination port. |
| `search_archives` | `marker`, `start`, `end`, `limit` | Optional live-only marker search over a UTC interval of at most one day. |

Filter keys include UTC start/end, host, username, event ID, PID, process GUID, parent GUID, executable, source and destination IPs, destination port, channel, file hash and event kind. Missing fields are absent. The tools accept no index name, arbitrary DSL, filesystem path or write operation.

The query builder produces this filter block when asked for process-access records from the case host. A recorded run saves the complete actual request body when it is available.

```json
{
  "bool": {
    "filter": [
      {"term":{"dataset":"case_001"}},
      {"range":{"timestamp":{"gte":"2020-08-07T14:32:18.896000+00:00","lte":"2020-08-07T14:35:26.113000+00:00"}}},
      {"term":{"host":"workstation5.theshire.local"}},
      {"term":{"kind":"process_access"}}
    ]
  }
}
```

## Agent responsibilities and evaluation

| Role | Recorded read access |
| --- | --- |
| Single Agent | Union of SIEM, Endpoint and Network tools |
| Supervisor | Native specialist tools selected by the model |
| SIEM | `get_event`, `search_events`, `aggregate_events` |
| Endpoint | `get_event`, `search_events`, `get_process_tree` |
| Network | `get_event`, `search_network_events`, `aggregate_events` |
| Reporting | Review evidence support and outstanding questions |
| Optional Threat Intelligence | Local public CISA snapshot via `lookup_kev` |

Example questions ask for the source process's identity, whether its parent is known, and what same-GUID network activity is recorded. Direct searches by the observed host and GUID for access, process relationships, network connections and DNS. It retains the target and at most 12 contextual events, reserving space for different event kinds. The agents can choose what to query and refine subsequent searches. This compares end-to-end retrieval and reasoning. A fixed-evidence comparison would give each model the same frozen input.

The evaluator reads the separate answer key and reports schema and citation validity, classification, verified evidence coverage, answer-term matches and term matches supported by verified citations. Term matching can miss paraphrases or match an incorrect sentence. Human review remains important. Drafts record behavior, provenance and successful compromise separately.

## Query traces and GenSecAI

`trace.jsonl` records UTC time, run ID, agent and parent, tool, sanitized argument values, status, duration, count and observed evidence IDs. Python calls retain their initial or prefetch phase. Native ADK tool callbacks observe delegates and nested calls without changing tool behavior. The recorded connector returns the actual backend request body. For GenSecAI, the trace distinguishes the submitted MCP parameters from unavailable backend DSL. Live free text and sensitive fields are redacted. Keep traces and captures private.

Run `& $py lab/probe_event_search.py --live` for the live schemas and representative valid and invalid calls. `get_wazuh_alerts` accepts `agent_id`, `rule_id`, `rule_groups` (up to 20, any match), minimum `level`, `timestamp_start`, `timestamp_end`, `limit` (1–1,000), and `compact`. It supports ISO timestamps or relative date math. `search_security_events` requires `query` and accepts `agent_id`, `rule_id`, minimum `level`, `srcip`, `dstip`, `time_range` (`1h`, `6h`, `12h`, `1d`, `24h`, `7d`, `30d`), `limit`, and `compact`. Its text syntax supports quoted phrases, boolean operators and trailing-wildcard prefix matches. Use structured parameters for fields. The runtime probe found the benign marker through search, returned full records with `compact=false`, and rejected the invalid arguments. These tools search `wazuh-alerts-*`. [Saved runtime schemas and tests](../outputs/live/event-probe-2ef7ac8a2c17.json) · [Pinned GenSecAI tool reference](https://github.com/gensecaihq/Wazuh-MCP-Server/blob/v5.0.0/docs/api/alerts.md).

## Current live workflow

Follow the [standalone startup sequence](../README.md#docker-projects). The SOC Manager writes JSON archives and Filebeat sends them to Indexer alongside alerts. The dedicated archive reader searches the archive namespace. Use the alert ID for GenSecAI, or the full archive index:document ID to inspect a collected event. An HTTP access record and a rule match answer different questions.

```powershell
& $py datasets/import_dataset.py --provision-archives
& $py lab/probe_mcp.py --source live --agent-id 001
& $py lab/target_smoke.py ssh-normal
& $py lab/target_smoke.py ssh
& $py lab/target_smoke.py web-normal
& $py lab/target_smoke.py web-rejection
& $py lab/live_demo.py --kind authentication
```

The four service checks write the source log and evidence identifiers to outputs/runtime. The authentication demo writes a clearly marked simulated pattern to the collector log. Start the [watcher](final_demo.md#watch-a-fresh-alert) before generating a web rejection to exercise fresh-alert triggering. Keep receipts and live traces private. Archives increase both Manager and Indexer usage. Measure growth and retain the source logs and events required for replay. [Earlier storage measurements](v1.1_results.md#archives-and-juice-shop-telemetry) · [Wazuh event logging](https://documentation.wazuh.com/current/user-manual/manager/event-logging.html)

## Investigation skills

Prompt 5 and skills 3.0 focus on corroboration, exact values, authentication outcomes, source limits and what evidence would change the conclusion. --skills on loads role-specific Markdown and records its version. Versions baseline through 4 remain selectable for comparison.

- Incident analysis and triage draw on NIST CSF 2.0 incident-response profiling. The lab keeps scope, inquiry, escalation and response decisions separately. [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
- Independent corroboration, incident scope, recovery review and evidence handling draw on the CISA incident-response playbook. [CISA detection and analysis](https://www.cisa.gov/sites/default/files/2024-08/Federal_Government_Cybersecurity_Incident_and_Vulnerability_Response_Playbooks_508C.pdf#page=10)
- Explicit specialist objectives and handoffs draw on Omar Santos's harness design. Defensive ideas about LSASS access and alternative explanations inform the independently worded endpoint skill. [Santos harness](https://github.com/santosomar/AI-agents-for-cybersecurity/blob/main/part8_multi-agent_harness_spec/README.md) · [Santos LSASS skill](https://github.com/santosomar/mitre-attack-agent-skills/blob/main/enterprise/attack-ent-t1003-001-lsass-memory/SKILL.md)
- Authentication outcomes, credential-access labels and Windows process and network evidence draw on ATT&CK and the Sysmon event reference. [MITRE Brute Force](https://attack.mitre.org/techniques/T1110/) · [MITRE LSASS Memory](https://attack.mitre.org/techniques/T1003/001/) · [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

The local fixtures case_018 and case_027 include evidence available only by an exact correlation lookup. Initial and bulk results omit that corroborating row. Ground truth is outside the investigator inputs. To verify a pivot, check the prior returned value, the later exact query and its returned record. [Artifact contract](output_artifacts.md)

Rule interpretation and windowed corroboration use the Wazuh rules syntax reference. Investigator inputs project or mask lab-only labels where known. The pinned recording's original evidence remains unchanged. [Wazuh rule schema](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html)
