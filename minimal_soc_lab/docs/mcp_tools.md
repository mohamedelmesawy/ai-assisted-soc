# MCP tool reference

V1.1 adds a separate recorded event-search server and an optional archive marker lookup. [Schemas, probes and examples](investigation.md#event-search-tools).

Run the probe from the lab root with the Python environment described in the README. A probe JSON file records the server's actual `inputSchema` for each discovered tool, call status and a short output sample. Use `--agent-id <id>` if live inventory contains multiple endpoints and you want to test a specific one.

```powershell
& $py lab/probe_mcp.py --source local --case authentication
& $py lab/probe_mcp.py --source indexed --alert-id AUTH-SIEM-01
& $py lab/probe_mcp.py --source live
```

## Local SOC fixtures

MCP uses stdio and needs no credential. Each tool exposes an empty input object. The selected case is fixed when the process starts. The table shows observed samples from the authentication fixture.

| Tool | Specialist | Purpose | Argument → sample |
| --- | --- | --- | --- |
| `get_local_alert` | SIEM | Initial exercise alert | `{}` → one record, `AUTH-SIEM-01` |
| `get_local_evidence` | SIEM | All fixture evidence | `{}` → four records |
| `get_local_endpoint` | Endpoint | Host observations | `{}` → one record, `AUTH-END-01` |
| `get_local_network` | Network | Network, email and synthetic intelligence | `{}` → `AUTH-NET-01` and `AUTH-IOC-01` |

All four passed. Fixtures provide only the supplied records. [Probe artifact](../outputs/local/mcp-probe-6d721e881935.json).

## Wazuh Indexer dedicated replay evidence

The connector uses stdio. Its internal HTTPS requests require the scoped replay reader and trusted CA. Each tool exposes an empty input object at the Python server declaration. The alert ID is fixed when the process starts.

| Tool | Specialist | Purpose | Argument → observed sample after seeding |
| --- | --- | --- | --- |
| `get_indexed_alert` | SIEM | Exact seeded alert | `{}` → `AUTH-SIEM-01` |
| `get_indexed_evidence` | SIEM | Events linked to the seeded case | `{}` → endpoint, network and synthetic intel records |
| `get_indexed_endpoint` | Endpoint | Related endpoint records | `{}` → `AUTH-END-01` |
| `get_indexed_network` | Network | Related network, email and synthetic intelligence | `{}` → `AUTH-NET-01` and `AUTH-IOC-01` |

All four calls passed against the standalone Indexer over verified HTTPS using the replay reader. The connector returns only replay-index records and caps the event search at 50. [Runtime probe and schemas](../outputs/indexed/mcp-probe-0f95eed42f5a.json).

## GenSecAI Wazuh MCP 5.0.0

Streamable HTTP requires a bearer token issued for the configured `wazuh:read` key. All five calls completed against the standalone service. The two alert tools use `compact: false` in the probe to retrieve Wazuh record IDs. The compact responses in the earlier probe omitted those IDs.

| Tool | Specialist | Purpose | Input → observed output |
| --- | --- | --- | --- |
| `get_wazuh_alerts` | SIEM | Indexer alerts by time, agent, rule or group | `{"limit":3,"compact":false}` → three alert records, including `1795972055.1409499` |
| `search_security_events` | SIEM, Network | Search Wazuh alert contents | `{"query":"SOC-LAB-AUTH-PIPELINE","time_range":"24h","limit":3,"compact":false}` → benign alert `1795972047.1405363` |
| `get_wazuh_agents` | Endpoint | Registered agent inventory | `{"limit":20}` → two active agents, including endpoint `001` |
| `check_agent_health` | Endpoint | Status of one known agent | `{"agent_id":"001"}` → `active`, `healthy` |
| `get_agent_processes` | Endpoint | Periodic Syscollector process inventory | `{"agent_id":"001","limit":3}` → three process inventory records |

Alert searches cover `wazuh-alerts-*`. Inventory IDs and process IDs do not identify security alerts. Health reflects agent connectivity. Process telemetry depends on the last inventory scan. Search output does not cover email or raw network traffic. [Runtime probe and schemas](../outputs/live/mcp-probe-a779b6ba72e2.json) · [Earlier compact probe](../outputs/live/mcp-probe-93d715f57656.json) · [Pinned alert schemas](https://github.com/gensecaihq/Wazuh-MCP-Server/blob/v5.0.0/docs/api/alerts.md) · [Pinned agent schemas](https://github.com/gensecaihq/Wazuh-MCP-Server/blob/v5.0.0/docs/api/agents.md).

## Optional read-only CISA KEV MCP

CISA maintains the public JSON catalog. This helper reads a downloaded snapshot and passes only a CVE ID into the local lookup. It uses the lab's existing MCP dependency, needs no key, and has no Docker service or access to case directories. The optional integration was tested over real MCP with the `2026.11.27` catalog. A matching public CVE returned its entry, and a missing ID returned `null`. A catalog match supplies public vulnerability context. It cannot establish exploitation on a particular host. [CISA's maintained mirror](https://github.com/cisagov/kev-data).

```powershell
New-Item -ItemType Directory -Force .lab | Out-Null
Invoke-WebRequest "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json" -OutFile .lab/kev.json
npx -y @modelcontextprotocol/inspector --cli $py connectors/kev_server.py .lab/kev.json --method tools/call --tool-name lookup_kev --tool-arg cve_id=CVE-2026-120705
```

The inspector command requires Node.js. The tool takes `{"cve_id":"CVE-2026-120705"}` and returns `source`, `catalog_version` and `entry`. The course example bundles catalog retrieval with network scanning tools, so the standalone lab uses the CISA snapshot and a one-tool process. [Omar Santos's MCP examples](https://github.com/santosomar/AI-agents-for-cybersecurity/tree/main/part5_agents_and_mcp_servers/mcp_servers_examples) · [MCP Inspector](https://github.com/modelcontextprotocol/inspector/blob/main/clients/cli/README.md).

AbuseIPDB and VirusTotal require their own accounts and API keys, so they remain unconfigured and unverified. If used separately with authorization, configure the respective API key in your environment and submit only approved indicators. No reputation data from either service was consulted. [AbuseIPDB API](https://docs.abuseipdb.com/) · [VirusTotal authentication](https://docs.virustotal.com/reference/authentication).
# Additional read-only tools in the final backend

| Source | Tools | Bounds and provenance |
| --- | --- | --- |
| Recorded, structured | `get_event`, `search_events`, `get_process_tree`, `search_network_events`, `aggregate_events` | Dedicated recorder role, fixed Indexer namespace and projected fields. |
| Recorded, generic | `search_query` | `--search-mode generic` exposes exact `field=value` terms joined by uppercase `AND` or `OR`. Three alternatives, six fields each, 25 rows per page, offset 0–150 and backend request timeout. The tool rejects scripts, unknown fields and arbitrary indexes. Stable ID and relationship tools remain available. |
| Offline Enterprise ATT&CK | `get_technique`, `search_techniques` | Pinned official v20.1 STIX, verified byte length and SHA-256. Active keyword search, 1–10 results. Exact lookup can report deprecated or revoked IDs. |
| Local Threat Intelligence | `lookup_indicator` | Exact local lookup by IP, domain, URL, hash or executable. Maintained in `knowledge/threat_intel.json`. Results are explicitly simulated. An unknown indicator has unknown reputation. |
| Live archive | `get_archive_event`, `search_archives` | Dedicated archive role. Full document ID or bounded marker query. HTTP metadata, exact IDs and observable backend request are retained. |

Generic queries use the same recorded time range, read role and index as structured search. For example, `kind=dns AND host=WORKSTATION5.theshire.local OR kind=network AND destination_port=80` requests two alternatives. Quote field values containing spaces. GenSecAI's live query tools use their native contract. Backend DSL is unavailable for those external MCP calls.

```powershell
& $py connectors/mitre_server.py --download
& $py lab/probe_extensions.py
& $py lab/probe_event_search.py --dataset case_001
& $py lab/probe_mcp.py --source live --agent-id '001'
```

ATT&CK metadata and local simulated reputation provide context. Cite incident evidence when proposing a mapping or classifying an indicator. The catalog is versioned separately from reports. [Official v20.1 release](https://github.com/mitre-attack/attack-stix-data/releases/tag/v20.1) · [Pinned manifest](../knowledge/mitre/source.json).

## Closure search parameters

Fixture evidence tools accept bounded limit and offset, optional exact correlation_id, and the filters host, username, source_ip, kind, authentication_result, start and end. The exact lookup can reveal a protected result identified in a prior observation. A returned-record count and next_offset describe the page. Archive search accepts the UTC window, a marker or an exact SSH filter, and an offset. The backend count is a candidate count and can exceed the number of structured authentication rows returned. An empty typed result is distinct from an unavailable Indexer or rejected request.

## Schema discovery

The local describe_evidence method reports observed fixture fields, types and advertised filter parameters. Structured and generic recorded queries reject unsupported keys. The standalone Indexer snapshot comes from its field-capabilities API, and the recorded snapshot also reports fields with no observed values. Capture it with lab/probe_event_search.py --capture-schema. Existing scoped readers cannot call the mapping APIs on this deployment. The snapshot command uses the existing operator identity for read-only calls, while runtime agents retain the original scoped identities. Parsed SSH account and outcome values come from archive log text and are separate from native Indexer mappings. [OpenSearch field capabilities](https://docs.opensearch.org/latest/api-reference/search-apis/field-caps/)
