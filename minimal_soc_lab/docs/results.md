# Verification and results

These are the preserved V1.0 results. [V1.1 verification](v1.1_results.md).

Checks ran on Windows on 29 November 2026 with Python 3.12, Ollama `qwen3:8b`, Google ADK 1.27.1, MCP 1.30.0 and LiteLLM 1.83.7. Nine unit tests and `pip check` passed. The Python sources and both custom Wazuh XML files parsed.

## Archived live alert retest

The original Direct input was **191,313 bytes**. It contained Wazuh alert `1795961635.2110310`, rule `100101`, marker `6a0b8dbfa9e7`, and 49 unrelated SCA records. The original model classified the incident as suspected malware and cited six unobserved identifiers (`19007`, `19009`, `31135`, `31136`, `31137` and `31138`). Single and Multi classified the same alert as benign. The historical direct draft's 8,192-token context limit and input size show context pressure was possible. The provider did not record a truncation signal.

| Direct metric | Historical live run | Current offline replay of the same capture |
| --- | --- | --- |
| Classification | `suspected_malware` | `benign` |
| Target ID | `1795961635.2110310` | `1795961635.2110310` |
| Context records retrieved / retained | 49 / 49, plus a duplicate of the target in the context array | 49 / 0, target kept separately |
| Saved selected input | 191,313 bytes | 1,015 bytes |
| Schema | Valid | Valid |
| Evidence citations | Six IDs unobserved | Exact target ID, valid |
| Provider prompt tokens / completion tokens | Unavailable | 782 / 271 |
| Provider finish reason / prompt truncation | Unavailable / unknown | `stop` / unknown |
| Time | 15.781 s | 8.515 s of local inference and reporting |

The current result uses a saved capture and makes zero MCP calls. Its elapsed time excludes live retrieval. The live rule and the draft still require human review. A preceding offline run classified the capture as benign and omitted all citation IDs. That result remains available. A unit check also confirms that matching SCA can be retained for an SCA target and an unrelated SCA record is excluded from a simulated authentication alert with a same-marker companion.

[Original live Direct input](../outputs/live/direct-2ca33218e476/input.json) · [Historical Single](../outputs/live/single-b8f802899657/run.json) · [Historical Multi](../outputs/live/multi-1da7cbcab313/run.json) · [First offline replay](../outputs/archived_live/direct-9045e1b6b7aa/run.json) · [Final offline replay](../outputs/archived_live/direct-a7f6b5fe87d5/run.json).

To reproduce from a copy that includes the historical capture:

```powershell
& $py lab/replay_archived.py outputs/live/direct-2ca33218e476/input.json
```

## Local architecture results

All rows use Qwen3:8b and the same initial record per case. Coverage counts expected evidence IDs that appeared in the draft and could be verified in the run. Correct classification alone did not establish evidence coverage.

| Case | Architecture | Classification | Seconds | Schema / citations | Coverage | Visible model MCP calls | Delegations / results |
| --- | --- | --- | ---: | --- | ---: | ---: | --- |
| Authentication | Direct | `authentication_brute_force` | 19.094 | Yes / Yes | 100% | 0 | 0 / 0 |
| Authentication | Single | `authentication_brute_force` | 13.625 | Yes / Yes | 33% | 0 | 0 / 0 |
| Authentication | Multi | `authentication_brute_force` | 34.781 | Yes / No | 33% | 0 | 1 / 1 |
| Combined | Direct | `multi_stage` | 20.391 | Yes / Yes | 100% | 0 | 0 / 0 |
| Combined | Single | `multi_stage` | 13.250 | Yes / Yes | 0% | 1 | 0 / 0 |
| Combined | Multi | `inconclusive` | 14.766 | Yes / Yes | 0% | 0 | 1 / 1 |
| Generated authentication | Direct | `authentication_brute_force` | 18.860 | Yes / Yes | 100% | 0 | 0 / 0 |
| Generated authentication | Single | `authentication_brute_force` | 18.109 | Yes / Yes | 100% | 1 | 0 / 0 |
| Generated authentication | Multi | `authentication_brute_force` | 26.766 | Yes / No | 25% | 0 | 1 / 1 |

The Direct rows each made one initial MCP read and one Python prefetch. The Single calls shown were `get_local_alert` on Combined and `get_local_evidence` on the generated case. An earlier authentication run called both but returned malformed JSON. Another Combined run called both and verified all four expected records. These runs show that a native tool call can occur independently of a valid draft and that repeated runs can have different coverage.

The parent model was offered the four specialist tools `siem`, `endpoint`, `network` and `reporting` with the native ADK `request` string parameter. The observed delegation in each Multi row went to SIEM, and each returned a visible result. The Combined and generated fixture both include host and network evidence. Standalone corroboration through both dedicated specialists was not observed. Nested specialist MCP counts remain unavailable in the parent trace. The generated-case Multi draft cited supporting IDs that the parent could not verify.

[Authentication comparison](../outputs/benchmarks/local-5687948e32de.json) · [Authentication supervisor retest](../outputs/benchmarks/local-7fddd9a4f325.json) · [Combined comparison](../outputs/benchmarks/local-56892033da24.json) · [Combined supervisor retest](../outputs/benchmarks/local-10d04d431e35.json) · [Generated comparison](../outputs/benchmarks/local-7139f332402c.json) · [Generated supervisor retest](../outputs/benchmarks/local-d5260268348f.json) · [Earlier malformed single-agent output](../outputs/local/single-3663f06c57ee/raw.txt).

## Standalone runtime verification

Before startup, all four loopback ports accepted a bind check. The rendered Compose configuration placed all bind mounts inside the standalone directory and used three project networks and 16 named volumes. Bootstrap generated 10 fresh secrets and a separate CA. Docker Desktop listed six running standalone services after startup, with Manager and MCP healthy. The original project had no containers in the active Docker context at either check and its 15 named volumes were still present. [Service inventory and isolation](../outputs/runtime/standalone-infrastructure.json).

The Dashboard served the login page over verified HTTPS. Anonymous access to the application redirected, a deliberately incorrect password returned 401, and the generated admin credential returned 200, set a session cookie, and allowed a 200 response from the application. The recreated Linux endpoint had a different container ID and the same key checksum, Wazuh ID `001`, `active` status, and `synced` group configuration. [Dashboard results](../outputs/runtime/standalone-dashboard.json) · [Enrollment evidence](../outputs/runtime/standalone-endpoint.json).

The replay writer bulk-indexed one alert and three related records. The reader got the exact alert and all three related records via MCP. The reader's write and out-of-scope search were denied. The writer's direct read and out-of-scope search and write were denied. The authorized write control reached a 409 version conflict under a deliberately impossible precondition, and no probe document was created. The first dry-run attempt returned 400 because the installed Indexer rejected `perform_permission_check`. [Confirmed permission checks](../outputs/runtime/standalone-indexer-permissions-confirmed.json) · [Initial attempt](../outputs/runtime/standalone-indexer-permissions.json) · [Dry-run compatibility](../outputs/runtime/standalone-indexer-dry-run-support.json) · [Indexed MCP results](../outputs/indexed/mcp-probe-0f95eed42f5a.json).

Wazuh generated benign alert `1795972047.1405363` under rule `100101`. The controlled exercise produced alert `1795972055.1407289` under rule `100103` and the same-marker companion `1795972055.1409499` under rule `100104`. Both were retrieved through GenSecAI MCP. The exercise appended simulated log records and made no login attempts. [Benign capture](../outputs/live/demo-28316e817a4a.json) · [Controlled capture](../outputs/live/demo-59ad6c5f0e3b.json) · [Live MCP results](../outputs/live/mcp-probe-a779b6ba72e2.json).

Every architecture used Qwen3:8b and the exact same alert within each comparison. All nine reports passed structural validation. Citation validity checks record IDs observed by the run. It does not establish that a cited record supports every assertion.

| Source and target | Experiment | Classification | Seconds | Citations valid | Python initial / prefetch | Visible model MCP calls | Delegations / results |
| --- | --- | --- | ---: | --- | --- | ---: | --- |
| Indexed `AUTH-SIEM-01` | Direct | `inconclusive` | 22.812 | Yes | 1 / 1 | 0 | 0 / 0 |
| Indexed `AUTH-SIEM-01` | Single | `authentication_brute_force` | 11.015 | Yes | 1 / 0 | 0 | 0 / 0 |
| Indexed `AUTH-SIEM-01` | Multi | `authentication_brute_force` | 24.109 | No | 1 / 0 | 0 | 1 / 1 |
| Live benign `1795972047.1405363` | Direct | `benign` | 8.765 | Yes | 1 / 1 | 0 | 0 / 0 |
| Live benign `1795972047.1405363` | Single | `benign` | 9.000 | Yes | 1 / 0 | 0 | 0 / 0 |
| Live benign `1795972047.1405363` | Multi | `inconclusive` | 12.625 | Yes | 1 / 0 | 0 | 1 / 1 |
| Live control `1795972055.1407289` | Direct | `benign` | 22.531 | Yes | 1 / 2 | 0 | 0 / 0 |
| Live control `1795972055.1407289` | Single | `benign` | 11.828 | Yes | 1 / 0 | 0 | 0 / 0 |
| Live control `1795972055.1407289` | Multi | `benign` | 33.062 | Yes | 1 / 0 | 0 | 2 / 2 |

The indexed Direct cited all expected evidence and missed the fixture classification. The Single matched the fixture label and cited only the initial alert. The Multi matched the label but cited `AUTH-END-01` without a corresponding parent-visible record. Single chose no MCP calls in these runtime comparisons. Multi delegated to SIEM on each target and additionally to Endpoint for the live control. No network specialist delegation was observed. Nested MCP calls are unavailable in the parent trace.

Direct kept the benign target and excluded all 49 contextual records. It used 784 prompt tokens. For the controlled target it kept eight of 49 contextual records, including the simulated companion, and excluded 41, including 38 SCA records. It used 2,689 prompt tokens. It cited the target and all eight retained records. Single and Multi cited the target alone. All three called the controlled exercise `benign` overall. Their labels describe the simulated activity and do not distinguish the repeated-failure pattern that Wazuh detected from the absence of a real attack.

An initial benign comparison passed the alert ID as an unquoted numeric PowerShell argument. PowerShell rounded the ID and all three runs reported the alert unavailable. The successful rerun used the unchanged string from the demo artifact.

[Indexed comparison](../outputs/benchmarks/indexed-eb2c5ada6acc.json) · [Benign comparison](../outputs/benchmarks/live-35101cd28f02.json) · [Controlled comparison](../outputs/benchmarks/live-5b943d631092.json) · [Rounded-ID attempt](../outputs/benchmarks/live-a75c334c7cfb.json).

## Final test matrix

| Component | Check | Result |
| --- | --- | --- |
| Local | Direct, Single and Multi | Executed. All three returned schema-valid reports on the selected fixtures. Classification and evidence coverage varied, as shown above. |
| Local MCP | Each of four configured tools | Passed individually for authentication and the generated case. See [tool reference](mcp_tools.md). |
| Indexed | Seed preview | Passed for the built-in and generated authentication fixtures. Both previews targeted only the dedicated replay indexes. |
| Docker | Standalone bootstrap and startup | Passed. Four available loopback ports, fresh credentials and CA, three scoped networks, 16 scoped volumes, and six running services. |
| Dashboard | Connectivity and authentication | Passed. Verified HTTPS, anonymous redirect, invalid credential rejection and authenticated access. |
| Endpoint | Enrollment and identity after recreation | Passed. Agent `001`, active and group synced, with its enrollment key preserved under a new container ID. |
| Indexed | Actual synthetic indexing and scoped HTTPS permissions | Passed. Four records indexed. Authorized access and forbidden reads and writes were verified. |
| Indexed MCP | All four configured tools | Passed. Exact alert and all three case records available. |
| Indexed | Direct, Single and Multi | Executed. All three reports passed structural validation. Classification, citations and coverage varied. |
| Live MCP | All five configured tools | Passed. Alert listing, event search, inventory, health and process inventory returned data. |
| Live | Benign alert generation | Passed. Rule `100101` fired and MCP returned `1795972047.1405363`. |
| Live | Controlled repeated-failure and companion rules | Passed. Rules `100103` and `100104` fired and MCP returned both same-marker alerts. |
| Live | Direct, Single and Multi | Executed on both exact targets. All six reports passed structural and citation validity checks. |
| Evaluation | Evidence filtering, calls and delegation | Passed as an observation check. Direct retained the controlled companion and excluded unrelated records. Multi returned SIEM and Endpoint results on the control. No network specialist delegation was observed. |
| Models | Qwen3:8b and external opt-in | Local Qwen inference verified. Unit check rejected an external model without explicit permission. Cloud provider integration unverified. |
| Generation | Generate a compatible case | Passed. `generated_24e9ea4f` contains one initial alert and four supporting records. [Case](../data/generated_24e9ea4f/case.json) · [Separate answer key](../evaluation/ground_truth/generated_24e9ea4f.json). |
| Generation | Investigate and prepare generated data for indexed replay | All three local experiments ran. Direct and Single matched the answer key with complete verified coverage. Seed preview passed. |
| Evaluation | Ground-truth separation | Seed tests and MCP payload inspection verified that answer keys are loaded by the evaluator only. |
| Security | Source isolation | Unit tests verified exact live matching, replay exclusion and credential separation. The real-source probes used separate MCP services and the indexed reader was denied access outside replay. |
| Threat intelligence | Optional CISA lookup | MCP matched a public CVE in catalog version `2026.11.27` and returned null for a missing CVE. |
| SOAR | Human approval protections | Unit tests covered denial, mistyped approval and duplicate decisions. CLI ticket, escalation, request and denial also passed. Isolation and restoration were untested. |
| Portability | Detached source copy | Unit tests, seed preview, four MCP reads and fresh credential bootstrap passed using the installed pinned Python dependencies. |
| Docker | Main and certificate-generator Compose | Static validation and runtime certificate generation passed. The bootstrap fix restored the generated leaf files' original permissions after preparing them for loopback TLS. |

The runtime work used the explicitly authorized `minimal-soc` project. No actions modified the original `soc-capstone` stack or its volumes. No consequential SOAR actions were executed. Commands for reproducing the runtime tests are in [first-time setup](../README.md#2-first-time-setup), [indexed replay](../README.md#7-indexed-replay) and [live detection](../README.md#8-live-detection).

## Changes by area

| Files | Change |
| --- | --- |
| `experiments/`, `models/llm.py` | Three independent entry points retain visible model and native runner code. Direct uses the LiteLLM completion helper. External providers require an explicit opt-in. |
| `connections.py`, `evidence.py`, `report.py` | Standalone connections, relevance-based live context and separate retrieval, model input, citation and trace artifacts. |
| `docker-compose.yml`, `.env.example`, `infrastructure/` | Standalone Compose copy, fresh credentials and trust, scoped replay identities, endpoint persistence and simulated log rules. |
| `connectors/`, `lab/` | Fixture and replay readers, existing GenSecAI endpoint, independent probes, archived-input replay, and the separate safe log and seed demonstrations. |
| `generation/`, `data/`, `evaluation/` | Reusable generation prompt, validated neutral fixture, separate ground truth and verified-coverage scoring. |
| `soar/`, `tests/`, `README.md` and `docs/` | Standalone approval workflow, exercises, regression checks and installation instructions. |

## Python source line counts

19 files and 1,941 physical lines, including the standalone bootstrap, SOAR and tests.

| Python source | Lines |
| --- | ---: |
| `connections.py` | 223 |
| `connectors/indexed_server.py` | 71 |
| `connectors/kev_server.py` | 33 |
| `connectors/local_server.py` | 48 |
| `evaluation/benchmark.py` | 75 |
| `evidence.py` | 71 |
| `experiments/01_direct_llm.py` | 54 |
| `experiments/02_single_adk.py` | 83 |
| `experiments/03_multi_adk.py` | 116 |
| `generation/generate_incident.py` | 121 |
| `infrastructure/bootstrap.py` | 257 |
| `lab/live_demo.py` | 96 |
| `lab/probe_mcp.py` | 98 |
| `lab/replay_archived.py` | 46 |
| `lab/seed_wazuh.py` | 54 |
| `models/llm.py` | 34 |
| `report.py` | 136 |
| `soar/response.py` | 208 |
| `tests/test_sources.py` | 117 |
