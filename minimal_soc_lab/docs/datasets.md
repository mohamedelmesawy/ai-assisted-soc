# Security dataset catalog

Recorded telemetry, synthetic fixtures, and live Wazuh data use separate retrieval paths. The lab presents the neutral identifier `case_001` to investigators.

## Downloadable datasets

| Resource | Telemetry and format | Official download and size | License and ground truth | Lab status and future use |
| --- | --- | --- | --- | --- |
| OTRF Security Datasets | Atomic and campaign recordings across Windows, Linux and cloud platforms. Formats vary. The selected Windows capture is a ZIP of line-delimited JSON. | Repository or catalog download. Selected ZIP 716,749 bytes, containing 43,478,765 bytes of JSON. | MIT. Some recordings include scenario context. The lab's question key lives separately from the evidence. | The selected file was downloaded and all normalized records compared against the originals. Other OTRF data were not ingested. Future use includes cross-host correlation. [Repository](https://github.com/OTRF/Security-Datasets) · [License](https://github.com/OTRF/Security-Datasets/blob/master/LICENSE) |
| OTRF catalog | Notebooks describing available captures, environments, formats and fields. | Browse online and follow each recording's download link. Size varies. | Source repository license. Some notebooks describe the scenario or expected behavior. | Used to identify the selected recording. A future iteration could choose an additional recording with distinct sensors. [Catalog](https://securitydatasets.com/) |
| Splunk BOTS v1 | Windows events, Sysmon, web, firewall, network and Suricata. Pre-indexed TGZ, JSON and CSV options. | Publisher's download links. Full pre-indexed 6.1 GB, attack-only 135 MB compressed. | CC0 dedication. Splunk and add-ons are licensed separately. The CTF scoreboard is a separate project. | Cataloged only. A narrow web or network CSV export could support a future investigation. [Publisher](https://github.com/splunk/botsv1) |
| Splunk BOTS v2 | Windows, Linux, directory, web, network, database and Office 365 telemetry. Pre-indexed Splunk TGZ. | Publisher's links and MD5. Full 16.4 GB, attack-only 3.2 GB. | CC0 dedication. Platform and add-ons are licensed separately. The dataset has a companion CTF scoreboard. | Cataloged only. A scoped export could support cross-platform correlation. [Publisher](https://github.com/splunk/botsv2) |
| Splunk BOTS v3 | AWS audit and flow, email, web, network, endpoint and SaaS logs. Pre-indexed Splunk TGZ. | Publisher's link and MD5. 320.1 MB. | CC0 dedication. Platform and add-ons are licensed separately. The dataset has a companion CTF scoreboard. | Cataloged only. A scoped export could support a multi-cloud audit task. [Publisher](https://github.com/splunk/botsv3) |
| EVTX Attack Samples | Windows and Sysmon EVTX, index and ATT&CK technique mapping. | Download individual EVTX files from GitHub. Publisher lists about 200 examples. Aggregate bytes unverified. | GPL-3.0. Technique mapping provides context. No standard question set was found. Review sample notices before redistribution. | Cataloged only. Useful for future EVTX-to-JSON normalization and detection validation. [Repository](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) |

## Interactive training references

These rooms provide hosted exercises and questions. Use the official room and the required account or subscription. Public archive formats, per-room download sizes and redistribution rights were not verified. No room data or keys were extracted.

| Room | Telemetry and focus | Future use |
| --- | --- | --- |
| Benign | Endpoint investigation of an infected host. | Practice separating suspicious activity from background events. [Room](https://tryhackme.com/room/benign) |
| Servidae | Workstation logs and indicators of compromise. | Practice backing indicators with event citations. [Room](https://tryhackme.com/room/servidae) |
| Detecting AD Credential Attacks | Splunk-based AD and endpoint detection exercises. | Compare the evidence needed for distinct credential-access behaviors. [Room](https://tryhackme.com/room/detectingadcredentialattacks) |
| Threat Hunting: Foothold | Hosted hunt for activity suggesting initial user or host compromise. | Practice narrowing time and host and corroborating a lead. [Room](https://tryhackme.com/room/threathuntingfoothold) |
| ItsyBitsy | ELK investigation of a possible command-and-control communication alert. | Practice corroborating a network lead. [Room](https://tryhackme.com/room/itsybitsy) |

## Pinned recording

The OTRF source is *Empire Mimikatz LogonPasswords*, dataset `SDWIN-190518202151`. This is an exported lab recording. Keep the upstream scenario description and this catalog outside investigator prompts. [Official notebook](https://securitydatasets.com/notebooks/atomic/windows/credential_access/SDWIN-190518202151.html) · [Pinned repository file](https://github.com/OTRF/Security-Datasets/blob/be0e82209deae630529fa2fa289dacf360b52351/datasets/atomic/windows/credential_access/host/empire_mimikatz_logonpasswords.zip).

| Property | Verified value |
| --- | --- |
| Commit | `be0e82209deae630529fa2fa289dacf360b52351` |
| Archive SHA-256 | `bb4c057b62d781be5426e011872ba1a15070c07afbb24848a14458f4b22b06fb` |
| Normalized time range | 2020-08-07 14:32:18.896–14:35:26.113 UTC |
| Records | 6,026 |
| Channels | Windows PowerShell 2,949, PowerShell Operational 1,695, Security 702, Sysmon Operational 679, WMI Activity Operational 1 |
| Source IDs | The original `RecordNumber` is retained. A stable `EVT-######` ID uses the nonblank JSON record ordinal for citations across channels. |
| Time fields | Correlation uses original Sysmon `UtcTime` when present, otherwise the source `@timestamp`. Both the original ingest time and raw event fields are retained. |
| Preservation | SHA-256 and per-event equality checked. The replay reader's projection and index field restrictions exclude the raw payload, source scenario text and the evaluation key. |

The capture supports process access, process-linked connections, a DNS record and child-process evidence. The source process's own creation and parent, packet contents and successful extraction or reuse of credentials are unconfirmed. The lab treats these as gaps.
# Recorded provenance and compatible JSONL ingestion

The course replay `case_001` uses OTRF recording `SDWIN-190518202151`, published by Roberto Rodriguez and pinned at `be0e82209deae630529fa2fa289dacf360b52351`. The author documents a controlled Empire/Mimikatz scenario and labels it T1003.001. That is scenario metadata from the author. The pinned host ZIP contains 6,026 Windows event rows, no alert envelope fields and no literal Mimikatz or `logonpasswords` string in its decoded top-level text fields. A selected Sysmon event, `EVT-002451`, starts the investigation. [Official OTRF scenario](https://securitydatasets.com/notebooks/atomic/windows/credential_access/SDWIN-190518202151.html) · [Registry](../datasets/registry.json).

The independent recorded evidence supports PowerShell accessing LSASS, a `whoami.exe` child, same-GUID connections and DNS. The published scenario identifies the planned mechanism and reports adversary-side activity. The scoped telemetry in the Indexer supports suspected credential access and leaves the exact tool, successful extraction and compromise unconfirmed. The five locally authored questions and their key remain separate from OTRF scenario metadata. Generated cases carry a separate synthetic answer key. Directly indexing either source exercises retrieval, while the simulated-log workflow and target checks exercise the Wazuh Manager and its rules.

Use the compatible JSONL entry point for a new dataset that is registered with its own approved `soc-recorded-…-vN` index, time interval, provenance, seed and questions. Provision the newly approved names once. Each nonempty line must hold one JSON object such as the [two-record example](../datasets/examples/normalized-auth.jsonl). It requires `id`, `dataset`, `provenance`, `timestamp`, `host` and `kind`. The other permitted fields match `PUBLIC_FIELDS`. Use numeric JSON values for ports and process IDs and a list of complete hashes for `file_hash`. Keep original data, when needed, inside the `raw` object. The recorded reader cannot access `raw`.

```powershell
& $py datasets/import_dataset.py --provision --dataset case_example --normalized datasets/examples/normalized-auth.jsonl --index
& $py experiments/01_direct_llm.py --source indexed --dataset case_example --alert-id EVT-000001 --model gemma4:31b
```

The normalized importer validates the entire file before indexing. Reuse the same assigned IDs when reseeding. The pinned OTRF workflow verifies the original ZIP separately. Prepare and normalize additional formats separately before registering the dataset.
