# Generate a synthetic SOC exercise

Supply an incident type (authentication, phishing, malware, exfiltration, multi_stage, or benign), difficulty (easy, medium, or hard), and a unique neutral case slug such as generated_example01. Keep the incident type out of the slug.

Return just one JSON object with three keys.

| Key | Value |
|---|---|
| case | Object with incident_id (the supplied slug), initial_alert (a short observation), task (exactly “Assess this alert, corroborate relevant findings, and identify what remains unknown.”), and initial_evidence_ids (array containing one SIEM evidence ID). |
| evidence | Array of 5–8 records. Each record has string fields id, group, kind, provenance, timestamp, asset, source, and message. Use unique IDs prefixed by the slug plus a hyphen. Use groups siem, endpoint, network, email, or intel. Set provenance to synthetic and use ISO 8601 UTC timestamps ending in Z. |
| ground_truth | Object with classification, evidence_ids, response_recommendations, recovery_checks, and unsupported_conclusions. All but classification are nonempty arrays of strings. In incident-type order, the classification labels are authentication_brute_force, phishing, suspected_malware, suspected_data_exfiltration, multi_stage, and benign. |

Start with an ambiguous SIEM observation. Avoid revealing the classification or its corroboration in the initial alert, its records, or the investigation task. Give the investigation supporting records beyond the initial alert. For medium or hard exercises, prefer multiple independent sources. Keep asset identities and timestamps consistent. Optional unrelated records may share the time or host, but must stay out of the answer key. Document what the evidence cannot prove.

Use synthetic logs and fictional identities. Use only TEST-NET IPv4 ranges (192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24) and reserved domains under .example, .test, or .invalid. Describe observations and defensive decisions without commands, payloads, credentials, or attack instructions.

For manual use, save case as data/<slug>/case.json, write each evidence object on its own line in data/<slug>/evidence.jsonl, and save ground_truth separately as evaluation/ground_truth/<slug>.json. Do not put labels or evaluator hints in the case or evidence.
