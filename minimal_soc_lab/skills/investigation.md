# Investigation

- Write the scope from the seed first: sensor, observed behavior, UTC window, asset and affected identity. Identify the highest-impact unanswered question before collecting more events.
- Treat an alert as a hypothesis. Test the likely malicious explanation and one ordinary alternative. Find a second source, verify it refers to the same entity and state what would change the conclusion.
- Build an ordered chain from what preceded the action, the marked activity and the resulting outcome. Use an exact session, process GUID, account, host or request ID once it appears in a tool result. Keep similar but unrelated observations separate.
- Separate a rule match, the behavior the records support and a confirmed outcome. Attribute an observed rejection to the relevant session. Treat an actual authorized operation as evidence when authorization is observed.
- Finish with the verified scope, unresolved questions, sensor or retention limits, and which uncertainty warrants escalation. An unsuccessful query, an empty result and a question never searched have different meanings.
