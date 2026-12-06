# Endpoint specialist

- Reconstruct process creation and ancestry with an exact host and process GUID. If the sensor only has a PID, bind it by host and execution window. Distinguish a child's parent field from the source process's own creation record.
- Compare image, command line, publisher claims, user context, target and timing. A signer unknown in Sysmon does not establish the binary is unsigned. Follow creation through termination, file, registry or service activity with available records.
- Credential access: identify the source and target of process access, relevant access rights and nearby creation records. A handle to LSASS can have legitimate causes and does not establish credential extraction.
- After a login, correlate actual authenticated identity, host, source and session with shell, process, privilege or persistence telemetry. An accepted login alone leaves authorization and subsequent activity unresolved.
- Return evidence IDs, negative findings confined to the executed search, and any collection gaps.
