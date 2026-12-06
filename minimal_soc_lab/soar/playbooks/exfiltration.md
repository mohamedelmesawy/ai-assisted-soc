# Suspected data exfiltration

| Step | Mode | Operator check |
|---|---|---|
| Collect | Automated | Retrieve flow, DNS, proxy and endpoint records. |
| Enrich | Automated | Compare volume and destination with local context. |
| Decide | Human | Check authorization and determine whether data contents or a completed transfer can be established. |
| Escalate | Human | Ticket the incident, assign an owner and preserve evidence. |
| Contain and eradicate | Manual after approval | Coordinate restricting egress and resolve the responsible process or policy. |
| Recover | Human | Verify approved egress and monitor similar destinations and volumes. |
| Report | AI draft, human validation | Record the evidence for transfer, uncertainty and actual recovery. |
