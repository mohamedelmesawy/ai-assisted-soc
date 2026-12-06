# Authentication brute force

| Step | Mode | Operator check |
|---|---|---|
| Collect | Automated | Correlate the SIEM alert, endpoint authentication and TCP flow records. |
| Enrich | Automated | Retrieve offline source indicator context. |
| Decide | Human | Check whether a success followed the failures, then evaluate scope and severity. |
| Escalate | Human | Create a ticket and record the analyst and owner. |
| Contain | CLI with explicit approval | Request isolation only when warranted. It disconnects the fixed endpoint from the exercise web network. |
| Eradicate | Manual | Resolve the underlying identity issue and preserve evidence. |
| Recover | CLI with fresh approval, human verification | Restore the exercise link and check both Wazuh agent status and normal traffic. |
| Report | AI draft, human validation | Record the detection gap and verified outcomes. |
