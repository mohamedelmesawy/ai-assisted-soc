# Reproduce backend stabilization

## Fresh standalone bootstrap

Use these bootstrap commands on a new standalone deployment. The current workstation already has the configured credentials, certificates, recorded index, and collector enrollment.

```powershell
$py = '..\.venv\Scripts\python.exe'
& $py infrastructure/bootstrap.py init
docker compose -p minimal-soc-certs -f infrastructure/wazuh/generate-indexer-certs.yml run --rm generator
& $py infrastructure/bootstrap.py trust
& $py infrastructure/bootstrap.py topology
docker compose up -d --wait wazuh.dashboard
& $py infrastructure/bootstrap.py access
& $py infrastructure/bootstrap.py replay
& $py datasets/import_dataset.py --provision-archives
docker compose up -d --wait wazuh-mcp
docker compose -f docker-compose.targets.yml up -d
docker compose -f docker-compose.attack.yml up -d
```

## Genuine service checks

Run normal SSH and one rejected key from the isolated diagnostic client. The normal login proves authentication even though the account uses a disabled shell. Web activity exercises Nginx and Juice Shop. Use each new proof's exact IDs for reproduction.

```powershell
& $py lab/target_smoke.py ssh-normal
& $py lab/target_smoke.py ssh
& $py lab/target_smoke.py web-normal
& $py lab/target_smoke.py web-rejection
docker compose -f docker-compose.targets.yml exec -T ssh-target tail -n 12 /var/log/target-ssh/auth.log
docker compose -f docker-compose.targets.yml exec -T web tail -n 12 /var/log/lab-nginx/access.log
```

Rule 2501 matches one SSH disconnect message. The stock wording “too many authentication failures” can appear after one rejected key. Inspect actual authentication events, timestamps and ports before correlating attempts. The test 401 is one rejected HTTP login. A normal request may be archived without an alert. [Actual observations](final_results.md#acceptance)

## Isolated SSH login

When Wazuh is running, start the existing Targets and AttackBox projects. The isolated client resolves `ssh-target` on `minimal-soc_exercise`. The server's dedicated account is `lab-operator`. The normal key check runs from AttackBox and verifies the target key before logging in.

```powershell
docker compose -f docker-compose.targets.yml up -d
docker compose -f docker-compose.attack.yml up -d
& $py lab/target_smoke.py ssh-normal
```

For an authorized password login, enable the option only on `ssh-target`. Enter a fresh exercise password at the `passwd` prompt. Note the server fingerprint and compare it when SSH asks. The account uses a disabled shell, so the login can authenticate and still close without an interactive session.

```powershell
$env:LAB_SSH_PASSWORD_EXERCISE = '1'
docker compose -f docker-compose.targets.yml up -d --build --no-deps ssh-target
docker compose -f docker-compose.targets.yml exec ssh-target passwd lab-operator
docker compose -f docker-compose.targets.yml exec -T ssh-target ssh-keygen -lf /var/lib/lab-ssh/host_key.pub
docker compose -f docker-compose.attack.yml exec attackbox sh
```

From the AttackBox terminal, enter the authorized password once and exit that terminal afterwards.

```sh
ssh -o UserKnownHostsFile=/tmp/ssh-lab-known-hosts -o StrictHostKeyChecking=ask \
    -o PreferredAuthentications=password -o PubkeyAuthentication=no \
    -o NumberOfPasswordPrompts=1 lab-operator@ssh-target /bin/true
exit
```

Restore the key-only default and inspect the target source log. Wazuh Agent `001` reads this volume and sends the events to the Manager. JSON archives can contain successful authentication without an alert. For an observed SSH alert, use its exact alert ID in the investigation command. Genuine repeated SSH authentication and its correlation remain pending manual verification.

```powershell
Remove-Item Env:LAB_SSH_PASSWORD_EXERCISE
docker compose -f docker-compose.targets.yml up -d --no-deps ssh-target
docker compose -f docker-compose.targets.yml exec -T ssh-target tail -n 12 /var/log/target-ssh/auth.log
& $py lab/probe_mcp.py --source live --agent-id 001
$sshAlert = Read-Host 'Exact Wazuh SSH alert ID'
& $py experiments/02_single_adk.py --source live --alert-id $sshAlert
```

## Automatic investigation from synthetic ingestion

In one terminal launch the watcher and wait until it prints its selection. Replace agent `001` if your standalone inventory shows a different ID.

```powershell
$py = '..\.venv\Scripts\python.exe'
$watch = @('lab/watch_alerts.py','--enable','--architecture','direct','--rule-id','100103',
           '--agent-id','001','--location','/var/log/soc-lab/auth.log','--model','ollama_chat/gemma4:31b')
& $py @watch --seconds 160
```

In another terminal, emit a fresh set of synthetic log records. This exercises the Wazuh detection and investigation pipeline with authored telemetry. A subsequent watcher start resumes the same cutoff and should dispatch zero work for a completed receipt. Use `--architecture single` as a comparison. If a lookup is interrupted, recover the detection using the original marker and UTC time.

```powershell
$py = '..\.venv\Scripts\python.exe'
& $py lab/live_demo.py --kind authentication
$marker = Read-Host 'Existing manual marker'
$start = Read-Host 'UTC time when the marker was written'
& $py lab/live_demo.py --kind authentication --marker $marker --since $start
```

Rule 100103 correlates the failure records by a shared ID and time window. Rule 100104 records the authored flow observation. Run metadata preserves synthetic provenance. The investigator receives the observed fields with the ingestion labels withheld. Watcher receipts and the associated run and ticket paths are saved under `.lab/alert-triggers`.

## Comparison and response

```powershell
& $py evaluation/benchmark.py --source local --case case_018
& $py evaluation/benchmark.py --source local --case authentication
& $py evaluation/benchmark.py --source indexed --alert-id AUTH-SIEM-01
& $py evaluation/benchmark.py --source indexed --dataset case_001 --alert-id EVT-002451
$alert = Read-Host 'Exact Wazuh alert id'
& $py evaluation/benchmark.py --source live --alert-id $alert
$archive = Read-Host 'Exact archive index:document id'
foreach ($architecture in '01_direct_llm','02_single_adk','03_multi_adk') {
    & $py "experiments/$architecture.py" --source live --archive-event $archive --isolated-tickets
}
```

Each benchmark keeps its ticket isolated. Running an individual experiment without `--isolated-tickets` exercises the shared incident store. For an automatic ticket opened in the shared store, use `soar/response.py show <ticket-id>`. The closure approval audit recorded a denial. Review its request and decision files and observe the absence of an execution result. [UI artifact contract](output_artifacts.md)

## Additional checks

Refresh the allowlisted mapping snapshot when Indexer mappings change.

```powershell
& $py lab/probe_event_search.py --capture-schema
& $py lab/target_smoke.py ssh-normal
& $py lab/target_smoke.py ssh
& $py lab/target_smoke.py web-normal
& $py lab/target_smoke.py web-rejection
& $py evaluation/benchmark.py --source indexed --dataset case_001 --alert-id EVT-002451
& $py evaluation/benchmark.py --source local --case authentication
& $py evaluation/benchmark.py --source local --case case_018
& $py -m unittest discover -s tests -q
```

Inspect the effective default SSH configuration with the following read-only command.

```powershell
docker compose -f docker-compose.targets.yml exec -T ssh-target /usr/sbin/sshd -T |
  Select-String '^(pubkeyauthentication|passwordauthentication|permitrootlogin|allowusers|maxauthtries) '
```
