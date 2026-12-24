# Container Security Assessment & Threat Detection Toolkit

Independent cybersecurity lab | Docker · Linux Auditd · Python · KQL

## Overview
This project evaluates container configuration risks, verifies selected runtime CVE patches, and analyzes command-execution telemetry. It uses benign test activity in a disposable Ubuntu VirtualBox VM; no successful container escape exploit is claimed.

## Environment
| Component | Observed version |
|---|---|
| Ubuntu | 22.04.5 LTS (Jammy) |
| Kernel | 6.8.0-149-generic |
| Docker Engine | 29.1.3 |
| containerd | 2.2.1 |
| runc | 1.3.4-0ubuntu1~22.04.1 |
| Architecture | x86_64 |
| Container image | busybox:1.36.1 |

## Repository files
- `docker_detector.py`: five configuration checks and JSON-formatted summaries.
- `vulnerability_check.py`: Ubuntu 22.04 package-version checks for two CVEs.
- `runtime_detector.py`: offline analysis of Docker event JSONL, flagging direct sh/bash execution.
- `kql/container_alerts.kql`: self-contained practice query with a reconstructed lab dataset.
- `REPORT.md`: observations, methodology and limitations.
- `evidence/README.md`: how to add reviewed original evidence.

## Reproduce on an authorized test VM
Prerequisites: Docker, Python 3, Ubuntu 22.04, local BusyBox image. Do not use a production system. Disable VM external network access and host integration after installing tools and pulling the image; verify isolation before test activity.

```bash
mkdir -p evidence
sudo docker run -d --name baseline-test --network none busybox:1.36.1 sleep 3600
sudo docker run -d --name hardened-test --network none --user 1000:1000 --read-only --cap-drop ALL --security-opt no-new-privileges busybox:1.36.1 sleep 3600
sudo python3 docker_detector.py
python3 vulnerability_check.py
```

In a separate terminal, collect Docker events:
```bash
sudo docker events --filter type=container --format '{{json .}}' | tee evidence/runtime-events.jsonl
```
While collection runs, execute benign test commands from another terminal:
```bash
sudo docker exec baseline-test id
sudo docker exec baseline-test sh -c 'echo test'
```
Stop collection with Ctrl+C and run `python3 runtime_detector.py` from the repository root.

## Results
| Test | Lab result |
|---|---|
| Configuration assessment | Baseline: 4 alerts (user, filesystem, privilege protection, capabilities); hardened: 0 across the selected checks (user-reported) |
| CVE patch assessment | Installed Ubuntu runc version is newer than both referenced fixed packages |
| Runtime monitoring | Screenshot shows six events for two commands, both exit code 0 |
| KQL analysis | Screenshot shows five alerts for baseline-test in the reconstructed dataset |

These results are scoped to selected rules. Zero alerts does not prove a system is secure. Shell execution is a review signal, not evidence of compromise. The CVE check is package-version based, not an exploit test. The KQL data is manually reconstructed, not ingested raw telemetry.

## References
- [Ubuntu CVE-2024-21626](https://ubuntu.com/security/CVE-2024-21626)
- [Ubuntu USN-7851-2](https://ubuntu.com/security/notices/USN-7851-2)
- [Docker Engine security](https://docs.docker.com/engine/security/)
- [Docker events](https://docs.docker.com/reference/cli/docker/system/events/)
- [Microsoft Learn: KQL let statement](https://learn.microsoft.com/en-us/kusto/query/let-statement)

## Evidence and responsible use
Use only systems you own or are authorized to assess. Original screenshots and logs should be added only after reviewing and removing personal data, credentials and other sensitive identifiers. No raw logs are fabricated in this repository.
