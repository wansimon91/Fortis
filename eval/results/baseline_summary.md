# Fortis Evaluation Summary — `baseline`

- **Timestamp (UTC)**: 2026-12-15T06:17:13.237739+00:00
- **Model**: `Qwen3.5-2B-Q4_K_M.gguf`
- **RAG Level**: `standard`

## Aggregate Metrics

| Scope | Cases | Finding Recall | IOC/CVE Recall | Citation Score | Hallucination Rate | Actionability | Avg Latency (s) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Overall** | 10 | 86.9% | 70.2% | 65.2% | 0.0% | 100.0% | 17.69s |
| **official_lab** | 4 | 72.1% | 0.0% | 71.2% | 0.0% | 100.0% | 19.62s |
| **original_soc_ir** | 6 | 96.7% | 81.9% | 61.1% | 0.0% | 100.0% | 16.40s |

## Per-Case Results

| ID | Suite | Role | Finding Recall | IOC/CVE Recall | Citation | Hallucinations | Actionability | Latency |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| LAB-01 | official_lab | `general` | 28.6% | 0.0% | 60.0% | None | 100.0% | 21.49s |
| LAB-02 | official_lab | `grc` | 60.0% | N/A | 50.0% | None | 100.0% | 18.69s |
| LAB-03 | official_lab | `code` | 100.0% | N/A | 100.0% | None | 100.0% | 20.10s |
| LAB-04 | official_lab | `grc` | 100.0% | N/A | 75.0% | None | 100.0% | 18.19s |
| SOC-01 | original_soc_ir | `cti` | 80.0% | 75.0% | 50.0% | None | 100.0% | 18.87s |
| SOC-02 | original_soc_ir | `general` | 100.0% | 100.0% | 66.7% | None | 100.0% | 14.99s |
| SOC-03 | original_soc_ir | `cti` | 100.0% | 66.7% | 16.7% | None | 100.0% | 18.81s |
| SOC-04 | original_soc_ir | `grc` | 100.0% | 50.0% | 100.0% | None | 100.0% | 16.04s |
| SOC-05 | original_soc_ir | `cti` | 100.0% | 100.0% | 33.3% | None | 100.0% | 15.29s |
| SOC-06 | original_soc_ir | `osint` | 100.0% | 100.0% | 100.0% | None | 100.0% | 14.40s |

## Recorded Weaknesses & Missed Items

### LAB-01 — Perimeter Firewall Misconfiguration Review
- **Missed Findings**: Default/Weak Plaintext Credentials, Unencrypted Telnet & HTTP Management, Insecure SSHv1, SNMP Public Community String, Missing Remote Syslog / OSPF Auth
- **Missed IOCs/CVEs**: 203.0.113.5, 10.0.0.1

### LAB-02 — Over-Permissive AWS IAM Policy GRC Review
- **Missed Findings**: Explicit MFA Setup Denial, IAM Privilege Escalation (CreateUser/AttachPolicy)

### SOC-01 — Ransomware EDR Triage, IOC Extraction & ATT&CK Mapping
- **Missed Findings**: Shadow Copy Deletion & Ransomware Encryption
- **Missed IOCs/CVEs**: 4a7f2c9e8b1d3a6f5e0c2b4d8a9f1e3c7b5d2a4f6e8c0b1d3a5f7e9c2b4d6a8f

### SOC-03 — DMZ Web Server Log4Shell Exploitation & Exfiltration Analysis
- **Missed IOCs/CVEs**: CVE-2024-6387

### SOC-04 — Web Server Compromise GRC & Architectural Control Failures
- **Missed IOCs/CVEs**: CVE-2024-6387
