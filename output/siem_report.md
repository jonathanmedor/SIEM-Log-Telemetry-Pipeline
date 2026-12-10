# SIEM Log Telemetry & Security Detection Report

- **Run Timestamp:** `2026-12-10T16:30:00Z`
- **Raw Records Ingested:** `41`
- **Normalized Events:** `40` (`97.6%` ingestion success, `1` parse errors)
- **Detection Rules Evaluated:** `8`
- **Total Security Alerts:** `11`
- **MITRE ATT&CK Techniques Observed:** `T1003.008, T1070.001, T1078, T1078.002, T1098, T1110, T1110.001, T1110.003, T1548.003`

## Ingestion Health by Source

| Source File | Raw Records | Parsed | Parse Errors | Ingestion Rate |
| --- | ---: | ---: | ---: | ---: |
| `syslog_auth.log` | 26 | 25 | 1 | 96.2% |
| `windows_security_events.json` | 15 | 15 | 0 | 100.0% |

## Alert Severity Breakdown

| Severity | Count |
| --- | ---: |
| **Critical** | 4 |
| **High** | 4 |
| **Medium** | 3 |
| **Low** | 0 |

## Triggered Security Alerts

| Alert ID | Severity | Rule | Hosts | Users | Source IPs | MITRE ATT&CK | Summary | Recommended Action |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `ALT-001` | **Critical** | `DET-004` Windows Security Audit Log Cleared | DC-CORP-01 | adm_backup | 10.10.99.44 | T1070.001 | Windows Security Audit Log Cleared on DC-CORP-01 (user=adm_backup): The audit log was cleared. | Initiate Sev-1 incident response immediately: preserve upstream SIEM copies, investigate the acting account, and audit recent privilege changes. |
| `ALT-002` | **Critical** | `DET-002` Password Spraying Campaign | srv-bastion-01 | admin, root, ubuntu, postgres, test, oracle | 198.51.100.42 | T1110.003 | Password Spraying Campaign: 6 distinct user values observed within 10m for src_ip=198.51.100.42. | Block source IP, check targeted accounts for subsequent successful logons or lockouts, and enforce MFA/conditional access policies. |
| `ALT-003` | **Critical** | `DET-002` Password Spraying Campaign | DC-CORP-01 | alopez, jsmith, mchen, dpatel, rkim, DC-CORP-01$ | 192.0.2.88 | T1110.003 | Password Spraying Campaign: 6 distinct user values observed within 10m for src_ip=192.0.2.88. | Block source IP, check targeted accounts for subsequent successful logons or lockouts, and enforce MFA/conditional access policies. |
| `ALT-004` | **Critical** | `DET-003` Brute-Force Followed by Successful Logon | srv-bastion-01 | svc_deploy | 203.0.113.77 | T1110, T1078 | 4 failed authentication attempts followed by successful login for src_ip=203.0.113.77, user=svc_deploy within 10m. | Treat account as compromised: revoke active sessions immediately, reset credentials, inspect post-login commands, and isolate affected host. |
| `ALT-005` | **High** | `DET-005` Privileged Group Membership Escalation | DC-CORP-01 | adm_backup, svc_helpdesk | 10.10.99.44 | T1098 | Privileged Group Membership Escalation on DC-CORP-01 (user=adm_backup): A member was added to a security-enabled global group: Domain Admins. | Verify change ticket authorization for the group addition; if unauthorized, remove the user immediately and audit both actor and target accounts. |
| `ALT-006` | **High** | `DET-001` SSH Brute-Force Attempt | srv-bastion-01 | admin, root, ubuntu, postgres, test, oracle | 198.51.100.42 | T1110.001 | SSH Brute-Force Attempt: 6 events observed within 5m for src_ip=198.51.100.42. | Block offending source IP at perimeter firewall, verify no successful logins occurred from this IP, and confirm SSH password authentication is disabled. |
| `ALT-007` | **High** | `DET-006` Suspicious Privileged Command Execution | srv-bastion-01 | svc_deploy, root | — | T1548.003, T1003.008 | Suspicious Privileged Command Execution on srv-bastion-01 (user=svc_deploy): /bin/cat /etc/shadow | Review full session telemetry for the executing user, verify whether credential files were exfiltrated, and rotate exposed credentials. |
| `ALT-008` | **High** | `DET-005` Privileged Group Membership Escalation | srv-bastion-01 | root, svc_deploy | — | T1098 | Privileged Group Membership Escalation on srv-bastion-01 (user=root): add 'svc_deploy' to group 'sudo' | Verify change ticket authorization for the group addition; if unauthorized, remove the user immediately and audit both actor and target accounts. |
| `ALT-009` | **Medium** | `DET-008` Off-Hours Privileged Logon | srv-db-01 | root | 198.51.100.99 | T1078.002 | Off-hours privileged logon at 02:14 UTC on srv-db-01 by root from 198.51.100.99 (policy window 06:00-20:00 UTC). | Confirm whether an approved maintenance window was active; if unscheduled, contact the account owner and review subsequent host activity. |
| `ALT-010` | **Medium** | `DET-008` Off-Hours Privileged Logon | DC-CORP-01 | adm_backup | 10.10.99.44 | T1078.002 | Off-hours privileged logon at 03:22 UTC on DC-CORP-01 by adm_backup from 10.10.99.44 (policy window 06:00-20:00 UTC). | Confirm whether an approved maintenance window was active; if unscheduled, contact the account owner and review subsequent host activity. |
| `ALT-011` | **Medium** | `DET-007` Account Lockout Detected | DC-CORP-01 | DC-CORP-01$, rkim | 192.0.2.88 | T1110 | Account Lockout Detected on DC-CORP-01 (user=DC-CORP-01$): A user account was locked out due to repeated invalid logon attempts. | Correlate lockout source IP with failed logon telemetry to distinguish password spraying from misconfigured cached credentials. |
