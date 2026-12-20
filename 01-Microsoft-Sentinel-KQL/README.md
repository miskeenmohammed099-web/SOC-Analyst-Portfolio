# Microsoft Sentinel – KQL Detection Queries

## Project Overview

This project contains practical Kusto Query Language (KQL) queries designed for SOC analysts to investigate security events, detect suspicious activities, and support threat hunting using Microsoft Sentinel.

**SIEM Platform:** Microsoft Sentinel
**Query Language:** KQL
**Framework:** MITRE ATT&CK

## 1. Brute Force Login Detection

**Objective:** Identify accounts experiencing repeated failed login attempts from the same IP address.

```kql
SigninLogs
| where TimeGenerated > ago(24h)
| where ResultType != "0"
| summarize FailedAttempts = count(),
            TargetUsers = make_set(UserPrincipalName)
    by IPAddress, bin(TimeGenerated, 10m)
| where FailedAttempts >= 5
| order by FailedAttempts desc
```

**Investigation:** Review the source IP, targeted accounts, failure reasons, and whether any subsequent successful login occurred.

**MITRE ATT&CK:** T1110 – Brute Force

## 2. Successful Login After Multiple Failed Attempts

**Objective:** Identify accounts with repeated failed sign-ins followed by a successful sign-in from the same IP address.

```kql
let FailedLogins =
    SigninLogs
    | where TimeGenerated > ago(24h)
    | where ResultType != "0"
    | summarize FailedAttempts = count()
        by UserPrincipalName, IPAddress
    | where FailedAttempts >= 5;
let SuccessfulLogins =
    SigninLogs
    | where TimeGenerated > ago(24h)
    | where ResultType == "0"
    | summarize LastSuccessfulLogin = max(TimeGenerated)
        by UserPrincipalName, IPAddress;
FailedLogins
| join kind=inner SuccessfulLogins
    on UserPrincipalName, IPAddress
| project UserPrincipalName, IPAddress,
          FailedAttempts, LastSuccessfulLogin
| order by FailedAttempts desc
```

**Investigation:** Validate whether the successful authentication was legitimate. Review MFA status, device information, location, and user activity.

**MITRE ATT&CK:** T1110 – Brute Force

## 3. Suspicious PowerShell Execution

**Objective:** Detect potentially suspicious PowerShell commands on endpoints.

```kql
DeviceProcessEvents
| where Timestamp > ago(24h)
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_any
    ("-EncodedCommand", "-enc",
     "FromBase64String", "DownloadString", "IEX")
| project Timestamp, DeviceName, AccountName,
          FileName, ProcessCommandLine,
          InitiatingProcessFileName
| order by Timestamp desc
```

**Investigation:** Examine the command line, parent process, user account, endpoint activity, and any network connections associated with the process.

**MITRE ATT&CK:** T1059.001 – PowerShell

## Prerequisites

- Microsoft Sentinel workspace with the Microsoft Entra ID Sign-in Logs connector enabled for the first two queries.
- Microsoft Defender for Endpoint data connected to Sentinel for the third query.
- Appropriate table access and permissions.

## Important Notes

- These queries are starting-point detections and should be validated in your own lab environment.
- Thresholds may need tuning based on normal organizational activity.
- A detection does not automatically confirm malicious activity.
- Investigate and correlate alerts before recommending containment.

## Project Status

- [x] Initial KQL detection queries documented
- [ ] Add additional detection scenarios
- [ ] Map detections to MITRE ATT&CK
- [ ] Add sample investigation reports
- [ ] Validate queries in a test environment
