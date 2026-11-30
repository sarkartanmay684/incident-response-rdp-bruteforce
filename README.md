# RDP Brute Force Incident Response

This case study investigates suspected Remote Desktop Protocol (RDP) password guessing in a two-host Azure lab: a Windows client and an Active Directory domain controller. The question was whether repeated authentication failures led to unauthorized remote access.

**Finding:** No attacker-originated successful RDP logon was identified in the available logs. All 11 recorded successful remote-interactive logon events were associated with authorized lab administration.

## Findings

| Measure | Result |
| --- | --- |
| Windows Security event `4625` failures | **35,712**: 30,544 on the client and 5,168 on the domain controller |
| Distinct failed-logon source IPs | **61**, including one authorized administration source |
| Distinct attempted account names after normalization | **684** |
| Peak hourly volume | **1,411** failures in the hour starting September 10, 2026, at 04:00 UTC |
| Windows Security event `4624`, logon type 10 | **11** events, all associated with authorized lab administration |

`administrator` was the most frequently attempted name, with 12,534 failures. For one source that generated 2,079 failures, 637 of 2,077 gaps within activity bursts fell between 90 and 100 seconds (30.67%). That pattern was specific to the observed source, not a fixed cadence across the dataset.

All counted [event `4625` failures](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625) were type 3 network logons. They are failed authentication records, not 35,712 confirmed RDP connections. The volume and repetition were consistent with [MITRE ATT&CK T1110.001: Password Guessing](https://attack.mitre.org/techniques/T1110/001/).

## Investigation workflow

1. **Collect and preserve.** I exported Windows Security and Remote Desktop Services (RDS) logs, collected host artifacts with KAPE, and acquired memory with WinPmem. I recorded SHA-256 hashes and compared evidence copies against acquisition records.
2. **Build the timeline.** I parsed the EVTX exports with EvtxECmd and grouped failures by UTC hour, source IP, and attempted account. In a separate account and group change review, 14 of 40 events matched authorized tests. The other 26 stayed `Unknown` because their purpose could not be confirmed.
3. **Check for successful access.** I reviewed [Security event `4624`, logon type 10](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624) alongside RDS connection and session events, comparing host, account, source, and time. The 27 groups of related records were classified as authorized lab activity. They do not represent 27 distinct RDP sessions.

## Containment and lab teardown

The Azure review documented restricted inbound RDP rules. Activity Log records showed both target VMs were deallocated and the lab resource group deletion succeeded on November 24, 2026, at 19:56 UTC. The analysis used saved evidence and did not require reopening RDP.

## Evidence integrity and limitations

- **Security log versions:** The earlier and later records for the domain controller Security EVTX have different SHA-256 hashes. The totals here come from the combined `All-EVTX-Events.csv` export, which includes the later DC data. The earlier export is retained separately and was not counted again.
- **Memory analysis:** The DC memory backup matched the original acquisition hash. The other copy matched only its later working baseline. The earlier DC Volatility output was not tied to the verified acquisition, so it was excluded from the RDP access conclusion.
- **Log coverage:** RDS operational logs covered a shorter period than the Security logs. The finding applies to the available records and does not rule out activity outside that coverage.

## Companion files

| Repository path | Contents |
| --- | --- |
| `report/executive-summary.md` | Case outcome, impact, and actions in plain language |
| `report/technical-timeline.md` | UTC timeline, correlation method, and evidence limitations |
| `report/iocs.md` | Historical source and behavior indicators, excluding authorized administration activity |
| `playbooks/rdp-brute-force.md` | Analyst steps for triage, access verification, containment, and escalation |
| `analysis/charts/` | Hourly failures, source and username rankings, and timing distribution |

Raw EVTX files, memory images, KAPE collections, full hash manifests, and unredacted exports are kept private. The case can be reviewed without access to the lab or those files.

[NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) provides the CSF 2.0 framework for documenting the detection and response work in this case.

