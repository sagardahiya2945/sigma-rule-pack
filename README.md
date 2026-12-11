# Sigma Rule Pack — Windows Detection Rules Mapped to MITRE ATT&CK

A pack of **18 original Sigma detection rules** for Windows endpoints,
each one mapped to MITRE ATT&CK techniques and tactics, with a Python
validator and a pytest suite that keep the pack structurally sound and
its ATT&CK coverage honest.

Sigma is the vendor-neutral detection format used by detection
engineering teams: you write the logic once in YAML, then convert it to
whatever SIEM query language you run — Splunk SPL, Elastic EQL/KQL,
Microsoft Sentinel KQL, and more. This pack targets the telemetry a SOC
actually gets from Windows: Sysmon (process creation, process access,
registry, DNS) and the Windows Security event log.

## Why I built this

Reading alerts teaches you what a detection *says*; writing detections
teaches you why they fire, why they miss, and why they false-positive.
I wrote these rules from ATT&CK technique descriptions and my own lab
notes — each rule states the behaviour it catches, the log source it
needs, the false positives to expect, and a severity. The validator and
tests exist because a rule pack that isn't continuously checked rots:
duplicate IDs, malformed tags and dead selections creep in silently.

## Rule catalogue

| # | Rule | ATT&CK | Level | Log source |
|---|---|---|---|---|
| 1 | Office Application Spawning Suspicious Child Process | T1566.001 | High | Sysmon process creation |
| 2 | PowerShell Execution With Encoded Command | T1059.001 | High | Sysmon process creation |
| 3 | Certutil Downloading Remote File | T1105 | High | Sysmon process creation |
| 4 | Suspicious Process Spawned by WMI Provider Host | T1047 | Medium | Sysmon process creation |
| 5 | Registry Run Key Persistence | T1547.001 | Medium | Sysmon registry event |
| 6 | Scheduled Task Created via Schtasks Command Line | T1053.005 | Medium | Sysmon process creation |
| 7 | Local User Account Created via Net Command | T1136.001 | Medium | Sysmon process creation |
| 8 | Windows Security Event Log Cleared | T1070.001 | High | Security log (Event ID 1102) |
| 9 | Windows Defender Tampering via PowerShell | T1562.001 | High | Sysmon process creation |
| 10 | UAC Bypass via Ms-Settings Registry Hijack | T1548.002 | High | Sysmon registry event |
| 11 | Suspicious Access to LSASS Process Memory | T1003.001 | Critical | Sysmon process access |
| 12 | Mimikatz Credential Dumping Command Line Patterns | T1003.001 | Critical | Sysmon process creation |
| 13 | Suspicious System and Domain Discovery Commands | T1018, T1087.002, T1033 | Low | Sysmon process creation |
| 14 | PsExec Remote Execution Tool Activity | T1021.002 | High | Sysmon process creation |
| 15 | Service Created on Remote Host via Sc.exe | T1021.002, T1569.002 | High | Sysmon process creation |
| 16 | Possible DNS Tunnelling - Long Encoded Subdomain Queries | T1071.004 | Medium | Sysmon DNS query |
| 17 | BITS Abuse for Remote File Download | T1197 | Medium | Sysmon process creation |
| 18 | System Recovery Inhibited via Built-in Tools | T1490 | Critical | Sysmon process creation |

Severity mix: **3 critical · 8 high · 6 medium · 1 low.**

## ATT&CK coverage

**19 techniques across 11 tactics** — the full table lives in
[coverage.md](coverage.md). Summary (a rule can serve two tactics):

| Tactic | Rules | Tactic | Rules |
|---|---|---|---|
| Defense Evasion | 6 | Credential Access | 2 |
| Execution | 6 | Lateral Movement | 2 |
| Persistence | 4 | Initial Access | 1 |
| Command and Control | 2 | Privilege Escalation | 1 |
| Discovery | 1 | Exfiltration | 1 |
| Impact | 1 | | |

The weighting is deliberate: execution, persistence and defense evasion
are where endpoint telemetry is richest and a SOC gets the most chances
to stop an intrusion before impact.

## Validating the pack

```bash
pip install -r requirements.txt
python3 validate_rules.py
```

The validator loads every rule and checks: required Sigma fields
present, `id` is a valid and unique UUID, level/status are legal Sigma
values, references are URLs, ATT&CK tags are well-formed with at least
one tactic and one technique tag, the logsource is scoped, and the
detection block has a `condition` plus at least one named selection.

**Current result: 18/18 rules valid, 0 failed.**

## Tests

```bash
python3 -m pytest tests/ -v
```

**135 tests, all passing.** Beyond per-rule structure (fields, UUIDs,
levels, tags, detection shape, condition references), the suite guards
the pack's coverage contract: at least 15 rules, at least 8 tactics,
every core tactic covered, multiple rules for the high-value tactics
(execution, persistence, defense evasion, credential access), and at
least 12 distinct techniques. Removing a rule that empties a tactic
fails the build.

## Converting rules to SIEM queries

Rules are standard Sigma YAML, so the standard toolchain applies —
[pySigma](https://github.com/SigmaHQ/pySigma) via `sigma-cli`:

```bash
pip install sigma-cli
sigma plugin install splunk        # or: elasticsearch, microsoft-sentinel, ...
sigma convert -t splunk -p sysmon rules/win_lsass_memory_access.yml
```

That turns the vendor-neutral rule into a ready-to-run Splunk SPL
search (Elastic and Sentinel backends work the same way), which is the
whole point of Sigma: detection logic that survives a SIEM migration.

## Detection notes — what writing these taught me

- **The same technique wants two different log sources.** LSASS
  dumping is caught far more reliably by Sysmon process-access events
  (who opened LSASS, with what rights) than by watching for tool names —
  but the command-line rule still earns its place for the cases where
  process-access logging is absent. Layered, overlapping rules are a
  feature, not duplication.
- **Filters are half the rule.** Run-key persistence and LSASS access
  are only usable detections because of their exclusion lists
  (mainstream autostart software, system/security processes). An
  unfiltered version of either would drown an analyst queue in a day.
- **Severity should track response, not scariness.** Discovery
  commands are a *low* — they fire constantly under administrators and
  only matter in correlation. Deleting shadow copies is a *critical* —
  when it's real, encryption is minutes away and the correct response
  is to page someone.
- **Honest limits:** these rules are written and structurally verified,
  not yet tuned against a production event volume. Before real
  deployment they need a lab run against Sysmon telemetry with attack
  simulation (e.g. Atomic Red Team) to measure true/false positive
  rates per environment — that's the planned next step.

## Project structure

```
sigma-rule-pack/
├── rules/                  # 18 Sigma rules (YAML)
├── validate_rules.py       # structural validator (PyYAML)
├── tests/
│   └── test_rules.py       # 135 pytest checks incl. coverage contract
├── coverage.md             # tactic -> technique -> rule table
├── requirements.txt        # PyYAML + pytest
└── README.md
```

## Skills demonstrated

Detection engineering · Sigma rule authoring · MITRE ATT&CK mapping ·
Windows internals and Sysmon telemetry · YAML · Python (validation
tooling) · pytest · SOC operations thinking (severity, false-positive
management, layered detection)

---

*Built by Sagar Dahiya — final-year BSc Cyber Security student.
All rules are original, written from ATT&CK technique descriptions;
they are intended for learning and lab use and should be tested and
tuned before any production deployment.*
