# Wazuh Detection Rules

[![Validate rules](https://github.com/joe85black/wazuh-rules/actions/workflows/validate.yml/badge.svg)](https://github.com/joe85black/wazuh-rules/actions/workflows/validate.yml)
[![Update threat-intel lists](https://github.com/joe85black/wazuh-rules/actions/workflows/update-threat-intel.yml/badge.svg)](https://github.com/joe85black/wazuh-rules/actions/workflows/update-threat-intel.yml)

Detection rules and integrations for [Wazuh](https://wazuh.com/) 4.x (validated against **4.14.11**). This is a maintained fork of [SOCFortress/Wazuh-Rules](https://github.com/socfortress/Wazuh-Rules) that adds:

- open threat intel, refreshed weekly, with feed-health checks
- detections for current attacker techniques, exploited vulnerabilities and supply-chain compromises
- CI validation of every rule against the Wazuh built-in ruleset and MITRE ATT&CK

Wazuh's default ruleset is a solid baseline but light on modern endpoint, cloud and identity tradecraft. This repo adds about 3,090 rules, most of them ATT&CK-mapped and built around Sysmon telemetry, plus ~50 tool and cloud integrations.

> **Wazuh 5.0:** Wazuh 5.0 (in release candidates since October 2026) replaces XML rules, `if_sid` chains and CDB lists with Sigma rules in the indexer and KVDBs. This repository targets **Wazuh 4.x** and won't load on 5.x, and there's no official converter yet. See Wazuh's [4.x → 5.x rule migration guide](https://github.com/wazuh/wazuh/blob/main/docs/guide/migration/rules-4x-to-5x.md).

## What this fork adds

- **[Threat Intel](Threat%20Intel)** (151000–151015): CDB lists matched against Sysmon network and DNS events, Suricata EVE, firewall logs, FIM hashes, vulnerability-detection findings and successful logins.
  - The repo ships the lists it may redistribute: the CISA KEV catalog and IPsum attacker IPs. A GitHub Action refreshes them every Monday.
  - Each manager builds Spamhaus DROP and the abuse.ch ThreatFox, URLhaus and MalwareBazaar lists itself, with the operator's own free abuse.ch key, because those feeds don't allow redistribution.
  - Indicators from a feed that stops working expire after 14 days, and the Action fails loudly instead of freezing stale data.
  - Any KEV CVE on an agent alerts at level 13, or 14 if it's used by ransomware. A successful SSH, Windows or Microsoft 365 login from an IP on three or more public blocklists alerts at level 12.
- **[Emerging Threats](Emerging%20Threats)**:
  - **150000–150095:** ClickFix, RMM abuse, C2 tunnels, USB worms, BYOVD, infostealers, SMB staging, KEV post-exploitation (SharePoint ToolShell, ScreenConnect, PaperCut, WSUS), ADCS Certighost, RedSun, and the Axios and TanStack npm compromises.
  - **152000–152062 (H2 2026):** ScreenConnect CVE-2026-84869, AhsayCBS, the ChainDrop npm worm, the LiteLLM PyPI backdoors, Lynx ransomware, GoldenDMSA, LegacyHive, Linux Copy Fail, wp2shell, TeamCity, Zimbra, and Akira/Settra precursors. Every rule has positive and negative regression tests.
- **Working Sysmon rules.** About 250 upstream rules used PascalCase field names, which never match Wazuh's camelCase, and most rule-name conditions targeted names the current sysmon-modular config no longer emits. The Event 17 and Event 22 chains were also broken. All of this is fixed, and the installer pins a hash-verified sysmon-modular release; see [`Windows_Sysmon/COVERAGE.md`](Windows_Sysmon/COVERAGE.md).
- **MITRE ATT&CK that works on a real manager.** Wazuh 4.14 resolves `<mitre>` IDs against a bundled ATT&CK snapshot from May 2023, so newer IDs (T1685, T1204.004, …) produced no tactic data and a warning on every alert. `<mitre>` holds the closest ID Wazuh knows, and the current ATT&CK v20 technique is kept as an `attack.tNNNN` group. CI enforces both.
- **CI and tooling** in [`tools/`](tools): a linter for rule IDs, parents, groups, MITRE IDs, field names and list references; pattern regression tests; the threat-intel builder; and the Sysmon re-anchor script.
- **Kept in sync with upstream** (last merged 2026-12-04), with a README in every integration folder.

## Getting started

**Prerequisite:** Wazuh manager 4.x ([install docs](https://documentation.wazuh.com/current/index.html)). Windows detections also need [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) on agents. [`Windows_Sysmon/sysmon_install.ps1`](Windows_Sysmon/sysmon_install.ps1) installs it with a pinned, hash-verified sysmon-modular config.

### Option 1: install everything with the script

```bash
git clone https://github.com/joe85black/wazuh-rules.git
cd wazuh-rules && sudo bash wazuh_socfortress_rules.sh
```

The script:

1. Backs up `etc/rules`, `etc/decoders`, `etc/lists` and `ossec.conf`.
2. Copies every rule and decoder from this fork.
3. Builds the manager-side threat-intel lists. For the abuse.ch lists, put a free [abuse.ch Auth-Key](https://auth.abuse.ch/) in `/var/ossec/etc/abusech_auth_key` first.
4. Installs and registers every CDB list the rules reference.
5. Validates the configuration with `wazuh-analysisd -t`, then restarts the manager.

If anything fails, it restores the backup. Use `-r <git url>` / `-b <branch>` to install from another repo or branch. To keep the manager-side lists fresh, schedule [`Threat Intel/update_manager_lists.sh`](Threat%20Intel/README.md#setting-up-the-manager-side-lists) daily.

### Option 2: pick and choose

Each folder is self-contained. Copy the `.xml` rule files you want (and any decoders or lists the folder's README mentions) to the manager, then restart:

```bash
cp "Emerging Threats/"*.xml /var/ossec/etc/rules/
/var/ossec/bin/wazuh-analysisd -t      # configuration test
systemctl restart wazuh-manager
```

## Rule ID map

Keep your own custom rules clear of these ranges:

| Range | Contents |
|---|---|
| 61645–61653 | Overwrites of Wazuh's built-in Sysmon base rules ([Sysmon New Events](Sysmon%20New%20Events)) |
| 96600–96601 | Snyk (below Wazuh's custom range; doesn't clash with 4.14 built-ins) |
| 100000–101349 | Suricata, AWS WAF, Autoruns, Sigcheck, Domain Stats, MISP, OpenCTI, Maltrail, AbuseIPDB, Beelzebub, Sysmon Event 1–2, PowerShell (these ranges interleave) |
| 102101–121201 | Sysmon Events 3–22, Office 365 (108000), Office Defender (109000), Sysmon New Events (109209–109212) |
| 128101–128199 | Sysmon Event 29 (FileExecutableDetected) |
| 150000–150099 | Emerging Threats, 2025 – mid-2026 (full) |
| 151000–151049 | Threat Intel |
| 152000–152499 | Emerging Threats, H2 2026 onwards |
| 200000–201999 | Chainsaw, Yara, Auditd, Sysmon for Linux, Osquery, Packetbeat, Sysmon sensor health (200600–200699), vendor and API integrations, inventory |
| 202000–202799 | Cloud, identity and endpoint rules: LSASS (202000), AD attacks (202100), AWS CloudTrail/GuardDuty (202200), GitHub (202300), GCP (202400), Office 365 BEC (202500), Entra ID (202600), Claude Desktop (202700) |
| 210000–219999 | Agentic AI attack frameworks |
| 300001–300102 | Windows Sigma rules, Cisco Secure Endpoint |
| 400201–400225 | Open-Audit |
| 500010 | Wazuh manager self-monitoring |
| 600000+ | Active Response audit rules |
| 700001–700420 | Tetragon, PingCastle (700400) |
| 800100+ / 900000+ | SOCFortress custom detections; exclusion (noise-reduction) rules |

Wazuh 4.14 itself ships rules at 150100–150103, 150150, 184665–185013 and 500000–500102. The linter flags any collision with the built-in ruleset.

## Integrations index

### Windows endpoint

| Folder | What you get |
|---|---|
| [Windows_Sysmon](Windows_Sysmon) | The core: MITRE-mapped rules for Sysmon events 1–29, LSASS and injection detections, Sysmon sensor-health rules, and the Sysmon installer |
| [Sysmon New Events](Sysmon%20New%20Events) | Makes Sysmon events 17–29 visible (pipes, WMI, file delete, clipboard, tampering, executable written) |
| [Emerging Threats](Emerging%20Threats) | Current attacker techniques, KEV post-exploitation, 2026 exploits and supply-chain compromises |
| [Windows Sigma Rules](Windows%20Sigma%20Rules) | Sigma-converted detections for native Security, System and Application logs (no Sysmon needed) |
| [Windows Chainsaw](Windows%20Chainsaw) | [Chainsaw](https://github.com/WithSecureLabs/chainsaw) + Sigma scanning of event logs, with rules to ingest results |
| [Windows Powershell](Windows%20Powershell) | PowerShell script-block detections (PowerView/PowerSploit cmdlets, encoded commands, download cradles) |
| [Windows Autoruns](Windows%20Autoruns) | Sysinternals Autoruns persistence sweeps |
| [Windows Sysinternals Sigcheck](Windows%20Sysinternals%20Sigcheck) | Unsigned-binary sweeps via Sigcheck |
| [Windows Logon Sessions](Windows%20Logon%20Sessions) | Logon-session tracking and anomalies |
| [Active Directory Attacks](Active%20Directory%20Attacks) | Kerberoasting, AS-REP roasting and DCSync from domain controller logs |
| [Claude Desktop](Claude%20Desktop) | AI agent activity on Windows endpoints |
| [SOCFortress](SOCFortress) | Misc. custom Windows detections (ETW tampering, …) |
| [Exclusion Rules](Exclusion%20Rules) | Noise reduction: sinks known-benign events |

### Linux / cloud / containers

| Folder | What you get |
|---|---|
| [Sysmon Linux](Sysmon%20Linux) | Sysmon for Linux rules + decoder |
| [Auditd](Auditd) | auditd decoders + rules |
| [Falco](Falco) | Container runtime security events |
| [Tetragon](Tetragon) | eBPF runtime security (process exec, kernel probes, rootkit indicators) |
| [AWS](AWS) | CloudTrail, GuardDuty and Security Hub through the aws-s3 module, plus WAF events from CloudWatch |
| [GCP](GCP) | Google Cloud audit logs and Security Command Center findings |
| [GitHub](GitHub) | GitHub organisation audit log |
| [Agentic AI Attacks](Agentic%20AI%20Attacks) | About 65 AI agent attack frameworks (ARTEX, PentAGI, HexStrike, …) across endpoint, cloud and network telemetry |
| [Osquery](Osquery) | osquery pack results |
| [Yara](Yara) | YARA scan integration (active response scanning + rules) |

### Network & perimeter

| Folder | What you get |
|---|---|
| [Suricata](Suricata) | IDS alerts and EVE metadata (JSON eve.log) |
| [Packetbeat](Packetbeat) | Network flow/protocol metadata |
| [Modsecurity](Modsecurity) | WAF events |
| [OpnSense](OpnSense) | OPNsense / NAXSI logs + decoder |
| [Nmap](Nmap) | Scheduled Nmap scans indexed as events |
| [Maltrail](Maltrail) | Malicious-traffic detection events |
| [Beelzebub](Beelzebub) | SSH honeypot session alerts |

### Threat intel & enrichment

| Folder | What you get |
|---|---|
| [Threat Intel](Threat%20Intel) | CISA KEV, IPsum, Spamhaus DROP and abuse.ch CDB lists, with matching rules (no lookups at alert time) |
| [MISP](MISP) | IoC lookups against MISP |
| [OpenCTI](OpenCTI) | IoC enrichment via OpenCTI |
| [AbuseIPDB](AbuseIPDB) | IP reputation lookups |
| [Domain Stats](Domain%20Stats) | Domain age/first-seen enrichment (catches fresh phishing domains), AlienVault OTX |
| [DNStwist](DNStwist) | Typosquat/lookalike-domain monitoring |
| [SOCFortress API](SOCFortress%20API) | SOCFortress IoC API verdicts |

### EDR / AV / email / identity

| Folder | What you get |
|---|---|
| [Crowdstrike](Crowdstrike), [Cisco Secure Endpoint](Cisco%20Secure%20Endpoint), [Sophos](Sophos), [Trend Micro](Trend%20Micro), [F-Secure](F-Secure), [Office Defender](Office%20Defender) | Vendor EDR/AV alert ingestion |
| [Office 365](Office%20365) | Microsoft 365 audit activity and business-email-compromise detections |
| [Microsoft Entra ID](Microsoft%20Entra%20ID) | Entra ID Identity Protection risk detections |
| [Mimecast](Mimecast), [Sublime](Sublime) | Email security verdicts (blocked mail, phishing detections) |
| [Duo](Duo) | MFA denials, fraud reports, bypasses and push-bombing |

### Assessment, inventory & operations

| Folder | What you get |
|---|---|
| [Pingcastle](Pingcastle) | Active Directory security audit findings |
| [AD_Inventory](AD_Inventory) | Scheduled AD inventory collection |
| [Wazuh Inventory](Wazuh%20Inventory), [Software](Software), [SCA](SCA) | Syscollector/SCA results as indexed events |
| [Snyk](Snyk) | Dependency vulnerability findings |
| [Open-Audit](Open-Audit) | IT asset discovery events |
| [Pentest-Tools](Pentest-Tools) | External attack-surface scan findings |
| [SAP](SAP) | SAP security audit log integration |
| [DFIR-IRIS](DFIR-IRIS) | IR case-management activity |
| [Healthcheck](Healthcheck) | SIEM stack health probes |
| [Manager](Manager) | Wazuh manager self-monitoring (decoder + rules) |
| [Active Response](Active%20Response) | Windows response scripts (disable account, sinkhole domain, firewall block) + audit rules |

### Repo utilities

| File | Purpose |
|---|---|
| `wazuh_socfortress_rules.sh` | Bulk installer (backup → install rules, decoders and lists → config test → restart, with rollback) |
| `tools/validate_rules.py` | Linter run in CI: rule ID collisions (repo + Wazuh 4.14.11 built-ins), missing parents/groups, ATT&CK IDs, field casing, list references |
| `tools/test_emerging_threats.py` | Pattern regression tests for the Emerging Threats rules |
| `tools/update_threat_intel.py` | Builds the threat-intel CDB lists (repo profile weekly in GitHub Actions; manager profile on each manager) |
| `Threat Intel/update_manager_lists.sh` | Refreshes the manager-side lists and restarts the manager only after a passing config test |
| `tools/reanchor_sysmon.py` | Re-keys Sysmon rules on ATT&CK technique IDs and writes `Windows_Sysmon/COVERAGE.md` |
| `tools/update_mitre_ids.py` | Normalises `<mitre>` IDs for Wazuh 4.x and adds `attack.*` groups for the current technique |
| `tools/refresh_reference_data.py` | Refreshes the Wazuh built-in ruleset, Wazuh's ATT&CK snapshot, current ATT&CK and sysmon-modular reference data |
| `tests/` | Upstream's Docker-based `wazuh-logtest` harness for the 202000–202799 and Event 29 rules |
| `wazuh-certs-tool.sh` + `config.yml` | Wazuh indexer/manager certificate generation helper |
| `prexisting_sysmon_wazuh_uninstall.ps1` | Removes pre-existing Sysmon + Wazuh agent installs before re-deployment |

## Validation

Every push and pull request runs [`validate.yml`](.github/workflows/validate.yml):

```bash
python tools/validate_rules.py          # 0 errors required
python tools/test_emerging_threats.py
python tools/reanchor_sysmon.py && git diff --exit-code -- Windows_Sysmon/
```

These are static checks and can't replace a live test. After deploying, confirm the expected rule fires with `/var/ossec/bin/wazuh-logtest` and a real sample event, or run the Docker harness in [`tests/`](tests/README.md). If the manager fails to start, check `/var/ossec/logs/ossec.log`.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for ID allocation, MITRE and field conventions, and how to run the checks. Issues and PRs are welcome: new integrations, tuning, or false-positive reports. To report a security problem in the tooling, see [SECURITY.md](SECURITY.md).

## Credits & license

- Original rules and integrations: **[SOCFortress](https://www.socfortress.co/)** ([upstream repo](https://github.com/socfortress/Wazuh-Rules), [blog](https://socfortress.medium.com/)). Thank you for open-sourcing this.
- [Wazuh](https://wazuh.com/) team, [Taylor Walton](https://www.youtube.com/channel/UC4EUQtTxeC8wGrKRafI6pZg), [Juan Romero](https://github.com/juaromu).
- Detection logic in Emerging Threats rules 150070+ and 152030+ is adapted from [SigmaHQ](https://github.com/SigmaHQ/sigma) under the [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License). Agentic AI Attacks rules come from [ThreatDefence agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) (MIT).
- Threat-intel data: [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (public domain) and [IPsum](https://github.com/stamparm/ipsum) (Unlicense) are redistributed here. [Spamhaus DROP](https://www.spamhaus.org/drop/) and [abuse.ch](https://abuse.ch/) data are fetched by each manager under their own terms.
- The upstream repository doesn't declare a license. This fork preserves all upstream content and attribution. The fork's own additions (Emerging Threats rules 150000–150060 and 152000+, Threat Intel rules, `tools/`) are free to use without restriction.
