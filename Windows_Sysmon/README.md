# Windows Sysmon

MITRE ATT&CK-mapped rules for [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) events on Windows agents, plus an installer that deploys Sysmon with a pinned config. Original ruleset by [SOCFortress](https://www.socfortress.co/).

| File | Purpose |
|---|---|
| `100100-…EVENT1.xml` … `121201-…EVENT6.xml` | One rule file per Sysmon event type (1, 2, 3, 6, 7, 10–15, 17, 18, 22) |
| `200070-sysmon_reload.xml` | Alerts when the Sysmon config is reloaded |
| `sysmon_install.ps1` | Installs Sysmon, or updates its config, using the pinned sysmon-modular config |
| `agent.conf` | Agent `localfile` block to collect `Microsoft-Windows-Sysmon/Operational` |
| `common-ports` | CDB list used by the Event 3 rules |
| `COVERAGE.md` | Generated report: which rules match the pinned config |

## Sysmon config

Most rules match the `RuleName` field that the Sysmon config writes into each event (`technique_id=T1218,technique_name=…`). `sysmon_install.ps1` installs [olafhartong/sysmon-modular](https://github.com/olafhartong/sysmon-modular) from release `configs-a45dedb13a43` (balanced profile, Sysmon 15.x) and checks its SHA256.

sysmon-modular now publishes prebuilt configs only as release assets. The old `raw.githubusercontent.com/.../master/sysmonconfig.xml` URL returns 404.

Rules written for older sysmon-modular rule names are re-keyed on the technique ID, so ATT&CK renames don't silently break them. About 690 Event 1 conditions match descriptive names (`Rubeus Pass-the-Ticket`, `Hashcat Password Cracking`, …) that come from SOCFortress's own Sysmon config, which isn't public. **Those rules never fire with sysmon-modular.** [`COVERAGE.md`](COVERAGE.md) has the per-file numbers.

## LSASS access, memory dumps and code injection (202000-202099)

`202000-sysmon_lsass_dump_injection.xml` fills gaps in the stock ruleset found by replaying public
attack recordings (stock rule 92900 only knows the LSASS access masks 0x1010 and 0x40). These rules
read the event itself, not the Sysmon configuration's RuleName, so they work with any configuration
that logs Events 1, 8, 10 and 11.

| Rule | Level | What it detects |
|---|---|---|
| 202000 | 14 | LSASS opened with full access (0x1fxxxx), except by security products in Program Files, Sysmon, wininit and csrss |
| 202001 | 14 | LSASS opened by rundll32, regsvr32, mshta, wscript, cscript or cmd |
| 202002 | 14 | Memory dump through comsvcs.dll MiniDump |
| 202003 | 12 | A `.dmp` file written by anything but Windows Error Reporting |
| 202004 | 12 | DLL injection through `mavinject.exe /INJECTRUNNING` |
| 202005 | 12 | A remote thread created by anything but dwm, csrss, wininit, services or smss |

## Sysmon Event 29: executable file written (109212, 128101-128199)

Sysmon 15.0 added Event 29, FileExecutableDetected, which needs a configuration with schemaversion 4.90 or later. It
logs an executable file being written (detected by its PE content, whatever the extension) with its hashes. It is
audit only: nothing is blocked. The stock ruleset has no rule for it, so without these rules every Event 29 stays
at level 0.

The parent, 109212 in `Sysmon New Events/109100-win_sysmon_new_events.xml`, puts every Event 29 at level 3.
`128101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT29.xml` then names and levels it by the RuleName that the SOCFortress
Sysmon configuration gives it. These rules match the exact RuleName strings, so a renamed filter in the
configuration falls back to the parent's level 3.

| Rule | Level | RuleName (`technique_name=`) |
|---|---|---|
| 128101 | 12 | Executable Written to Startup Folder |
| 128102 | 10 | Executable Written over Admin Share (`System` writing into `C:\Windows` over SMB) |
| 128103 | 12 | Executable Written with Double File Extension |
| 128104 | 12 | Executable Written by Office Application |
| 128105 | 12 | Executable Written by Windows Script Host |
| 128106 | 10 | Executable Written by System Binary Proxy |
| 128107 | 10 | Executable Written by WMI |
| 128108 | 10 | Executable Written by Download Utility |
| 128109 | 3 | Executable Written by PowerShell |
| 128110 | 3 | Executable Written by Windows Command Shell |
| 128111 | 10 | Executable Written to Staging Folder |
| 128112 | 3 | Executable Downloaded by Browser |
| 128113 | 3 | Executable Written to Downloads Folder |
| 128114 | 10 | PowerShell or cmd writing into one of the staging folders |

The configuration names an event after the first filter it matches, and it checks the writer before the staging
folders. A PowerShell or cmd write into `C:\Users\Public` therefore carries the PowerShell or cmd name, and 128114
raises it to the staging folder's level 10. Its folder list is the configuration's staging-folder list: keep the
two in step.

## Sysmon sensor health rules (200600-200699)

`sysmon_sensor_health_rules.xml` alerts when the Sysmon sensor itself stops working. Before these rules,
these cases were silent or only raised a generic level-5 event:

| Rules | What they cover |
|---|---|
| 200600-200601 | Sysmon service crashed or stopped (SCM 7031/7034/7036) |
| 200610-200612 | Sysmon EID 255: fatal errors and driver-queue drops (rate-limited) |
| 200620-200621 | Sysmon config changed (EID 16, with the config hash) and service stopped (EID 4) |
| 200630-200666 | Output of the Sysmon watchdog wodle: restarted, restart failed, missing, stale, heartbeat, recovered and suppressed repeats |
| 200640-200641 | Failures of the daily Sysmon config reload (children of 200070) |
| 200650-200651 | PowerShell's own `__PSScriptPolicyTest_*` probe files are suppressed (they caused about one level-9 alert per PowerShell launch as SYSTEM), and a level-12 alert fires if anything ever executes such a file |
| 200665 | The watchdog's own one-time `sc.exe` calls, relabelled to level 3 |

**Do not rename this file.** Wazuh loads `etc/rules` in name order, and these rules were tested loading
after every numbered SOCFortress file. Some of them attach to rules from those files: the `if_group`
children of the EID 1 rules, and the children of 200070.

The endpoint side is **not** installed by `wazuh_socfortress_rules.sh`. That is a watchdog script and the
config-reload script in each Windows agent group's shared folder, plus two `<wodle name="command">`
blocks in that group's `agent.conf`. Load these rules on the master first, then push the endpoint pieces;
in the other order, first-run results are lost. In a cluster, update the master only, then run
`PUT /cluster/restart`.

> `wazuh_socfortress_rules.sh` moves **every** `.xml` in this repository into `/var/ossec/etc/rules/`.
> Never commit a non-rule `.xml` here (an `agent.conf` snippet, a Sysmon config, test fixtures): the
> manager would try to load it as a rules file and analysisd would fail to start.

<!-- CONTACT -->
## Need Help?

## Changing the pinned config

1. Update `$sysmonconfig_release` and `$sysmonconfig_sha256` in `sysmon_install.ps1`. The hash is in the release's `SHA256SUMS`.
2. Set `SYSMON_CONFIG_TAG` in [`tools/reanchor_sysmon.py`](../tools/reanchor_sysmon.py) to the same release.
3. Run `python tools/reanchor_sysmon.py` and review the diff and `COVERAGE.md`.
4. Run `python tools/validate_rules.py`.

## Collecting the logs

Add the Sysmon channel to the agent (or use `agent.conf` through centralized configuration):

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```
