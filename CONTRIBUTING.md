# Contributing

## Before you open a PR

```bash
python tools/validate_rules.py          # must report 0 errors
python tools/test_emerging_threats.py   # if you touched Emerging Threats
```

CI runs the same checks, plus the Sysmon re-anchor drift check, Python compilation and `bash -n` on shell scripts. If you can, also load the rules on a test manager (`/var/ossec/bin/wazuh-analysisd -t`) and confirm the expected rule fires in `wazuh-logtest`.

## Rule IDs

- Use the range of the folder you're working in (see the README's rule ID map). A new integration gets a new block in the 200000–201999 range.
- New Emerging Threats rules go in 152000–152499 (150000–150099 is full). Threat Intel uses 151000–151049.
- Upstream now allocates 202000–202799 (cloud, identity, endpoint) and 210000–219999 (agentic AI). Don't add fork rules there, so upstream merges stay conflict-free.
- Don't reuse IDs below 100000 unless you are deliberately overwriting a Wazuh built-in with `overwrite="yes"`. In that case keep the built-in's parent, event ID and group.
- Wazuh 4.14 ships rules at 150100–150103, 150150, 184665–185013 and 500000–500102. The linter knows the full built-in list (`tools/wazuh_builtin_ruleset.json`).

## How Wazuh picks a rule

Sibling rules (children of the same parent) are evaluated **highest level first**, then in load order, and the first match wins. So:

- A low-level catch-all next to a higher-level specific rule is fine.
- A level-3 catch-all added as a sibling of a level-0 built-in hides every child of that built-in. Raise the built-in's level with an overwrite instead (see `Sysmon New Events`).

## Fields and regexes

- Windows eventchannel fields are camelCase: `win.eventdata.commandLine`, `win.eventdata.targetFilename`, `win.system.eventID`. The linter rejects PascalCase.
- Decoded Windows values keep backslashes doubled. In `type="pcre2"` patterns:
  - Use `\\` to anchor a file name (`\\cmd\.exe$`).
  - Use `\\+` between path components in the middle of a pattern (`\\+Temp\\+`), so it matches either representation.
- Fields without `type` use Wazuh's OS_Regex: no character classes, no `?`; `\.` means "any character".
- `<if_group>` is matched with OS_Match, so `sysmon_event1|sysmon_eid1_detections` means either group.
- `&`, `<` and `>` can't appear literally in rule XML. In PCRE2 patterns, write them as `\x26`, `\x3c` and `\x3e` rather than relying on `&amp;`-style entities.
- Use one `<field>` per field name. To combine conditions on one field, use a single PCRE2 pattern (for example a negative lookahead).

## MITRE ATT&CK

Wazuh 4.x resolves `<mitre>` IDs against the ATT&CK snapshot it bundles (May 2023 in 4.14). An ID it doesn't know produces no tactic or technique name and a warning on every alert. So each rule carries two things:

- `<mitre><id>`: the most specific technique **Wazuh knows**. For a newer technique, that's the old ID it replaced (T1562.001 for T1685) or its closest parent.
- An `attack.tNNNN` group with the **current** ATT&CK technique, when it differs. Search `rule.groups:attack.t1685` in the dashboard.

You can write the current ID in `<mitre>` and run `python tools/update_mitre_ids.py`; it applies both halves. The linter fails a rule whose `<mitre>` ID Wazuh can't resolve, a revoked ID without its `attack.*` successor group, or an `attack.*` group that isn't an active technique. Every detection rule (level 7 or higher) should have a `<mitre>` block.

After an ATT&CK release, run `python tools/refresh_reference_data.py --skip-wazuh --skip-sysmon`, then `update_mitre_ids.py`. After a Wazuh upgrade, run `refresh_reference_data.py --wazuh-tag vX.Y.Z --skip-sysmon` so the linter knows the new built-in rules and bundled ATT&CK.

## Threat-intel lists

Don't edit files in `Threat Intel/lists/` by hand; the weekly job regenerates them. Put false positives in `Threat Intel/allowlist.txt`, or change the filters in `tools/update_threat_intel.py`.

- **Check the licence before adding a feed.** Only public-domain or permissively licensed data (CISA KEV, IPsum) goes in the `repo` profile and gets committed. Anything else (Spamhaus DROP, abuse.ch fair-use data, anything that needs an API key) goes in the `manager` profile, which each manager builds for itself. Add its file name to `.gitignore`.
- A new feed needs an entry in `FEEDS` and a list in `LISTS`. A list that may come out empty gets a `PLACEHOLDER` entry, so the CDB file always compiles.
- Never print a URL that contains a key. The updater scrubs keys from errors; keep it that way.

## Sysmon rules

`Windows_Sysmon` rules key on the `RuleName` that sysmon-modular writes. After changing the pinned config (`Windows_Sysmon/sysmon_install.ps1`) or refreshing ATT&CK data, run `python tools/reanchor_sysmon.py` and commit the result together with `Windows_Sysmon/COVERAGE.md`.

## Syncing upstream

```bash
git fetch upstream && git merge upstream/main
python tools/update_mitre_ids.py && python tools/reanchor_sysmon.py && python tools/validate_rules.py
python tools/test_emerging_threats.py
```

Upstream re-introduces the old field casing and current-only ATT&CK IDs from time to time. The tools above fix most of it, and the linter flags the rest. Also watch for upstream rules that this fork removed on purpose. For example, 109211 stays out because it would shadow built-in rule 61608.

Upstream folder READMEs carry SOCFortress marketing headers and footers. This fork strips them on merge and keeps the technical content.
