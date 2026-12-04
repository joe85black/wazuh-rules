# Threat Intel (IOC lists)

Indicator matching against free, reputable threat-intel feeds using Wazuh CDB lists. Nothing is looked up at alert time, so there's no API latency or quota.

| File | Purpose |
|---|---|
| `151000-threat_intel_iocs.xml` | Rules 151000–151015 |
| `lists/` | The lists this repo may redistribute, plus `SOURCES.md` (provenance, counts, feed health) and `feed_state.json` |
| `update_manager_lists.sh` | Builds and refreshes the lists each manager makes for itself (run it daily) |
| `allowlist.txt` | Domains, IPs, hashes or CVEs you never want listed. A domain also covers its subdomains. |

## Two kinds of list

The licence of each feed decides where its list is built.

| List | Built from | Where it's built | Used by |
|---|---|---|---|
| `cisa-kev-cve` | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (US public domain). Value: known ransomware use | This repo, weekly GitHub Action | 151010, 151011 |
| `ipsum-attacker-ip` | [IPsum](https://github.com/stamparm/ipsum) level 3: IPs on 3+ public blocklists (Unlicense) | This repo, weekly GitHub Action | 151012–151015 |
| `spamhaus-drop` | [Spamhaus DROP](https://www.spamhaus.org/drop/), as `a.b.c.` address prefixes. Free to use, no redistribution licence | Each manager, no key needed | 151001, 151008 |
| `abusech-c2-ip` | [ThreatFox](https://threatfox.abuse.ch/) `ip:port` IOCs, [URLhaus](https://urlhaus.abuse.ch/) payload hosts | Each manager, abuse.ch Auth-Key | 151000, 151003, 151007 |
| `abusech-malicious-domain` | ThreatFox domains, URLhaus payload hosts | Each manager, abuse.ch Auth-Key | 151002, 151004–151006 |
| `abusech-malware-sha256` | ThreatFox SHA256 IOCs, [MalwareBazaar](https://bazaar.abuse.ch/) samples from the last 48 hours | Each manager, abuse.ch Auth-Key | 151009 |

Since 21 October 2026, abuse.ch exports need a per-account Auth-Key. Its ThreatFox, URLhaus and MalwareBazaar data is now under fair-use terms (free for authenticated, non-commercial users) rather than CC0. That's why the `abusech-*` lists are no longer committed here. Commercial use may need a Spamhaus subscription; check [abuse.ch's terms](https://abuse.ch/terms-of-use/) for your case. Feodo Tracker (no updates since March 2026) and the SSLBL IP list (deprecated January 2025) were dropped.

## Setting up the manager-side lists

1. Get a free Auth-Key at [auth.abuse.ch](https://auth.abuse.ch/). Without one, the `abusech-*` lists hold a single placeholder entry, and only Spamhaus DROP is built.
2. Store it on the manager:

   ```bash
   install -m 600 -o root -g root /dev/null /var/ossec/etc/abusech_auth_key
   echo 'YOUR-KEY' > /var/ossec/etc/abusech_auth_key
   ```
3. Run the bulk installer (`wazuh_socfortress_rules.sh`), which builds and registers every list. Or run `Threat Intel/update_manager_lists.sh` from a clone of this repo.
4. Schedule the refresh. It restarts the manager only when a list changed and `wazuh-analysisd -t` passes; otherwise it restores the previous lists.

   ```bash
   # /etc/cron.d/wazuh-threat-intel
   17 5 * * * root /opt/wazuh-rules/Threat\ Intel/update_manager_lists.sh >> /var/log/wazuh-threat-intel.log 2>&1
   ```

The key is part of the abuse.ch download URL, so the updater never prints URLs and strips the key from error messages.

## Noise controls and feed health

[`tools/update_threat_intel.py`](../tools/update_threat_intel.py) applies these rules:

- ThreatFox IOCs need confidence ≥ 75 and must have been first seen in the last 90 days. Compromised legitimate domains are skipped.
- Domains that are, or sit under, a Tranco top-20,000 site are dropped, so abused platforms like `github.com` never become IOCs.
- Private and reserved IPs are removed, and `allowlist.txt` entries are removed from every list.
- When a feed fails, its previous entries are kept for at most 14 days after its last success, then dropped, so a dead feed can't freeze old indicators in place. `feed_state.json` records each feed's last success and last error.
- The weekly Action commits what it could build, then **fails** if any feed failed, so a broken feed shows up as a red run and an email instead of going unnoticed.

## Rules

| Rule | Level | Fires when | Telemetry |
|---|---|---|---|
| 151000 | 12 | A process connects to a C2 or malware-hosting IP | Sysmon event 3 |
| 151001 | 10 | A process connects to a Spamhaus DROP netblock | Sysmon event 3 |
| 151002 | 12 | A process resolves a malicious domain | Sysmon event 22 |
| 151003 | 12 | Traffic to a C2 IP (flow, dns, tls or http event) | Suricata EVE (child of `Suricata/100002`) |
| 151004–151006 | 12 | DNS query, TLS SNI or HTTP host matches a malicious domain | Suricata EVE |
| 151007 / 151008 | 12 / 10 | Firewall logs show a connection to a C2 IP / DROP netblock | Any decoder that sets `dstip` and the `firewall` group |
| 151009 | 13 | FIM sees a new or changed file whose SHA256 is known malware | Wazuh syscheck (FIM) |
| 151010 | 13 | Vulnerability detection finds a CISA KEV CVE on an agent | Wazuh 4.8+ vulnerability detection (23503–23506) |
| 151011 | 14 | …and that CVE is used in ransomware campaigns | Same |
| 151012 | 12 | A successful login (sshd, PAM, web apps, …) comes from an IPsum-listed IP | Any rule in the `authentication_success` group with `srcip` |
| 151013 | 12 | A Windows logon (4624) comes from an IPsum-listed IP | Windows Security log (child of 60106) |
| 151014 | 12 | A Microsoft 365 sign-in comes from an IPsum-listed IP | Office 365 (child of 108001, `office_365.ClientIP`) |
| 151015 | 7 | A process connects to an IPsum-listed IP | Sysmon event 3 |

IPsum IPs probe the internet all day, so connection attempts from them aren't alerted on. A *successful* login from one is (151012–151014). The Suricata rules expect Suricata 6/7 EVE field names (`dest_ip`, `dns.rrname`, `tls.sni`, `http.hostname`).

## Refreshing the repo lists by hand

```bash
python tools/update_threat_intel.py     # --days 90 --tranco-top 20000 --max-stale-days 14
python tools/validate_rules.py
```

Exit status 0 means every feed worked, 3 means some feed failed (lists are still written), and 1 means nothing could be fetched. Output is sorted and deterministic.

## Triage tip

Wazuh doesn't copy a list entry's value into the alert. To see which malware family or report an indicator belongs to, look it up in the list file on the manager (value: `source/threat_type/malware`), or search for it on ThreatFox or URLhaus.

## Licences

CISA KEV is US public domain and IPsum is released under the Unlicense; both are redistributed here. Spamhaus DROP (see [its terms](https://www.spamhaus.org/drop/terms/)) and the abuse.ch fair-use feeds are fetched by each manager and never committed. The Tranco list is used only for filtering and isn't redistributed.
