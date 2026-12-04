# Security policy

## Reporting a problem

Report security issues in this repository's tooling privately, through GitHub's [private vulnerability reporting](https://github.com/joe85black/wazuh-rules/security/advisories/new). This covers the installer, the threat-intel updaters, the Active Response scripts and the GitHub Actions. Please don't open a public issue for these.

Include what's affected, how to reproduce it and the impact you expect. You should get a reply within a week.

## Not security issues

These are welcome as ordinary issues or pull requests:

- **Detection gaps or false positives.** A rule that misses an attack or fires on benign activity is a detection-quality bug.
- **Bad indicators in a threat-intel list.** Add the value to `Threat Intel/allowlist.txt` in a PR, or report it upstream to the feed (abuse.ch, IPsum, CISA).
- Vulnerabilities in Wazuh itself go to [Wazuh](https://github.com/wazuh/wazuh/security/policy). Problems in content merged from upstream can also go to [SOCFortress](https://github.com/socfortress/Wazuh-Rules).

## Handling secrets

- The abuse.ch Auth-Key lives only on the manager (`/var/ossec/etc/abusech_auth_key`, mode 600) or in the `ABUSECH_AUTH_KEY` environment variable. It is never committed, and the updater strips it from logs and error messages.
- The installer and `update_manager_lists.sh` run as root and restart the Wazuh manager. Read them before running them, and pin a commit or tag if you deploy from this repository automatically.
