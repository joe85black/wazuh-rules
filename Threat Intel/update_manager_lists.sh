#!/usr/bin/env bash
# Refresh the threat-intel CDB lists that each Wazuh manager builds itself:
# Spamhaus DROP, plus abuse.ch ThreatFox / URLhaus / MalwareBazaar when an
# abuse.ch Auth-Key is configured. Restarts the manager only if a list changed
# and the configuration test passes; otherwise the previous lists are restored.
#
# Run as root from a clone of this repo:
#   ./update_manager_lists.sh
# The key comes from $ABUSECH_AUTH_KEY or /var/ossec/etc/abusech_auth_key
# (one line, owned by root, mode 600). Get one free at https://auth.abuse.ch/.
#
# Daily schedule example (/etc/cron.d/wazuh-threat-intel):
#   17 5 * * * root /opt/wazuh-rules/Threat\ Intel/update_manager_lists.sh >> /var/log/wazuh-threat-intel.log 2>&1
set -euo pipefail

OSSEC=${OSSEC:-/var/ossec}
LISTS_DIR="$OSSEC/etc/lists"
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
UPDATER="$HERE/../tools/update_threat_intel.py"
KEY_FILE="$OSSEC/etc/abusech_auth_key"
# Keep in sync with MANAGER_LISTS in tools/update_threat_intel.py.
MANAGED=(spamhaus-drop abusech-c2-ip abusech-malicious-domain abusech-malware-sha256)

PY="$OSSEC/framework/python/bin/python3"
[[ -x "$PY" ]] || PY=python3

if [[ -z "${ABUSECH_AUTH_KEY:-}" && -r "$KEY_FILE" ]]; then
    ABUSECH_AUTH_KEY="$(<"$KEY_FILE")"
    export ABUSECH_AUTH_KEY
fi

stage=$(mktemp -d)
backup=$(mktemp -d)
trap 'rm -rf "$stage" "$backup"' EXIT

# Seed the staging area with the current lists so a briefly failing feed keeps
# its recent entries (the updater drops them after --max-stale-days).
for f in "${MANAGED[@]}" feed_state.json; do
    if [[ -f "$LISTS_DIR/$f" ]]; then
        cp -p "$LISTS_DIR/$f" "$stage/$f"
        cp -p "$LISTS_DIR/$f" "$backup/$f"
    fi
done

rc=0
"$PY" "$UPDATER" --profile manager --out "$stage" || rc=$?
if (( rc == 1 )); then
    echo "$(date -Is) every feed failed; lists left unchanged" >&2
    exit 1
fi

changed=0
for f in "${MANAGED[@]}" feed_state.json; do
    if ! cmp -s "$stage/$f" "$LISTS_DIR/$f"; then
        install -o wazuh -g wazuh -m 660 "$stage/$f" "$LISTS_DIR/$f"
        [[ "$f" == feed_state.json ]] || changed=1
    fi
done

if (( changed )); then
    if "$OSSEC/bin/wazuh-analysisd" -t; then
        systemctl restart wazuh-manager
        echo "$(date -Is) lists updated, wazuh-manager restarted"
    else
        echo "$(date -Is) configuration test failed; restoring the previous lists" >&2
        for f in "${MANAGED[@]}"; do
            if [[ -f "$backup/$f" ]]; then
                install -o wazuh -g wazuh -m 660 "$backup/$f" "$LISTS_DIR/$f"
            fi
        done
        exit 1
    fi
else
    echo "$(date -Is) lists unchanged"
fi
exit "$rc"
