#!/usr/bin/env python3
"""Normalise every rule's <mitre> block for Wazuh 4.x.

For each technique ID in a <mitre> block:

  * revoked/deprecated IDs are followed to the current ATT&CK technique
    (tools/attack_techniques.json, plus the manual map in mitre_compat.py);
  * the <mitre><id> becomes the closest ID that Wazuh's bundled ATT&CK snapshot
    can resolve (tools/wazuh_builtin_ruleset.json), so alerts keep their
    technique and tactic data in the dashboard;
  * when that differs from the current technique, the rule gets an
    `attack.tNNNN` group naming the current one.

See tools/mitre_compat.py for the reasoning. Line endings and formatting are
preserved, and running it twice changes nothing. Run after
`refresh_reference_data.py` or after syncing upstream:

    python tools/update_mitre_ids.py [--dry-run]
"""
import argparse
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
from mitre_compat import Mapper  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    mapper = Mapper()
    total = 0
    for path in sorted(ROOT.rglob("*.xml")):
        if any(part.startswith(".") for part in path.relative_to(ROOT).parts):
            continue
        with open(path, encoding="utf-8", newline="") as fh:
            text = fh.read()
        new_text, changed = mapper.apply(text)
        if changed:
            total += len(changed)
            print(f"{'would update' if args.dry_run else 'updated'} {path.relative_to(ROOT).as_posix()}: {len(changed)} rule(s)")
            if not args.dry_run:
                with open(path, "w", encoding="utf-8", newline="") as fh:
                    fh.write(new_text)
    print(f"{total} rule(s) {'need' if args.dry_run else 'got'} <mitre> changes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
