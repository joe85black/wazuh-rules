#!/usr/bin/env python3
"""Build Wazuh CDB lists from free, reputable threat-intel feeds.

Lists come in two profiles, decided by each feed's licence:

  repo     Feeds whose licence allows redistribution. The weekly GitHub Action
           builds these and commits them to "Threat Intel/lists/".
             cisa-kev-cve          CISA Known Exploited Vulnerabilities (US
                                   public domain); value = known ransomware
                                   use (Known / Unknown)
             ipsum-attacker-ip     IPsum level 3: IPs on 3+ public blocklists
                                   (Unlicense)

  manager  Feeds that are free to use but not to redistribute. Each Wazuh
           manager builds these itself (the installer does it, and
           "Threat Intel/update_manager_lists.sh" refreshes them on a timer).
             spamhaus-drop         Spamhaus DROP netblocks (no key needed)
             abusech-c2-ip         ThreatFox ip:port IOCs, URLhaus payload hosts
             abusech-malicious-domain
                                   ThreatFox domains, URLhaus payload hosts
             abusech-malware-sha256
                                   ThreatFox SHA256 IOCs, MalwareBazaar (48 h)
           The abuse.ch feeds need a free Auth-Key (https://auth.abuse.ch/) in
           the ABUSECH_AUTH_KEY environment variable. Without it they are
           skipped and reported as failed.

Noise control:
  * ThreatFox IOCs need confidence >= 75 and first_seen within --days (90).
  * Compromised-but-legitimate domains (ThreatFox is_compromised) are skipped.
  * Domains that are, or sit under, a Tranco top-N site are dropped, so abused
    platforms (github.com, drive.google.com, ...) never become IOCs.
  * Private/reserved IPs are dropped. "Threat Intel/allowlist.txt" removes
    anything else you never want listed.

Feed health: if a feed fails, its previous entries are kept for at most
--max-stale-days (14) after its last success, then dropped, so a dead feed
can't freeze old IOCs in place. The state lives in feed_state.json next to the
lists. Exit status: 0 all feeds fine, 3 some feed failed (lists still
written), 1 nothing usable.

    python tools/update_threat_intel.py                       # repo profile
    ABUSECH_AUTH_KEY=... python3 update_threat_intel.py --profile manager \\
        --out /var/ossec/etc/lists
"""
import argparse
import csv
import datetime as dt
import io
import ipaddress
import json
import os
import re
import sys
import urllib.request
import zipfile
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TI_DIR = ROOT / "Threat Intel"
REPO_LIST_DIR = TI_DIR / "lists"
ALLOWLIST = TI_DIR / "allowlist.txt"
STATE_FILE = "feed_state.json"

ABUSECH_EXPORT = "https://{host}/v2/files/exports/{key}/{file}"
ABUSECH_TERMS = "abuse.ch fair use: free for authenticated, non-commercial users (https://abuse.ch/terms-of-use/)"

# name: (url, licence, needs abuse.ch key)
FEEDS = {
    "cisa_kev": ("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                 "CISA KEV catalog, US public domain", False),
    "ipsum": ("https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt",
              "IPsum by stamparm, Unlicense", False),
    "spamhaus_drop": ("https://www.spamhaus.org/drop/drop_v4.json",
                      "Spamhaus DROP, free to use under https://www.spamhaus.org/drop/terms/ (no redistribution licence)", False),
    "threatfox": (ABUSECH_EXPORT.format(host="threatfox-api.abuse.ch", key="{key}", file="full.json.zip"),
                  "abuse.ch ThreatFox, " + ABUSECH_TERMS, True),
    "urlhaus": (ABUSECH_EXPORT.format(host="urlhaus-api.abuse.ch", key="{key}", file="urls_online.txt"),
                "abuse.ch URLhaus, " + ABUSECH_TERMS, True),
    "malwarebazaar": (ABUSECH_EXPORT.format(host="mb-api.abuse.ch", key="{key}", file="sha256_recent.txt"),
                      "abuse.ch MalwareBazaar, " + ABUSECH_TERMS, True),
    "tranco": ("https://tranco-list.eu/top-1m.csv.zip", "Tranco list (filtering only, not redistributed)", False),
}

# list name: (profile, description, feeds that fill it)
LISTS = {
    "cisa-kev-cve": ("repo", "CVEs known to be exploited in the wild", ("cisa_kev",)),
    "ipsum-attacker-ip": ("repo", "IPs seen attacking on 3+ public blocklists", ("ipsum",)),
    "spamhaus-drop": ("manager", "Hijacked / criminal-operated netblocks (address prefixes)", ("spamhaus_drop",)),
    "abusech-c2-ip": ("manager", "Botnet C2 and malware-hosting IPv4 addresses", ("threatfox", "urlhaus")),
    "abusech-malicious-domain": ("manager", "Malware C2, payload and phishing-kit domains", ("threatfox", "urlhaus")),
    "abusech-malware-sha256": ("manager", "SHA256 hashes of recent malware samples", ("threatfox", "malwarebazaar")),
}
# An empty CDB source is risky to compile, so an empty list gets one inert key
# that real traffic can't produce (TEST-NET-1, the .invalid TLD, a zero hash).
PLACEHOLDER = {
    "cisa-kev-cve": "CVE-0000-0000", "ipsum-attacker-ip": "192.0.2.1", "spamhaus-drop": "192.0.2.1",
    "abusech-c2-ip": "192.0.2.1", "abusech-malicious-domain": "placeholder.invalid",
    "abusech-malware-sha256": "0" * 64,
}
MANAGER_LISTS = sorted(n for n, (profile, _, _) in LISTS.items() if profile == "manager")

DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$")
SHA256_RE = re.compile(r"^[a-f0-9]{64}$")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


class FeedError(Exception):
    pass


def fetch(name, key=None):
    url, _, needs_key = FEEDS[name]
    if needs_key:
        if not key:
            raise FeedError("skipped, ABUSECH_AUTH_KEY is not set")
        url = url.format(key=key)
    req = urllib.request.Request(url, headers={"User-Agent": "wazuh-rules threat-intel updater"})
    try:
        with urllib.request.urlopen(req, timeout=180) as resp:
            return resp.read()
    except Exception as exc:  # the key is part of the URL: never let it reach a log
        msg = str(exc)
        raise FeedError(msg.replace(key, "<key>") if key else msg) from None


def clean_value(text):
    """CDB values must not contain ':' and should stay readable."""
    return re.sub(r"[^A-Za-z0-9._/+=-]+", "_", str(text or "unknown")).strip("_")[:120] or "unknown"


def public_ipv4(value):
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if ip.version != 4 or not ip.is_global:
        return None
    return str(ip)


def lines(raw):
    for line in raw.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            yield line


def load_allowlist():
    if not ALLOWLIST.exists():
        return set()
    return {l.strip().lower() for l in ALLOWLIST.read_text(encoding="utf-8").splitlines()
            if l.strip() and not l.strip().startswith("#")}


def read_existing(path):
    out = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            key, _, value = line.partition(":")
            if key:
                out[key] = value
    return out


def first(d, *names):
    for n in names:
        if d.get(n) not in (None, ""):
            return d[n]
    return None


# ---------------------------------------------------------------- parsers

def parse_cisa_kev(raw, add, since):
    for vuln in json.loads(raw)["vulnerabilities"]:
        cve = vuln.get("cveID", "").strip().upper()
        if CVE_RE.match(cve):
            add("cisa-kev-cve", cve, "Known" if vuln.get("knownRansomwareCampaignUse") == "Known" else "Unknown")


def parse_ipsum(raw, add, since):
    for line in lines(raw):
        ip = public_ipv4(line.split()[0])
        if ip:
            add("ipsum-attacker-ip", ip, "ipsum/level3")


def parse_spamhaus_drop(raw, add, since):
    for line in raw.decode("utf-8", "replace").splitlines():
        if '"cidr"' not in line:
            continue
        row = json.loads(line)
        for key in cidr_to_prefixes(row["cidr"]):
            add("spamhaus-drop", key, f"spamhaus/{row.get('sblid', 'drop')}")


def parse_threatfox(raw, add, since):
    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
        data = json.loads(zf.read(zf.namelist()[0]))
    # Exports have been a dict of id -> [ioc] and a plain list of iocs; accept both.
    iocs = []
    for item in (data.values() if isinstance(data, dict) else data):
        iocs.extend(item if isinstance(item, list) else [item])
    for ioc in iocs:
        if not isinstance(ioc, dict):
            continue
        try:
            confidence = int(first(ioc, "confidence_level", "confidence") or 0)
        except ValueError:
            confidence = 0
        if confidence < 75 or str(first(ioc, "first_seen_utc", "first_seen") or "") < since:
            continue
        tag = f"threatfox/{first(ioc, 'threat_type')}/{first(ioc, 'malware_printable', 'malware')}"
        value = str(first(ioc, "ioc_value", "ioc") or "").strip().lower()
        kind = first(ioc, "ioc_type")
        if kind == "ip:port":
            ip = public_ipv4(value.rsplit(":", 1)[0])
            if ip:
                add("abusech-c2-ip", ip, tag)
        elif kind == "domain" and str(first(ioc, "is_compromised") or "").lower() not in ("1", "true"):
            add("abusech-malicious-domain", value.rstrip("."), tag)
        elif kind == "sha256_hash" and SHA256_RE.match(value):
            add("abusech-malware-sha256", value, tag)


def parse_urlhaus(raw, add, since):
    for url in lines(raw):
        m = re.match(r"^[a-z][a-z0-9+.-]*://([^/:?#]+)", url, re.I)
        if not m:
            continue
        host = m.group(1).lower().rstrip(".")
        ip = public_ipv4(host)
        if ip:
            add("abusech-c2-ip", ip, "urlhaus/payload_delivery")
        elif DOMAIN_RE.match(host):
            add("abusech-malicious-domain", host, "urlhaus/payload_delivery")


def parse_malwarebazaar(raw, add, since):
    for line in lines(raw):
        h = line.strip('" ').lower()
        if SHA256_RE.match(h):
            add("abusech-malware-sha256", h, "malwarebazaar/recent")


PARSERS = {
    "cisa_kev": parse_cisa_kev, "ipsum": parse_ipsum, "spamhaus_drop": parse_spamhaus_drop,
    "threatfox": parse_threatfox, "urlhaus": parse_urlhaus, "malwarebazaar": parse_malwarebazaar,
}


def cidr_to_prefixes(cidr):
    """Express an IPv4 network as Wazuh address_match_key keys ("a.", "a.b.", "a.b.c." or full IPs)."""
    net = ipaddress.ip_network(cidr, strict=False)
    if net.version != 4:
        return []
    for boundary in (8, 16, 24, 32):
        if net.prefixlen <= boundary:
            break
    octets = boundary // 8
    keys = []
    for sub in net.subnets(new_prefix=boundary) if net.prefixlen < boundary else [net]:
        parts = str(sub.network_address).split(".")[:octets]
        keys.append(".".join(parts) + ("." if octets < 4 else ""))
    return keys


def popular_domains(top):
    popular = set()
    with zipfile.ZipFile(io.BytesIO(fetch("tranco"))) as zf:
        reader = csv.reader(io.TextIOWrapper(zf.open(zf.namelist()[0]), encoding="utf-8"))
        for rank, row in enumerate(reader):
            if rank >= top:
                break
            popular.add(row[1].strip().lower())
    return popular


# ------------------------------------------------------------------- main

def build(args, out_dir, lists, key):
    today = dt.datetime.now(dt.timezone.utc).date()
    since = (today - dt.timedelta(days=args.days)).isoformat()
    state_path = out_dir / STATE_FILE
    state = json.loads(state_path.read_text(encoding="utf-8")) if state_path.exists() else {}
    feeds = sorted({f for n in lists for f in LISTS[n][2]})

    data = defaultdict(lambda: defaultdict(set))  # list -> key -> {tags}
    wanted = set(lists)

    def add(list_name, k, tag):
        if list_name in wanted:
            data[list_name][k].add(clean_value(tag))

    ok, failed = [], {}
    for name in feeds:
        try:
            PARSERS[name](fetch(name, key), add, since)
            ok.append(name)
            state[name] = {"last_success": today.isoformat()}
        except Exception as exc:  # keep going; handled below
            failed[name] = str(exc) or exc.__class__.__name__

    if "abusech-malicious-domain" in wanted:
        allow = load_allowlist()
        try:
            popular = popular_domains(args.tranco_top)
        except Exception as exc:
            failed["tranco"] = str(exc)
            popular = set()
        domains = data["abusech-malicious-domain"]
        for domain in list(domains):
            labels = domain.split(".")
            if {".".join(labels[i:]) for i in range(len(labels) - 1)} & (popular | allow):
                del domains[domain]

    allow = load_allowlist()
    counts, changed, notes = {}, [], {}
    for name in lists:
        sources = LISTS[name][2]
        entries = {k: "+".join(sorted(v)) for k, v in data[name].items() if k.lower() not in allow}
        path = out_dir / name
        for feed in sources:
            if feed not in failed:
                continue
            last = (state.get(feed) or {}).get("last_success")
            age = (today - dt.date.fromisoformat(last)).days if last else None
            if age is None or age > args.max_stale_days:
                notes[feed] = f"previous entries dropped (last success: {last or 'never'})"
                continue
            notes[feed] = f"previous entries kept (last success {last}, {age} day(s) ago)"
            prefix = feed + "/"
            for k, v in read_existing(path).items():
                parts = [p for p in v.split("+") if len(sources) == 1 or p.startswith(prefix)]
                if parts and k.lower() not in allow:
                    merged = set(entries.get(k, "").split("+")) - {""} | set(parts)
                    entries[k] = "+".join(sorted(merged))
        counts[name] = len(entries)
        if not entries:
            entries = {PLACEHOLDER[name]: "placeholder_no_data"}
        text = "".join(f"{k}:{entries[k]}\n" for k in sorted(entries))
        if not path.exists() or path.read_text(encoding="utf-8") != text:
            path.write_text(text, encoding="utf-8", newline="\n")
            changed.append(name)

    for feed in failed:
        state.setdefault(feed, {})["last_error"] = f"{today.isoformat()}: {failed[feed]}"
    for feed in ok:
        state[feed].pop("last_error", None)
    state_path.write_text(json.dumps(dict(sorted(state.items())), indent=1) + "\n", encoding="utf-8", newline="\n")
    return ok, failed, notes, counts, changed, state


def write_sources(out_dir, lists, counts, failed, notes, state, args):
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    rows = "\n".join(f"| `{n}` | {LISTS[n][1]} | {counts[n]:,} |" for n in lists)
    feeds = sorted({f for n in lists for f in LISTS[n][2]})
    feed_rows = "\n".join(
        f"| [{f}]({FEEDS[f][0]}) | {FEEDS[f][1]} | {(state.get(f) or {}).get('last_success', 'never')} |" for f in feeds)
    managed = "\n".join(f"- `{n}`: {LISTS[n][1]}" for n in MANAGER_LISTS)
    warn = ""
    if failed:
        warn = "\n## Feed problems on the last run\n\n" + "\n".join(
            f"- **{f}**: {failed[f]}. {notes.get(f, '')}".rstrip() for f in sorted(failed)) + "\n"
    (out_dir / "SOURCES.md").write_text(f"""# Threat-intel list provenance

Generated by `tools/update_threat_intel.py` on **{now}**. Do not edit the lists by hand; add exceptions to `../allowlist.txt` instead.

## Lists in this folder

These feeds allow redistribution, so the weekly GitHub Action commits them.

| List | Contents | Entries |
|---|---|---|
{rows}

| Feed | Licence | Last successful fetch |
|---|---|---|
{feed_rows}

## Lists each manager builds

These feeds are free to use but don't permit redistribution, so they're never committed here. The installer builds them on the manager, and `../update_manager_lists.sh` keeps them fresh. The abuse.ch feeds need a free Auth-Key.

{managed}

## Filters applied

- ThreatFox: confidence of at least 75 and first seen in the last {args.days} days. Compromised legitimate domains are skipped.
- Domains: anything that is, or sits under, a Tranco top-{args.tranco_top:,} site is removed.
- IPs: IPv4 only. Private and reserved ranges are removed.
- `../allowlist.txt` entries are removed from every list.
- A feed that fails keeps its previous entries for at most {args.max_stale_days} days.
{warn}""", encoding="utf-8", newline="\n")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--profile", choices=("repo", "manager"), default="repo",
                    help="repo: redistributable lists for this repo (default); manager: lists a Wazuh manager builds")
    ap.add_argument("--out", type=Path, help="output directory (default: Threat Intel/lists for repo)")
    ap.add_argument("--days", type=int, default=90, help="ThreatFox look-back window (default 90)")
    ap.add_argument("--tranco-top", type=int, default=20000, help="popular-domain filter size (default 20000)")
    ap.add_argument("--max-stale-days", type=int, default=14,
                    help="keep a failed feed's previous entries this long after its last success (default 14)")
    args = ap.parse_args()

    if args.out is None:
        if args.profile == "manager":
            ap.error("--profile manager needs --out (e.g. /var/ossec/etc/lists)")
        args.out = REPO_LIST_DIR
    args.out.mkdir(parents=True, exist_ok=True)
    lists = [n for n, (profile, _, _) in LISTS.items() if profile == args.profile]
    key = os.environ.get("ABUSECH_AUTH_KEY", "").strip() or None

    ok, failed, notes, counts, changed, state = build(args, args.out, lists, key)
    if args.profile == "repo":
        write_sources(args.out, lists, counts, failed, notes, state, args)
    for name in lists:
        print(f"{name:26} {counts[name]:>7}{'  (updated)' if name in changed else ''}")
    for feed in sorted(failed):
        print(f"::warning::threat-intel feed {feed} failed: {failed[feed]}. {notes.get(feed, '')}", file=sys.stderr)
    if not ok:
        return 1
    return 3 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
