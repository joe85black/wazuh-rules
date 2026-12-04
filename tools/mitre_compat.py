"""ATT&CK ID handling shared by the rule tools.

Two ATT&CK versions matter for this repo:

* the **current** ATT&CK Enterprise release (tools/attack_techniques.json), the
  source of truth for what a rule detects; and
* the snapshot **Wazuh 4.x bundles** (ruleset/mitre/enterprise-attack.json in
  the Wazuh repo, IDs stored in tools/wazuh_builtin_ruleset.json). Wazuh 4.14
  still ships ATT&CK from May 2023 (v13). analysisd looks every <mitre><id> up
  in that snapshot; an ID it doesn't know gets no technique/tactic data in the
  alert and logs "Mitre Technique ID 'X' not found in database." per alert.

So a rule carries two things:

* <mitre><id> holds IDs the Wazuh snapshot resolves, which keeps the dashboard's
  MITRE module working; and
* a group `attack.tNNNN[.nnn]` (Sigma tag style) names the current technique
  whenever it differs from the <mitre> ID, so it is still searchable.

`wazuh_ids()` turns one technique into that pair. `apply()` rewrites the
<mitre> blocks of a rule file accordingly and is idempotent.
"""
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent

# Deprecated (not revoked) techniques have no replaced_by in ATT&CK; these are
# the closest current techniques. Malformed IDs found in the repo are fixed too.
MANUAL_MAP = {
    "T1064": "T1059",       # Scripting -> Command and Scripting Interpreter
    "T1043": "T1071",       # Commonly Used Port -> Application Layer Protocol
    "T1175": "T1559.001",   # Component Object Model and DCOM -> IPC: COM
    "T047": "T1047",        # typo for Windows Management Instrumentation
    "T0137": "T1037.005",   # typo for Boot or Logon Initialization Scripts: Startup Items
}

GROUP_PREFIX = "attack."
ATTACK_GROUP_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$")

RULE_RE = re.compile(r"(<rule\b[^>]*>)(.*?)(</rule>)", re.S)
MITRE_BLOCK_RE = re.compile(r"(?P<indent>[ \t]*)<mitre>(?P<body>.*?)</mitre>[ \t]*(?P<nl>\r?\n)?", re.S)
MITRE_ID_RE = re.compile(r"<id>\s*([^<\s]+)\s*</id>")
INNER_GROUP_RE = re.compile(r"<group>([^<]*)</group>")


def load_attack():
    return json.loads((HERE / "attack_techniques.json").read_text(encoding="utf-8"))["techniques"]


def load_wazuh_mitre():
    data = json.loads((HERE / "wazuh_builtin_ruleset.json").read_text(encoding="utf-8"))
    return set(data.get("mitre_technique_ids", []))


def current_id(tid, techniques):
    """Follow revocations/deprecations until an active technique is reached."""
    seen = set()
    while tid not in seen:
        seen.add(tid)
        if tid in MANUAL_MAP:
            tid = MANUAL_MAP[tid]
            continue
        tech = techniques.get(tid)
        if tech is None or tech["status"] == "active":
            return tid
        if tech.get("replaced_by"):
            tid = tech["replaced_by"]
            continue
        return tid
    return tid


def attack_group(tid):
    return GROUP_PREFIX + tid.lower()


class Mapper:
    def __init__(self, techniques=None, wazuh=None):
        self.techniques = techniques if techniques is not None else load_attack()
        self.wazuh = wazuh if wazuh is not None else load_wazuh_mitre()
        self._legacy = {}
        for tid in self.wazuh:
            self._legacy.setdefault(current_id(tid, self.techniques), []).append(tid)

    def fallback(self, cur):
        """The Wazuh-resolvable ID closest to current technique `cur`, or None."""
        if cur in self.wazuh:
            return cur
        legacy = self._legacy.get(cur, [])
        if legacy:
            name = self.techniques.get(cur, {}).get("name")
            same_name = [t for t in legacy if self.techniques.get(t, {}).get("name") == name]
            # Prefer the predecessor with the same name, then the most specific one.
            return sorted(same_name or legacy, key=lambda t: (-t.count("."), t))[0]
        if "." in cur:
            return self.fallback(cur.split(".")[0])
        return None

    def wazuh_ids(self, tid):
        """(id for <mitre> or None, attack.* group or None) for one technique ID."""
        cur = current_id(tid, self.techniques)
        if tid in self.wazuh:
            mitre = tid  # already resolvable; keep the author's choice
        else:
            mitre = self.fallback(cur)
        group = attack_group(cur) if cur != mitre and cur in self.techniques else None
        return mitre, group

    def apply(self, text):
        """Rewrite every rule's <mitre> block and attack.* groups. Returns (text, changed_rules)."""
        changed = []

        def fix_rule(m):
            head, body, tail = m.groups()
            block = MITRE_BLOCK_RE.search(body)
            if not block:
                return m.group(0)
            ids, groups = [], []
            original = MITRE_ID_RE.findall(block.group("body"))
            for tid in original:
                mitre, group = self.wazuh_ids(tid)
                if mitre and mitre not in ids:
                    ids.append(mitre)
                if group and group not in groups:
                    groups.append(group)
            indent, nl = block.group("indent"), block.group("nl") or ""
            eol = "\r\n" if "\r\n" in body else "\n"
            inner = indent + "  "
            have = {t.strip() for g in INNER_GROUP_RE.findall(body) for t in g.split(",")}
            if ids == original and all(g in have for g in groups):
                return m.group(0)  # already normalised; keep the author's formatting
            if ids == original:
                new_block = block.group(0)
            elif ids:
                new_block = f"{indent}<mitre>{eol}" + "".join(f"{inner}<id>{i}</id>{eol}" for i in ids) + f"{indent}</mitre>{nl}"
            else:
                new_block = ""
            new_body = body[:block.start()] + new_block + body[block.end():]
            if groups:
                g = INNER_GROUP_RE.search(new_body)
                if g:
                    tokens = [t.strip() for t in g.group(1).split(",") if t.strip()]
                    # Drop stale attack.* tags, then add the current ones.
                    tokens = [t for t in tokens if not ATTACK_GROUP_RE.match(t)] + groups
                    new_body = new_body[:g.start()] + "<group>" + ",".join(tokens) + ",</group>" + new_body[g.end():]
                else:
                    close_indent = re.search(r"([ \t]*)$", new_body).group(1)
                    new_body = new_body.rstrip(" \t") + f"{indent}<group>{','.join(groups)},</group>{eol}{close_indent}"
            if new_body != body:
                rid = re.search(r'id="(\d+)"', head)
                changed.append(rid.group(1) if rid else "?")
            return head + new_body + tail

        return RULE_RE.sub(fix_rule, text), changed
