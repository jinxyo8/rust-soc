#!/usr/bin/env python3
"""Builds content/attack/enterprise-attack.json from MITRE's STIX bundle.

Usage:
    curl -sSfLo enterprise-attack.json \
      https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-20.1.json
    python3 scripts/attack/gen_matrix.py enterprise-attack.json > content/attack/enterprise-attack.json

Keeps only what the coverage view needs: the Enterprise tactics in matrix
order and every technique and sub-technique that is neither revoked nor
deprecated, with its name and tactics. The output is sorted so a re-run
on the same bundle gives the same file.

由 MITRE 的 STIX 檔產生 content/attack/enterprise-attack.json，只保留
覆蓋率頁需要的戰術（依矩陣順序）與未撤銷、未棄用的技術及子技術。
"""

import hashlib
import json
import sys


def external_id(obj):
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None


def main(path):
    raw = open(path, "rb").read()
    bundle = json.loads(raw)
    objs = bundle["objects"]
    live = [o for o in objs if not o.get("revoked") and not o.get("x_mitre_deprecated")]
    by_ref = {o["id"]: o for o in objs}

    matrix = next(o for o in live if o["type"] == "x-mitre-matrix")
    version = next(
        (o.get("x_mitre_version") for o in objs if o["type"] == "x-mitre-collection"),
        None,
    )
    tactics = []
    for ref in matrix["tactic_refs"]:
        t = by_ref[ref]
        tactics.append(
            {"id": external_id(t), "short": t["x_mitre_shortname"], "name": t["name"]}
        )

    techniques = []
    for o in live:
        if o["type"] != "attack-pattern":
            continue
        tid = external_id(o)
        if not tid:
            continue
        phases = [
            p["phase_name"]
            for p in o.get("kill_chain_phases", [])
            if p.get("kill_chain_name") == "mitre-attack"
        ]
        techniques.append({"id": tid, "name": o["name"], "tactics": phases})
    techniques.sort(key=lambda t: [int(x) if x.isdigit() else x for x in t["id"][1:].split(".")])

    # Techniques MITRE revoked, with the one that replaced each, so rules
    # tagged with an older id still count (ATT&CK v20 replaced T1562 Impair
    # Defenses with T1685 and others, for example).
    revoked = {}
    for r in objs:
        if r.get("type") != "relationship" or r.get("relationship_type") != "revoked-by":
            continue
        src, dst = by_ref.get(r["source_ref"]), by_ref.get(r["target_ref"])
        if not src or not dst or src.get("type") != "attack-pattern":
            continue
        old, new = external_id(src), external_id(dst)
        if old and new and old != new:
            revoked[old] = new

    out = {
        "domain": "enterprise-attack",
        "version": version,
        "source": "https://github.com/mitre-attack/attack-stix-data",
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "attribution": "MITRE ATT&CK(R) Enterprise, (c) The MITRE Corporation. "
        "Reproduced and distributed with the permission of The MITRE Corporation; "
        "see https://attack.mitre.org/resources/legal-and-branding/terms-of-use/",
        "tactics": tactics,
        # Tactics older ATT&CK versions had, and the ones that took their
        # techniques (v20 split Defense Evasion into Stealth and Defense
        # Impairment). Written by hand: the bundle does not record it.
        "tactic_aliases": {"defense-evasion": ["stealth", "defense-impairment"]},
        "techniques": techniques,
        "revoked": dict(sorted(revoked.items())),
    }
    json.dump(out, sys.stdout, ensure_ascii=False, indent=0, separators=(",", ":"))
    sys.stdout.write("\n")


if __name__ == "__main__":
    main(sys.argv[1])
