#!/usr/bin/env python3
"""Generates content/attack/enterprise-v<N>.json from MITRE's STIX bundle.

Reads the Enterprise ATT&CK STIX 2.1 bundle (downloaded from
https://github.com/mitre-attack/attack-stix-data, or a local copy) and keeps
what the coverage view needs: the tactics in matrix order, and each
technique and sub-technique with its name, the tactics it belongs to and
the platforms it applies to. Revoked and deprecated objects are left out.
The output is sorted and stable, so a regenerated file only differs where
MITRE changed something.

The result carries MITRE's copyright and licence notice, as the ATT&CK
terms of use ask (https://attack.mitre.org/resources/legal-and-branding/terms-of-use/).

從 MITRE 的 STIX bundle 產生 content/attack/enterprise-v<N>.json：只保留覆蓋檢視
需要的戰術（依矩陣順序）與技術、子技術（名稱、所屬戰術、平台），略過已撤銷與
已棄用的物件。輸出排序穩定，並附上 ATT&CK 使用條款要求的 MITRE 版權與授權聲明。

Usage:
  python3 scripts/attack/gen_attack_matrix.py            # latest version
  python3 scripts/attack/gen_attack_matrix.py --version 20.1
  python3 scripts/attack/gen_attack_matrix.py --bundle enterprise-attack-20.1.json --version 20.1
"""

import argparse
import json
import os
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
OUT_DIR = os.path.join(HERE, "..", "..", "content", "attack")
INDEX = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/index.json"
BUNDLE = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack-{v}.json"
)

NOTICE = (
    "MITRE ATT&CK(R) Enterprise matrix, reduced to tactics, techniques and "
    "sub-techniques. (c) The MITRE Corporation. This work is reproduced and "
    "distributed with the permission of The MITRE Corporation. ATT&CK is "
    "licensed under the ATT&CK Terms of Use: "
    "https://attack.mitre.org/resources/legal-and-branding/terms-of-use/"
)


def fetch(url):
    with urllib.request.urlopen(url, timeout=120) as r:
        return json.load(r)


def external_id(o):
    for ref in o.get("external_references", []):
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return ref["external_id"], ref.get("url")
    return None, None


def live(o):
    return not o.get("revoked") and not o.get("x_mitre_deprecated")


def build(bundle, version):
    objs = bundle["objects"]
    tactics_by_ref = {}
    for o in objs:
        if o.get("type") == "x-mitre-tactic" and live(o):
            tid, _ = external_id(o)
            tactics_by_ref[o["id"]] = {
                "id": tid,
                "short_name": o["x_mitre_shortname"],
                "name": o["name"],
            }
    matrix = next(
        o for o in objs if o.get("type") == "x-mitre-matrix" and live(o)
    )
    tactics = [tactics_by_ref[r] for r in matrix["tactic_refs"] if r in tactics_by_ref]
    order = {t["short_name"]: i for i, t in enumerate(tactics)}

    techniques = []
    for o in objs:
        if o.get("type") != "attack-pattern" or not live(o):
            continue
        tid, _ = external_id(o)
        if not tid:
            continue
        phases = sorted(
            {
                p["phase_name"]
                for p in o.get("kill_chain_phases", [])
                if p.get("kill_chain_name") == "mitre-attack" and p["phase_name"] in order
            },
            key=lambda s: order[s],
        )
        if not phases:
            continue
        techniques.append(
            {
                "id": tid,
                "name": o["name"],
                "tactics": phases,
                "platforms": sorted(o.get("x_mitre_platforms", [])),
            }
        )
    techniques.sort(key=lambda t: [int(x) if x.isdigit() else x for x in t["id"][1:].split(".")])

    # Revoked techniques point at their replacement, so rules tagged with an
    # older id (SigmaHQ lags MITRE) still land on the right cell.
    live_ids = {t["id"] for t in techniques}
    by_ref = {o["id"]: o for o in objs if o.get("type") == "attack-pattern"}
    revoked_by = {}
    for o in objs:
        if o.get("type") == "relationship" and o.get("relationship_type") == "revoked-by":
            s, t = by_ref.get(o["source_ref"]), by_ref.get(o["target_ref"])
            if s and t:
                revoked_by[external_id(s)[0]] = external_id(t)[0]
    revoked = {}
    for old in revoked_by:
        new, hops = revoked_by[old], 0
        while new not in live_ids and new in revoked_by and hops < 10:
            new, hops = revoked_by[new], hops + 1
        if old and new in live_ids and old not in live_ids:
            revoked[old] = new

    # Tactics no longer in the matrix (v20 split Defense Evasion into
    # Stealth and Defense Impairment); rules still carry their names.
    retired = sorted(
        (
            {"id": external_id(o)[0], "short_name": o["x_mitre_shortname"], "name": o["name"]}
            for o in objs
            if o.get("type") == "x-mitre-tactic"
            and o.get("x_mitre_shortname") not in order
            and o.get("x_mitre_shortname")
        ),
        key=lambda t: t["short_name"],
    )
    # v20 dropped the Defense Evasion object itself; keep its name known.
    if "defense-evasion" not in order and not any(
        t["short_name"] == "defense-evasion" for t in retired
    ):
        retired.append(
            {"id": "TA0005", "short_name": "defense-evasion", "name": "Defense Evasion"}
        )
    return {
        "domain": "enterprise-attack",
        "version": version,
        "notice": NOTICE,
        "tactics": tactics,
        "retired_tactics": retired,
        "techniques": techniques,
        "revoked": dict(sorted(revoked.items())),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", help="ATT&CK version, e.g. 20.1 (default: latest)")
    ap.add_argument("--bundle", help="a local enterprise-attack STIX bundle")
    a = ap.parse_args()
    version = a.version
    if not version:
        idx = fetch(INDEX)
        ent = next(c for c in idx["collections"] if c["name"] == "Enterprise ATT&CK")
        version = ent["versions"][0]["version"]
    if a.bundle:
        with open(a.bundle, encoding="utf-8") as f:
            bundle = json.load(f)
    else:
        bundle = fetch(BUNDLE.format(v=version))
    out = build(bundle, version)
    major = version.split(".")[0]
    os.makedirs(OUT_DIR, exist_ok=True)
    path = os.path.join(OUT_DIR, f"enterprise-v{major}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1, sort_keys=False)
        f.write("\n")
    subs = sum(1 for t in out["techniques"] if "." in t["id"])
    print(
        f"{path}: ATT&CK {version}, {len(out['tactics'])} tactics, "
        f"{len(out['techniques']) - subs} techniques, {subs} sub-techniques",
        file=sys.stderr,
    )


if __name__ == "__main__":
    main()
