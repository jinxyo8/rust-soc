# ATT&CK matrix / ATT&CK 矩陣

`enterprise-attack.json` is MITRE ATT&CK® Enterprise, trimmed to what rust-soc's coverage view needs (tactics, techniques, sub-techniques, revoked ids and their replacements). Rebuild it with `scripts/attack/gen_matrix.py` from a release of <https://github.com/mitre-attack/attack-stix-data>; the file records the release and the bundle's SHA-256. See ADR 0036.

`enterprise-attack.json` 是精簡後的 MITRE ATT&CK® Enterprise，只保留 rust-soc 覆蓋率頁所需的戰術、技術、子技術，以及已撤銷的編號與取代者。用 `scripts/attack/gen_matrix.py` 由 <https://github.com/mitre-attack/attack-stix-data> 的版本重新產生；檔案記錄版本與來源檔的 SHA-256。詳見 ADR 0036。

© The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. MITRE ATT&CK® and ATT&CK® are registered trademarks of The MITRE Corporation. Terms of use: <https://attack.mitre.org/resources/legal-and-branding/terms-of-use/>
