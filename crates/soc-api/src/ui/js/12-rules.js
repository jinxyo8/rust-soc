// ---- Alert Rules & Detections / 告警規則與 Sigma 偵測 ----
function ruleMatchesFilters(r) {
  const q = $("rsearch").value.trim().toLowerCase();
  const orig = $("rorigin").value;
  const st = $("rstate").value;
  const sv = $("rsev").value;
  const sources = extractSqlSources(r.sql);
  if (q) {
    const hay = [r.name, r.sql, r.origin || "", r.description || "", ...sources].join(" ").toLowerCase();
    if (!hay.includes(q)) return false;
  }
  if (orig === "decoy" && !isDecoyRule(r)) return false;
  else if (orig === "correlation" && !r.correlation) return false;
  else if (["linux", "network", "database", "cloud"].includes(orig) && !rulePacks(r).has(orig)) return false;
  else if (orig === "sigma" && !(r.origin || "").startsWith("sigma:")) return false;
  else if (orig === "custom" && r.origin) return false;
  if (st === "enabled" && !r.enabled) return false;
  if (st === "disabled" && r.enabled) return false;
  if (st === "failing" && !r.state.last_error) return false;
  if (sv && r.severity !== sv) return false;
  return true;
}

const PACK_BADGES = {
  linux: ["Linux", "neutral"],
  network: ["Network / 網路", "neutral"],
  database: ["Database / 資料庫", "neutral"],
  cloud: ["Cloud & Web / 雲端", "neutral"],
};

