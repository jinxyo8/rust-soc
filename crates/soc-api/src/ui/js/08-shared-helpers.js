// ---- Shared Classification, Entities & AI Investigation Helpers / 共用來源分類、實體與 AI 調查輔助 ----
function sourceMeta(st) {
  return KNOWN_SOURCES.find((x) => x.type === st) || null;
}

function sourceShort(st) {
  const m = sourceMeta(st);
  return m ? m.short : st;
}

function extractSqlSources(sql) {
  if (!sql) return [];
  const out = new Set();
  const reEq = /source_type\s*=\s*'([^']+)'/gi;
  let m;
  while ((m = reEq.exec(sql)) !== null) out.add(m[1]);
  const reIn = /source_type\s+IN\s*\(([^)]+)\)/gi;
  while ((m = reIn.exec(sql)) !== null) {
    const inner = m[1];
    const reLit = /'([^']+)'/g;
    let ml;
    while ((ml = reLit.exec(inner)) !== null) out.add(ml[1]);
  }
  return [...out];
}

function isDecoyRule(r) {
  return Boolean(r && typeof r.origin === "string" && r.origin.startsWith("decoy:"));
}

function isHuntAlert(i) {
  return Boolean(i && i.alert && typeof i.alert.rule_id === "string" && i.alert.rule_id.startsWith("hunt:"));
}

function isDecoyAlert(i) {
  if (!i || !i.alert) return false;
  const r = i.alert.rule_id ? ruleById.get(i.alert.rule_id) : null;
  if (isDecoyRule(r)) return true;
  return (i.alert.rule_name || "").startsWith("Decoy touched") || (i.alert.description || "").startsWith("Decoy (");
}

function itemSourceTypes(i) {
  if (!i || !i.alert) return [];
  const out = new Set();
  const cols = i.alert.columns || [];
  const ci = cols.indexOf("source_type");
  if (ci >= 0) {
    for (const row of i.alert.rows || []) {
      const v = row[ci];
      if (v !== null && v !== undefined && String(v).trim()) out.add(String(v).trim());
    }
  }
  for (const st of extractSqlSources(i.alert.sql)) out.add(st);
  const r = i.alert.rule_id ? ruleById.get(i.alert.rule_id) : null;
  if (r) for (const st of extractSqlSources(r.sql)) out.add(st);
  return [...out];
}

function addSourcePacks(packs, st) {
  const m = sourceMeta(st);
  if (m && m.pack) packs.add(m.pack);
  if (st === "linux:netfilter") packs.add("linux");
}

function addOriginPacks(packs, origin) {
  if (!origin || !origin.startsWith("sigma:bundled/")) return;
  const f = origin.slice("sigma:bundled/".length);
  if (f.startsWith("linux_")) packs.add("linux");
  else if (f.startsWith("net_")) packs.add("network");
  else if (f.startsWith("db_")) packs.add("database");
  else if (/^(aws|gcp|m365|web)_/.test(f)) packs.add("cloud");
}

function rulePacks(r) {
  const packs = new Set();
  if (!r) return packs;
  addOriginPacks(packs, r.origin);
  for (const st of extractSqlSources(r.sql)) addSourcePacks(packs, st);
  if (r.correlation && Array.isArray(r.correlation.rules)) {
    for (const rid of r.correlation.rules) {
      const lr = ruleById.get(rid);
      if (lr) {
        addOriginPacks(packs, lr.origin);
        for (const st of extractSqlSources(lr.sql)) addSourcePacks(packs, st);
      }
    }
  }
  return packs;
}

function itemPacks(i) {
  const packs = new Set();
  const r = i && i.alert && i.alert.rule_id ? ruleById.get(i.alert.rule_id) : null;
  if (r) for (const p of rulePacks(r)) packs.add(p);
  for (const st of itemSourceTypes(i)) addSourcePacks(packs, st);
  return packs;
}

function ruleOriginBadge(r) {
  if (!r) return { label: "Custom / 自訂", cls: "neutral" };
  if (isDecoyRule(r)) return { label: "Decoy / 誘餌", cls: "decoy" };
  if (r.correlation) return { label: "Correlation / 關聯", cls: "hunt" };
  if (r.origin && r.origin.startsWith("sigma:")) return { label: "Sigma", cls: "accent" };
  if (r.origin) return { label: r.origin, cls: "accent" };
  return { label: "Custom / 自訂", cls: "neutral" };
}

function openEventInDiscover(uid) {
  if (!uid) return;
  dfilters = [{ field: "uid", value: uid, negate: false, disabled: false }];
  $("dquery").value = "";
  if (Number($("drange").value) < 604800) $("drange").value = "604800";
  drawPills();
  if (typeof renderDiscoverSourceChips === "function") renderDiscoverSourceChips();
  navigate("discoverview");
}

function openEntityInDiscover(entityStr) {
  const idx = String(entityStr || "").indexOf(":");
  const kind = idx > 0 ? entityStr.slice(0, idx) : "subject";
  const val = idx > 0 ? entityStr.slice(idx + 1) : String(entityStr || "");
  const colMap = { host: "device_hostname", user: "actor_user_name", ip: "src_endpoint_ip" };
  if (colMap[kind] && val) {
    dfilters = [{ field: colMap[kind], value: val, negate: false, disabled: false }];
    $("dquery").value = "";
  } else {
    dfilters = [];
    $("dquery").value = val ? '"' + val.replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"' : "";
  }
  if (Number($("drange").value) < 604800) $("drange").value = "604800";
  drawPills();
  if (typeof renderDiscoverSourceChips === "function") renderDiscoverSourceChips();
  navigate("discoverview");
}

function renderEntityChip(entityStr, extraNote) {
  const idx = String(entityStr || "").indexOf(":");
  const kind = idx > 0 ? entityStr.slice(0, idx) : "subject";
  const val = idx > 0 ? entityStr.slice(idx + 1) : String(entityStr || "");
  // The kind label is itself "Host / 主機": split it, or the tooltip nests one label in another and shows the key.
  // 類型標籤本身就是「Host / 主機」：須先拆開，否則提示框會巢狀兩組標籤而露出金鑰。
  const kRaw = ENTITY_KIND_LABELS[kind] || kind, kLabel = I18N.split(kRaw) || { en: kRaw, zh: kRaw };
  const b = btn(
    entityStr + (extraNote ? " · " + extraNote : ""),
    (e) => {
      if (e && e.stopPropagation) e.stopPropagation();
      // Sessions have no entity page; they open in Discover. / 工作階段沒有實體頁面，改在日誌瀏覽中開啟。
      if (kind === "session" || kind === "subject") openEntityInDiscover(entityStr);
      else navigate("entityview", entityStr);
    },
    "chip",
    kind === "session" || kind === "subject"
      ? `Search ${kLabel.en}: ${val} in Discover / 在日誌瀏覽中搜尋 ${kLabel.zh}: ${val}`
      : `What rust-soc knows about ${kLabel.en}: ${val} / 系統對 ${kLabel.zh}: ${val} 所知的一切`
  );
  return b;
}

function parseVerdictWord(s) {
  const lo = String(s || "").toLowerCase();
  if (lo.includes("true positive") || lo.includes("true_positive")) return "true_positive";
  if (lo.includes("false positive") || lo.includes("false_positive")) return "false_positive";
  if (lo.includes("benign")) return "benign";
  if (lo.includes("unknown")) return "unknown";
  return null;
}

function parseConfidenceWord(s) {
  const lo = String(s || "").toLowerCase();
  const m = lo.match(/confidence[^:\n]*:\s*(high|medium|low)/i);
  if (m) return m[1].toLowerCase();
  return null;
}

function parseSpecialistWord(s) {
  const lo = String(s || "").toLowerCase();
  if (lo.includes("identity")) return "identity";
  if (lo.includes("hunter") || lo.includes("hunt")) return "hunter";
  return "main";
}

function parseAiReportText(text, meta) {
  const raw = String(text || "");
  const hasReportMarker =
    raw.startsWith("AI investigation / ") ||
    raw.startsWith("AI escalation / ") ||
    raw.startsWith("Escalated by AI triage") ||
    /\nInvestigator \/ /.test(raw) ||
    /\nCombined result \/ /.test(raw) ||
    /\nSuggested verdict \/ /.test(raw);
  if (!hasReportMarker) return null;

  const lines = raw.replace(/\r\n/g, "\n").split("\n");
  const run = {
    at: meta && meta.at ? meta.at : null,
    by: meta && meta.by ? meta.by : "",
    sourceAlertId: meta && meta.alertId ? meta.alertId : null,
    sourceAlertName: meta && meta.alertName ? meta.alertName : null,
    live: false,
    title: lines[0] || "",
    specialist: raw.startsWith("AI escalation / ") ? "main" : "main",
    verdict: null,
    confidence: null,
    modelVerdict: null,
    unsupportedDismissal: false,
    finished: true,
    escalated: raw.startsWith("AI escalation / ") || raw.startsWith("Escalated by AI triage") ? true : null,
    escalateOutcome: "",
    identityQuestion: "",
    summaryLines: [],
    warnings: [],
    injectionOwn: [],
    injectionResults: [],
    checked: [],
    citedEvents: [],
    citedUids: new Set(),
    nextSteps: [],
    queryCount: 0,
  };

  let section = "header";
  let lastFinding = null;
  let lastEvMap = new Map();

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();
    if (!trimmed) continue;
    const stripped = trimmed.replace(/^#+\s*/, "");

    if (i === 0 && (stripped.startsWith("AI investigation / ") || stripped.startsWith("AI escalation / ") || stripped.startsWith("Escalated by AI triage"))) {
      continue;
    }

    const colon = stripped.indexOf(":");
    const left = colon > 0 ? stripped.slice(0, colon) : stripped;
    const val = colon > 0 ? stripped.slice(colon + 1).trim() : "";
    const enPrefix = left.split(" / ")[0].trim();

    if (enPrefix === "Investigator") {
      run.specialist = parseSpecialistWord(val);
      continue;
    }
    if (enPrefix === "Suggested verdict" || enPrefix === "Combined result") {
      const v = parseVerdictWord(val);
      if (v) run.verdict = v;
      const cf = parseConfidenceWord(val);
      if (cf) run.confidence = cf;
      continue;
    }
    if (enPrefix === "Escalation decision") {
      const lo = val.toLowerCase();
      run.escalated = !lo.includes("do not escalate") && lo.includes("escalate");
      continue;
    }
    if (enPrefix === "Done") {
      run.escalateOutcome = val;
      continue;
    }
    if (enPrefix === "Asked the identity investigator") {
      run.identityQuestion = val;
      continue;
    }
    if (enPrefix === "Verified events") {
      if (val) {
        for (const u of val.split(",")) {
          const uid = u.trim();
          if (uid) {
            run.citedUids.add(uid);
            if (!lastEvMap.has(uid)) lastEvMap.set(uid, { uid, facts: "" });
          }
        }
      } else {
        section = "verified_list";
      }
      continue;
    }
    if (enPrefix === "The model's verdict, not accepted") {
      run.unsupportedDismissal = true;
      run.modelVerdict = parseVerdictWord(val);
      continue;
    }
    if (stripped.startsWith("The model called this benign")) {
      run.unsupportedDismissal = true;
      continue;
    }
    if (enPrefix === "WARNING") {
      run.warnings.push(val || stripped);
      continue;
    }
    if (enPrefix === "In the alert's own data") {
      if (val) run.injectionOwn.push(val);
      continue;
    }
    if (enPrefix === "In query results the agent chose") {
      if (val) run.injectionResults.push(val);
      continue;
    }
    if (stripped.startsWith("The agent stopped before finishing")) {
      run.finished = false;
      continue;
    }
    if (enPrefix === "Text written to instruct an AI") {
      section = "injection";
      continue;
    }
    if (enPrefix === "Findings") {
      section = "findings";
      lastFinding = null;
      continue;
    }
    if (enPrefix === "Next steps") {
      section = "next";
      continue;
    }
    if (enPrefix === "Queries") {
      section = "queries";
      const qm = val.match(/^(\d+)/);
      if (qm) run.queryCount = Number(qm[1]);
      continue;
    }

    if (section === "findings") {
      const fm = trimmed.match(/^(✓|✗|\?)\s+(.+)$/);
      if (fm) {
        const sup = fm[1] === "✓" ? "verified" : fm[1] === "✗" ? "unverified" : "uncited";
        const cites = [];
        const reC = /\[evt:([^\]]+)\]/g;
        let cm;
        while ((cm = reC.exec(fm[2])) !== null) {
          cites.push(cm[1]);
          run.citedUids.add(cm[1]);
        }
        lastFinding = { text: fm[2], support: sup, cites, backing: [], failed: [] };
        run.checked.push(lastFinding);
        continue;
      }
      const em = trimmed.match(/^\[evt:([^\]]+)\]\s*(.*)$/);
      if (em) {
        const uid = em[1].trim(), facts = em[2].trim();
        run.citedUids.add(uid);
        lastEvMap.set(uid, { uid, facts });
        if (lastFinding) lastFinding.backing.push({ uid, facts });
        continue;
      }
      if (trimmed.startsWith("not shown to the model") && lastFinding) {
        lastFinding.failed.push(trimmed);
        continue;
      }
    } else if (section === "verified_list") {
      const vm = trimmed.match(/^-\s*\[evt:([^\]]+)\]\s*(.*)$/);
      if (vm) {
        const uid = vm[1].trim(), facts = vm[2].trim();
        run.citedUids.add(uid);
        lastEvMap.set(uid, { uid, facts });
      }
      continue;
    } else if (section === "next") {
      if (trimmed.startsWith("- ")) run.nextSteps.push(trimmed.slice(2).trim());
      else run.nextSteps.push(trimmed);
      continue;
    } else if (section === "queries") {
      if (/^\d+\./.test(trimmed) && !run.queryCount) run.queryCount++;
      continue;
    } else if (section === "injection") {
      run.injectionResults.push(trimmed);
      continue;
    } else {
      run.summaryLines.push(trimmed);
    }
  }

  run.citedEvents = [...lastEvMap.values()];
  return run;
}

function formatEventFacts(ev) {
  if (!ev) return "";
  const parts = [];
  if (ev.time) parts.push(when(ev.time));
  if (ev.source) parts.push(ev.source);
  if (ev.page_operation) parts.push(ev.page_operation);
  else if (ev.operation) parts.push(ev.operation);
  if (ev.user) parts.push("user=" + ev.user);
  if (ev.ip) parts.push("ip=" + ev.ip);
  if (ev.host) parts.push("host=" + ev.host);
  return parts.join(" · ");
}

function normalizeInvestigation(inv, meta) {
  if (!inv) return null;
  const evMap = new Map();
  for (const ce of inv.cited_events || []) {
    if (ce && ce.uid) evMap.set(ce.uid, { uid: ce.uid, facts: formatEventFacts(ce), raw: ce });
  }
  const citedUids = new Set(evMap.keys());
  const checked = (inv.checked && inv.checked.length ? inv.checked : (inv.findings || []).map((f) => ({ text: f, cites: [], support: "uncited", failed: [], backing: [] }))).map((c) => {
    const backing = [];
    for (const uid of c.cites || []) {
      citedUids.add(uid);
      const stored = evMap.get(uid);
      if (stored) backing.push(stored);
    }
    return {
      text: c.text,
      support: c.support || "uncited",
      cites: c.cites || [],
      backing: backing.length ? backing : (c.backing || []).map((b) => ({ uid: "", facts: String(b) })),
      failed: c.failed || [],
    };
  });
  return {
    at: (meta && meta.at) || inv.ended || inv.started || null,
    by: (meta && meta.by) || inv.provider || "",
    sourceAlertId: meta && meta.alertId ? meta.alertId : null,
    sourceAlertName: meta && meta.alertName ? meta.alertName : null,
    live: true,
    subject: inv.subject || "",
    specialist: inv.specialist || "main",
    verdict: inv.verdict || "unknown",
    confidence: inv.confidence || null,
    modelVerdict: inv.model_verdict || null,
    unsupportedDismissal: !!inv.unsupported_dismissal,
    finished: inv.finished !== false,
    escalated: meta && meta.escalated !== undefined ? meta.escalated : null,
    escalateOutcome: meta && meta.escalateOutcome ? meta.escalateOutcome : "",
    identityQuestion: inv.identity_question || "",
    summaryLines: inv.summary ? [inv.summary] : [],
    warnings: [],
    injectionOwn: inv.suspected_injection || [],
    injectionResults: inv.injection_in_results || [],
    checked,
    citedEvents: [...evMap.values()],
    citedUids,
    nextSteps: inv.next_steps || [],
    steps: inv.steps || [],
    queryCount: (inv.steps || []).length,
    provider: inv.provider || "",
    masked: !!inv.masked,
  };
}

function collectAlertAiRuns(item) {
  const runs = [];
  const live = liveInvCache.get("alert:" + item.alert.id);
  if (live) runs.push(normalizeInvestigation(live, { alertId: item.alert.id, alertName: item.alert.rule_name, escalated: !!item.triage.escalation }));
  for (const n of item.triage.notes || []) {
    const parsed = parseAiReportText(n.text, { at: n.at, by: n.by, alertId: item.alert.id, alertName: item.alert.rule_name });
    if (parsed) {
      if (live && runs[0] && Math.abs(Date.parse(n.at) - Date.parse(runs[0].at)) < 15000 && parsed.specialist === runs[0].specialist) {
        if (runs[0].escalated === null && parsed.escalated !== null) runs[0].escalated = parsed.escalated;
        if (!runs[0].escalateOutcome && parsed.escalateOutcome) runs[0].escalateOutcome = parsed.escalateOutcome;
        continue;
      }
      runs.push(parsed);
    }
  }
  return runs;
}

function summarizeAlertAi(item) {
  const runs = collectAlertAiRuns(item);
  const specs = new Set();
  let verdict = null;
  let escalated = Boolean(item && item.triage && item.triage.escalation);
  for (const r of runs) {
    if (r.specialist) specs.add(r.specialist);
    if (r.verdict && !verdict) verdict = r.verdict;
    if (r.escalated) escalated = true;
  }
  return { runs, verdict, specs, escalated };
}

function appendAiBadges(container, run, opts) {
  if (run.verdict && VERDICT_META[run.verdict]) {
    const vm = VERDICT_META[run.verdict];
    h("span", { class: "tag " + vm.cls }, container, I18N.join(": ", "Verdict / 結論", vm.label));
  }
  if (run.confidence && CONF_LABELS[run.confidence]) {
    h("span", { class: "tag neutral" }, container, I18N.join(": ", "Confidence / 信心", CONF_LABELS[run.confidence]));
  }
  const sp = SPEC_META[run.specialist || "main"] || SPEC_META.main;
  h("span", { class: "tag " + sp.cls }, container, sp.label);
  if (opts && opts.escalation) {
    h("span", { class: "tag err" }, container, "Escalated / 已升級");
  } else if (run.escalated === true) {
    h("span", { class: "tag err" }, container, "Escalated / 已升級");
  } else if (run.escalated === false) {
    h("span", { class: "tag neutral" }, container, "Not escalated / 未升級");
  }
  if (run.unsupportedDismissal) {
    h("span", { class: "tag warn" }, container, "Override: uncited dismissal / 無引用撤銷已退回未知");
  }
  if (!run.finished) {
    h("span", { class: "tag warn" }, container, "Incomplete / 未完成");
  }
  if (run.citedEvents.length || (run.citedUids && run.citedUids.size)) {
    const cnt = Math.max(run.citedEvents.length, run.citedUids ? run.citedUids.size : 0);
    h("span", { class: "tag ok" }, container, `${cnt} cited event(s) / ${cnt} 筆已引用事件`);
  }
}

function renderAiInvestigationCard(box, runs, opts) {
  const esc = opts && opts.escalation ? opts.escalation : null;
  if ((!runs || !runs.length) && !esc) return;

  const card = h("div", { class: "subcard" }, box);
  const head = h("div", { class: "subcard-head" }, card);
  h("strong", {}, head, (opts && opts.title) || "AI Investigation / AI 調查結論");
  const metaRight = h("span", { class: "muted" }, head);
  if (runs.length) metaRight.textContent = `${runs.length} run(s) / ${runs.length} 次報告`;

  if (esc) {
    const escRow = h("div", { class: "badge-row" }, card);
    h("span", { class: "tag err" }, escRow, "Escalated / 已升級");
    if (esc.severity) escRow.append(sev(esc.severity));
    if (esc.case_id) {
      const lk = btn(`Case ${esc.case_id.slice(0, 8)} / 查看案件 ${esc.case_id.slice(0, 8)}`, () => navigate("casesview", esc.case_id), "secondary xs");
      escRow.append(lk);
    }
    const delivParts = [];
    for (const ch of esc.delivered || []) delivParts.push("✓ " + ch);
    for (const ch of esc.pending || []) delivParts.push("⏳ " + ch);
    for (const ch of esc.dropped || []) delivParts.push("✗ " + ch);
    if (delivParts.length) {
      h("span", { class: "muted" }, escRow, I18N.join(": ", "Notify / 通知", delivParts.join(", ")));
    }
    if (esc.at) {
      h("span", { class: "muted" }, escRow, (esc.by ? esc.by + " · " : "") + when(esc.at));
    }
  }

  for (let idx = 0; idx < runs.length; idx++) {
    const r = runs[idx];
    const sec = idx > 0 || esc ? h("div", { style: "margin-top:8px; padding-top:8px; border-top:1px solid var(--line)" }, card) : card;
    const bRow = h("div", { class: "badge-row" }, sec);
    appendAiBadges(bRow, r, { escalation: idx === 0 && !r.sourceAlertId ? esc : null });

    if (r.sourceAlertId && r.sourceAlertName) {
      const al = btn("Alert: " + r.sourceAlertName, () => { $("fstatus").value = ""; navigate("alertsview", r.sourceAlertId); }, "secondary xs");
      bRow.append(al);
    }
    if (r.at || r.by) {
      h("span", { class: "muted" }, bRow, (r.by ? r.by + " · " : "") + (r.at ? when(r.at) : "") + (r.masked ? " · masked / 已遮罩" : ""));
    }

    if (r.escalateOutcome) {
      h("div", { class: "muted", style: "margin-top:4px" }, sec, I18N.join(": ", "Action / 執行結果", r.escalateOutcome));
    }
    if (r.identityQuestion) {
      h("div", { class: "muted", style: "margin-top:4px" }, sec, I18N.join(": ", "Identity question / 身份調查問題", r.identityQuestion));
    }
    if (r.unsupportedDismissal && r.modelVerdict && VERDICT_META[r.modelVerdict]) {
      h("div", { class: "banner warn", style: "margin-top:6px" }, sec, `Model suggested ${VERDICT_META[r.modelVerdict].label}, but lacked cited supporting events — recorded as Unknown. / 模型原判為「${VERDICT_META[r.modelVerdict].label}」，但缺少已驗證引用事件，系統已維持「無法判斷」。`);
    }
    if (r.warnings.length || r.injectionOwn.length || r.injectionResults.length) {
      const warnParts = [...r.warnings];
      if (r.injectionOwn.length) warnParts.push("Prompt-injection text in alert data / 告警資料中偵測到疑似提示詞注入內容");
      if (r.injectionResults.length) warnParts.push("Prompt-injection text in query results / 查詢結果中偵測到疑似提示詞注入內容");
      h("div", { class: "banner warn", style: "margin-top:6px" }, sec, warnParts.join(" · "));
    }

    if (r.summaryLines.length) {
      h("div", { style: "margin-top:6px; white-space:pre-wrap" }, sec, r.summaryLines.join("\n"));
    }

    if (r.checked.length) {
      const evList = h("div", { class: "ev-list" }, sec);
      h("div", { class: "muted", style: "font-weight:600; margin-bottom:2px" }, evList, `Evidence-checked findings / 已核對證據的發現 (${r.checked.length})`);
      for (const f of r.checked) {
        const item = h("div", { class: "ev-item" }, evList);
        const supTag = f.support === "verified"
          ? h("span", { class: "tag ok" }, item, "✓ Verified / 已驗證")
          : f.support === "unverified"
            ? h("span", { class: "tag err" }, item, "✗ Unverified / 未驗證")
            : h("span", { class: "tag warn" }, item, "? Uncited / 無引用");
        supTag.style.marginRight = "6px";
        h("span", {}, item, f.text);
        if (f.failed && f.failed.length) {
          h("div", { class: "err", style: "margin-top:3px" }, item, f.failed.join("; "));
        }
        for (const b of f.backing || []) {
          const citeBox = h("div", { class: "ev-cite" }, item);
          if (b.uid) h("code", {}, citeBox, "evt:" + b.uid);
          if (b.facts) h("span", { style: "flex:1; min-width:160px" }, citeBox, b.facts);
          if (b.uid) citeBox.append(btn("Discover / 日誌瀏覽", () => openEventInDiscover(b.uid), "secondary xs"));
        }
      }
    }

    // Cited events that weren't shown inside checked findings (e.g. escalation Verified events list)
    const shownUids = new Set();
    for (const f of r.checked) for (const b of f.backing || []) if (b.uid) shownUids.add(b.uid);
    const extraEvents = (r.citedEvents || []).filter((ce) => ce.uid && !shownUids.has(ce.uid));
    if (extraEvents.length) {
      const exWrap = h("div", { style: "margin-top:6px" }, sec);
      h("div", { class: "muted", style: "font-weight:600; margin-bottom:2px" }, exWrap, `Cited events / 引用事件 (${extraEvents.length})`);
      for (const ce of extraEvents) {
        const citeBox = h("div", { class: "ev-cite" }, exWrap);
        h("code", {}, citeBox, "evt:" + ce.uid);
        if (ce.facts) h("span", { style: "flex:1; min-width:160px" }, citeBox, ce.facts);
        citeBox.append(btn("Discover / 日誌瀏覽", () => openEventInDiscover(ce.uid), "secondary xs"));
      }
    }

    if (r.nextSteps && r.nextSteps.length) {
      h("div", { class: "muted", style: "font-weight:600; margin-top:6px" }, sec, "Next steps / 後續建議");
      const nUl = h("ul", { class: "md", style: "margin:2px 0 0 18px; list-style:disc" }, sec);
      for (const ns of r.nextSteps) h("li", {}, nUl, ns);
    }

    if (r.steps && r.steps.length) {
      const det = h("details", { style: "margin-top:6px" }, sec);
      h("summary", { class: "muted", style: "cursor:pointer" }, det, `Queries run / 執行查詢 (${r.steps.length})`);
      for (const st of r.steps) {
        const qBox = h("div", { style: "margin-top:6px; padding-top:6px; border-top:1px solid var(--line)" }, det);
        const qHead = h("div", { class: "badge-row" }, qBox);
        h("span", { class: "tag neutral" }, qHead, (st.language || "sql").toUpperCase());
        h("span", { class: "muted" }, qHead, `${st.rows ?? 0} rows / ${st.rows ?? 0} 筆` + (st.reason ? " · " + st.reason : ""));
        if (st.error) h("div", { class: "err" }, qBox, st.error);
        h("pre", { class: "sql", style: "max-height:140px" }, qBox, st.query || st.sql || "");
        const openQ = st.sql || (st.language === "sql" ? st.query : "");
        if (openQ) {
          qBox.append(btn("Open in search / 在搜尋中開啟", () => {
            setMode("sql");
            $("sql").value = openQ;
            texts.sql = openQ;
            navigate("app");
          }, "secondary xs"));
        }
      }
    }
  }
}


// ---- ATT&CK references / ATT&CK 標記 ----
// Chips for a rule's or alert's ATT&CK techniques and tactics; each opens it on the Coverage page. / 規則或告警的 ATT&CK 技術與戰術標籤，點擊開啟覆蓋率頁。
function attackChips(ids) {
  if (!ids || !ids.length) return "—";
  const row = h("span", { class: "badge-row", style: "display:inline-flex; flex-wrap:wrap; gap:4px" });
  for (const id of ids) {
    const tech = /^T\d{4}(\.\d{3})?$/.test(id);
    const a = h("a", { class: "tag " + (tech ? "accent" : "neutral"), title: tech ? "Show on the Coverage page / 在覆蓋率頁顯示" : "ATT&CK tactic / ATT&CK 戰術" }, row, id);
    a.onclick = () => navigate("coverageview", tech ? id : null);
  }
  return row;
}
