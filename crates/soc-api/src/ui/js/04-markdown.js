// ---- Safe Markdown renderer (textContent only, no innerHTML) / 安全 Markdown 渲染 ----
function appendInline(el, text) {
  const parts = String(text).split(/(`[^`]+`|\*\*[^*]+\*\*)/g);
  for (const part of parts) {
    if (!part) continue;
    if (part.startsWith("`") && part.endsWith("`") && part.length > 2) {
      h("code", {}, el, part.slice(1, -1));
    } else if (part.startsWith("**") && part.endsWith("**") && part.length > 4) {
      h("strong", {}, el, part.slice(2, -2));
    } else {
      el.append(document.createTextNode(part));
    }
  }
}

function renderMarkdown(box, text) {
  const wrap = h("div", { class: "md" }, box);
  const lines = String(text || "").replace(/\r\n/g, "\n").split("\n");
  let i = 0, ul = null, ol = null;
  const flushList = () => { ul = null; ol = null; };
  while (i < lines.length) {
    const line = lines[i];
    if (line.trim().startsWith("```")) {
      flushList();
      const lang = line.trim().slice(3).trim().toLowerCase();
      const codeLines = [];
      i++;
      while (i < lines.length && !lines[i].trim().startsWith("```")) { codeLines.push(lines[i]); i++; }
      const code = codeLines.join("\n");
      h("pre", {}, wrap, code);
      const isQuery = lang === "sql" || lang === "pipe" || /^\s*(SELECT|WITH)\b/i.test(code);
      const acts = h("div", { class: "row", style: "margin:2px 0 6px" }, wrap);
      acts.append(btn("Copy / 複製", () => copyText(code), "secondary xs"));
      if (isQuery) {
        acts.append(btn("Open in search / 在搜尋中開啟", () => {
          setMode(lang === "pipe" ? "pipe" : "sql");
          $("sql").value = code;
          navigate("app");
        }, "secondary xs"));
      }
      i++;
      continue;
    }
    const hm = line.match(/^(#{1,4})\s+(.+)$/);
    if (hm) {
      flushList();
      const tag = hm[1].length <= 2 ? "h4" : "h5";
      const hd = h(tag, {}, wrap);
      appendInline(hd, hm[2]);
      i++;
      continue;
    }
    const bm = line.match(/^\s*[-*]\s+(.+)$/);
    if (bm) {
      ol = null;
      if (!ul) ul = h("ul", {}, wrap);
      const li = h("li", {}, ul);
      appendInline(li, bm[1]);
      i++;
      continue;
    }
    const om = line.match(/^\s*\d+\.\s+(.+)$/);
    if (om) {
      ul = null;
      if (!ol) ol = h("ol", {}, wrap);
      const li = h("li", {}, ol);
      appendInline(li, om[1]);
      i++;
      continue;
    }
    if (line.startsWith("> ")) {
      flushList();
      const bq = h("blockquote", {}, wrap);
      appendInline(bq, line.slice(2));
      i++;
      continue;
    }
    flushList();
    if (line.trim()) {
      const p = h("p", {}, wrap);
      appendInline(p, line);
    }
    i++;
  }
}

