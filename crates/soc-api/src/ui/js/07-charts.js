// ---- Charts: interactive plain SVG, zero dependencies / 無相依套件可互動 SVG 圖表 ----
const SVGNS = "http://www.w3.org/2000/svg";
const PALETTE = ["--c1", "--c2", "--c3", "--c4", "--c5", "--c6"];
const color = (i) => `var(${PALETTE[i % PALETTE.length]})`;
const isNum = (v) => typeof v === "number" && isFinite(v);
const ISO = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}/;
let chartTz = loadPref("soc_tz", "utc");
$("charttz").textContent = "TZ: " + (chartTz === "local" ? "Local" : "UTC");
$("charttz").onclick = () => {
  chartTz = chartTz === "utc" ? "local" : "utc";
  savePref("soc_tz", chartTz);
  $("charttz").textContent = "TZ: " + (chartTz === "local" ? "Local" : "UTC");
  if (lastOut && !$("chart").hidden) drawChart(lastOut);
  if (!$("discoverview").hidden && lastDiscHist) {
    const hist = $("dhist"); hist.replaceChildren();
    const spec = chartSpec(lastDiscHist);
    if (spec) lineChart(hist, lastDiscHist, spec);
  }
};

function showTip(ev, text) {
  const tip = $("chart-tip");
  tip.textContent = text;
  show("chart-tip", true);
  const pad = 12;
  const x = Math.min(window.innerWidth - tip.offsetWidth - pad, ev.clientX + 14);
  const y = Math.min(window.innerHeight - tip.offsetHeight - pad, ev.clientY + 14);
  tip.style.left = Math.max(pad, x) + "px";
  tip.style.top = Math.max(pad, y) + "px";
}
function hideTip() { show("chart-tip", false); }

function columnKinds(out) {
  return out.columns.map((c, i) => {
    const vals = out.rows.map((r) => r[i]).filter((v) => v !== null && v !== "");
    if (!vals.length) return "empty";
    if (/timestamp|date/i.test(c.data_type) || vals.every((v) => typeof v === "string" && ISO.test(v))) return "time";
    if (vals.every(isNum)) return "number";
    return "text";
  });
}

function chartSpec(out) {
  if (!out || !out.rows || out.rows.length < 1 || out.rows.length > 5000) return null;
  const k = columnKinds(out);
  const time = k.indexOf("time"), nums = k.map((x, i) => x === "number" ? i : -1).filter((i) => i >= 0);
  const texts = k.map((x, i) => x === "text" ? i : -1).filter((i) => i >= 0);
  if (time >= 0 && nums.length >= 1) {
    if (texts.length === 1 && nums.length === 1) return { type: "line", time, value: nums[0], split: texts[0] };
    if (texts.length === 0) return { type: "line", time, values: nums.slice(0, 6) };
  }
  if (time < 0 && texts.length >= 1 && nums.length === 1 && out.rows.length <= 500) return { type: "bar", label: texts[0], value: nums[0] };
  return null;
}

function svgEl(name, attrs, parent, text) {
  const e = document.createElementNS(SVGNS, name);
  for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, v);
  if (text !== undefined) e.textContent = text;
  if (parent) parent.appendChild(e);
  return e;
}

function niceTicks(max, count) {
  if (max <= 0) return [0, 1];
  const raw = max / count, mag = Math.pow(10, Math.floor(Math.log10(raw)));
  const step = [1, 2, 5, 10].map((m) => m * mag).find((s) => s >= raw);
  const ticks = [];
  for (let v = 0; v <= max + step * 0.001; v += step) ticks.push(+v.toPrecision(12));
  if (ticks[ticks.length - 1] < max) ticks.push(+(ticks[ticks.length - 1] + step).toPrecision(12));
  return ticks;
}

const fmtNum = (v) => Math.abs(v) >= 1e6 ? (v / 1e6).toFixed(1) + "M" : Math.abs(v) >= 1e4 ? (v / 1e3).toFixed(0) + "k" : String(+v.toFixed(2));
const pad2 = (n) => String(n).padStart(2, "0");
function fmtTime(ms, span) {
  const d = new Date(ms);
  const mo = chartTz === "local" ? d.getMonth() + 1 : d.getUTCMonth() + 1;
  const dy = chartTz === "local" ? d.getDate() : d.getUTCDate();
  const hr = chartTz === "local" ? d.getHours() : d.getUTCHours();
  const mn = chartTz === "local" ? d.getMinutes() : d.getUTCMinutes();
  const day = `${pad2(mo)}-${pad2(dy)}`;
  return span > 2 * 86400e3 ? day : span > 3600e3 * 6 ? `${day} ${pad2(hr)}:${pad2(mn)}` : `${pad2(hr)}:${pad2(mn)}`;
}
function fmtIsoOrLocal(ms) {
  const d = new Date(ms);
  return chartTz === "local" ? d.toLocaleString() : d.toISOString().replace(".000Z", "Z");
}

function legend(box, names) {
  if (names.length < 2) return;
  const lg = h("div", { class: "legend" }, box);
  names.forEach((n, i) => {
    const s = h("span", {}, lg);
    const sw = h("i", {}, s);
    sw.style.background = color(i);
    s.append(n);
  });
}

function lineChart(box, out, spec) {
  let series;
  if (spec.split !== undefined) {
    const by = new Map();
    for (const r of out.rows) {
      const k = r[spec.split] ?? "(none)", t = Date.parse(r[spec.time]), v = r[spec.value];
      if (!isFinite(t) || !isNum(v)) continue;
      if (!by.has(k)) by.set(k, []);
      by.get(k).push([t, v]);
    }
    const ranked = [...by.entries()].map(([name, points]) => ({ name: String(name), points, total: points.reduce((a, p) => a + p[1], 0) })).sort((a, b) => b.total - a.total);
    series = ranked.slice(0, 5);
    if (ranked.length > 5) {
      const other = new Map();
      for (const s of ranked.slice(5)) for (const [t, v] of s.points) other.set(t, (other.get(t) || 0) + v);
      series.push({ name: `other (${ranked.length - 5}) / 其他`, points: [...other.entries()] });
    }
  } else {
    series = spec.values.map((i) => ({ name: out.columns[i].name, points: out.rows.map((r) => [Date.parse(r[spec.time]), r[i]]).filter(([t, v]) => isFinite(t) && isNum(v)) }));
  }
  series.forEach((s) => s.points.sort((a, b) => a[0] - b[0]));
  const all = series.flatMap((s) => s.points);
  if (!all.length) return false;
  legend(box, series.map((s) => s.name));
  const W = Math.max((box.clientWidth || 640) - 20, 320), H = 240, m = { l: 48, r: 14, t: 10, b: 28 };
  const t0 = Math.min(...all.map((p) => p[0])), t1 = Math.max(...all.map((p) => p[0]));
  const ticks = niceTicks(Math.max(...all.map((p) => p[1]), 0), 4), yMax = ticks[ticks.length - 1] || 1;
  const x = (t) => m.l + (t1 === t0 ? (W - m.l - m.r) / 2 : (t - t0) / (t1 - t0) * (W - m.l - m.r));
  const y = (v) => H - m.b - v / yMax * (H - m.t - m.b);
  const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": `Line chart of ${series.map((s) => s.name).join(", ")} over time` });
  for (const v of ticks) {
    svgEl("line", { x1: m.l, x2: W - m.r, y1: y(v), y2: y(v), stroke: "var(--grid)" }, svg);
    svgEl("text", { x: m.l - 6, y: y(v) + 4, "text-anchor": "end" }, svg, fmtNum(v));
  }
  const n = Math.min(6, Math.max(2, Math.floor((W - m.l - m.r) / 110)));
  for (let i = 0; i <= n && t1 > t0; i++) {
    const t = t0 + (t1 - t0) * i / n;
    svgEl("text", { x: x(t), y: H - 8, "text-anchor": i === 0 ? "start" : i === n ? "end" : "middle" }, svg, fmtTime(t, t1 - t0));
  }
  series.forEach((s, i) => {
    svgEl("polyline", { points: s.points.map(([t, v]) => `${x(t)},${y(v)}`).join(" "), fill: "none", stroke: color(i), "stroke-width": 2, "stroke-linejoin": "round" }, svg);
    if (s.points.length <= 200) for (const [t, v] of s.points) {
      const c = svgEl("circle", { cx: x(t), cy: y(v), r: 3, fill: color(i) }, svg);
      svgEl("title", {}, c, `${fmtIsoOrLocal(t)}\n${s.name}: ${v}`);
    }
  });
  // Interactive crosshair
  const xhair = svgEl("line", { x1: 0, x2: 0, y1: m.t, y2: H - m.b, stroke: "var(--muted)", "stroke-dasharray": "3 3", visibility: "hidden" }, svg);
  const tsSorted = [...new Set(all.map((p) => p[0]))].sort((a, b) => a - b);
  const ov = svgEl("rect", { x: m.l, y: m.t, width: Math.max(1, W - m.l - m.r), height: Math.max(1, H - m.t - m.b), fill: "transparent" }, svg);
  ov.onmousemove = (ev) => {
    const rect = svg.getBoundingClientRect();
    const px = ((ev.clientX - rect.left) / rect.width) * W;
    const tGuess = t1 === t0 ? t0 : t0 + ((px - m.l) / (W - m.l - m.r)) * (t1 - t0);
    let best = tsSorted[0], bestD = Infinity;
    for (const ts of tsSorted) { const d = Math.abs(ts - tGuess); if (d < bestD) { bestD = d; best = ts; } }
    const cx = x(best);
    xhair.setAttribute("x1", cx); xhair.setAttribute("x2", cx); xhair.setAttribute("visibility", "visible");
    const lines = [fmtIsoOrLocal(best)];
    series.forEach((s) => {
      const pt = s.points.find((p) => p[0] === best);
      if (pt) lines.push(`${s.name}: ${pt[1]}`);
    });
    showTip(ev, lines.join("\n"));
  };
  ov.onmouseleave = () => { xhair.setAttribute("visibility", "hidden"); hideTip(); };
  box.appendChild(svg);
  h("div", { class: "muted", style: "margin-top:4px" }, box, chartTz === "local" ? "Times in local time / 時間為本地時區" : "Times in UTC / 時間為 UTC");
  return true;
}

function barChart(box, out, spec) {
  const rows = out.rows.filter((r) => isNum(r[spec.value])).map((r) => [String(r[spec.label] ?? "(none)"), r[spec.value]]).sort((a, b) => b[1] - a[1]).slice(0, 20);
  if (!rows.length) return false;
  const longest = Math.max(...rows.map(([l]) => Math.min(l.length, 28)));
  const W = Math.max((box.clientWidth || 640) - 20, 320), bar = 20, gap = 6, m = { l: Math.min(W * 0.42, longest * 7 + 16), r: 58, t: 4, b: 4 };
  const H = m.t + m.b + rows.length * (bar + gap);
  const max = Math.max(...rows.map((r) => r[1]), 0) || 1;
  const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": `Bar chart of ${out.columns[spec.value].name} by ${out.columns[spec.label].name}` });
  rows.forEach(([label, v], i) => {
    const yy = m.t + i * (bar + gap), w = Math.max(2, v / max * (W - m.l - m.r));
    const short = label.length > 28 ? label.slice(0, 27) + "…" : label;
    svgEl("text", { x: m.l - 8, y: yy + bar / 2 + 4, "text-anchor": "end" }, svg, short);
    const r = svgEl("rect", { x: m.l, y: yy, width: w, height: bar, rx: 3, fill: color(0) }, svg);
    svgEl("title", {}, r, `${label}: ${v}`);
    r.onmousemove = (ev) => showTip(ev, `${label}\n${out.columns[spec.value].name}: ${v}`);
    r.onmouseleave = hideTip;
    svgEl("text", { x: m.l + w + 6, y: yy + bar / 2 + 4 }, svg, fmtNum(v));
  });
  box.appendChild(svg);
  if (out.rows.length > rows.length) h("div", { class: "muted", style: "margin-top:4px" }, box, `Top ${rows.length} of ${out.rows.length} / 顯示前 ${rows.length} 項`);
  return true;
}

function drawChart(out) {
  const box = $("chart"); box.replaceChildren();
  const spec = chartSpec(out);
  let drawnChart = false;
  if (spec) { show("chart", true); drawnChart = spec.type === "line" ? lineChart(box, out, spec) : barChart(box, out, spec); }
  show("tabs", drawnChart);
  show("resultbar", !drawnChart);
  setView(drawnChart ? view : "table", drawnChart);
}

function setView(v, chartAvailable) {
  if (chartAvailable) view = v;
  const showChart = chartAvailable && (v === "chart" || v === "split");
  const showTable = !chartAvailable || v === "table" || v === "split";
  show("chart", showChart);
  show("tablewrap", showTable);
  $("tabchart").classList.toggle("on", chartAvailable && v === "chart");
  $("tabtable").classList.toggle("on", chartAvailable && v === "table");
  $("tabsplit").classList.toggle("on", chartAvailable && v === "split");
}
$("tabchart").onclick = () => setView("chart", true);
$("tabtable").onclick = () => setView("table", true);
$("tabsplit").onclick = () => setView("split", true);

