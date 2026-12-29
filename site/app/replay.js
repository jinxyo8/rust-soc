// Runs the real rust-soc page on recorded answers: every request the page makes is looked up in
// recording.js instead of going to a server, and the clock stands still at the time of the recording.
{
  const R = self.RECORDING, KEY = "\u2060\u200b\u2060", RealDate = Date;
  self.Date = class extends RealDate {
    constructor(...a) { if (a.length) super(...a); else super(R.at); }
    static now() { return R.at; }
  };
  const label = (en, zh) => `${en} /${KEY} ${zh}`;
  const reqKey = (method, path, body) => {
    let b = "";
    if (body) {
      const o = JSON.parse(body);
      if (o.from && o.to) { o.range = Math.round((RealDate.parse(o.to) - RealDate.parse(o.from)) / 60000); delete o.from; delete o.to; }
      if (o.filters) o.filters = o.filters.filter((f) => !f.disabled).map((f) => [f.field, f.value, f.negate ? 1 : 0]);
      b = JSON.stringify(o).replace(/\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z/g, "T");
    }
    return method + " " + path + (b ? " " + b : "");
  };
  // Table rows are kept once in R.rows; a number in their place points to one.
  const unpack = (v, k) => {
    if (Array.isArray(v)) return v.map((x) => (k === "rows" && typeof x === "number" ? R.rows[x] : unpack(x)));
    if (v && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([n, x]) => [n, unpack(x, n)]));
    return v;
  };
  const answer = (status, json, total) => ({
    ok: status < 400, status, statusText: "", headers: { get: (n) => (/^x-total-count$/i.test(n) && total != null ? String(total) : null) },
    json: async () => json, text: async () => JSON.stringify(json),
  });
  self.fetch = async (url, o = {}) => {
    const method = o.method || "GET", hit = R.answers[reqKey(method, String(url).replace("/api/v1", ""), o.body)];
    if (hit !== undefined) { const r = R.bodies[hit[1]]; return answer(hit[0], unpack(r), hit[2]); }
    if (method !== "GET" && !/\/(query|discover|ask)/.test(url)) return answer(403, { error: label("This is a recording, so nothing can be changed here.", "這是錄製的畫面，無法在此變更。") });
    return answer(404, { error: label("This recording does not hold that search. Pick a template, a source or a value from the lists.", "錄製內容沒有這個搜尋。請選擇範例查詢、來源或清單中的值。") });
  };
  // The site around this page sets the screen, the language and the theme.
  let ready = false, wait = null;
  const apply = (m) => {
    if (m.lang && I18N.lang !== m.lang) document.getElementById("langbtn").click();
    if (m.theme !== undefined) { if (m.theme) document.documentElement.setAttribute("data-theme", m.theme); else document.documentElement.removeAttribute("data-theme"); }
    if (m.hash && location.hash !== m.hash) location.hash = m.hash;
  };
  addEventListener("message", (e) => { if (e.source === parent && e.data && e.data.rustSoc) { if (ready) apply(e.data.rustSoc); else wait = { ...wait, ...e.data.rustSoc }; } });
  addEventListener("load", () => { ready = true; if (wait) apply(wait); if (parent !== self) parent.postMessage({ rustSoc: "ready" }, "*"); });
}
