"use strict";

const $ = (id) => document.getElementById(id);

/* ---------- Tabs ----------
 * Each tablist has data-group; its tabs are in display order and the first is
 * the default. A tab "x" shows panel "panel-x". The address keeps the main tab
 * and, where there is one, its sub-tab: #settings, #trace/masking, #trace/analysis.
 */
const tabGroups = {}; // group -> [tab names]
const current = {};   // group -> selected tab name
document.querySelectorAll("[role=tablist][data-group]").forEach((list) => {
  const names = [...list.querySelectorAll(":scope > [role=tab]")].map((b) => b.dataset.tab);
  tabGroups[list.dataset.group] = names;
  current[list.dataset.group] = names[0];
});

function selectTab(group, name) {
  const names = tabGroups[group];
  if (!names.includes(name)) name = names[0];
  current[group] = name;
  for (const t of names) {
    const on = t === name;
    $("tab-" + t).setAttribute("aria-selected", String(on));
    $("tab-" + t).tabIndex = on ? 0 : -1;
    $("panel-" + t).hidden = !on;
  }
  if (group === "main") document.body.dataset.tab = name; // lets CSS widen API Trace
}

function writeHash() {
  const main = current.main;
  const hash = "#" + main + (tabGroups[main] ? "/" + current[main] : "");
  if (location.hash !== hash) history.replaceState(null, "", hash);
}

function readHash() {
  const [main, sub] = location.hash.slice(1).split("/");
  selectTab("main", main);
  if (tabGroups[current.main]) selectTab(current.main, sub);
  writeHash();
}

document.querySelectorAll("[role=tablist][data-group]").forEach((list) => {
  const group = list.dataset.group;
  list.querySelectorAll(":scope > [role=tab]").forEach((btn) => {
    btn.addEventListener("click", () => { selectTab(group, btn.dataset.tab); writeHash(); });
    btn.addEventListener("keydown", (e) => {
      if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
      const names = tabGroups[group];
      const i = names.indexOf(btn.dataset.tab);
      const next = names[(i + (e.key === "ArrowRight" ? 1 : names.length - 1)) % names.length];
      selectTab(group, next);
      writeHash();
      $("tab-" + next).focus();
    });
  });
});
window.addEventListener("hashchange", readHash);
readHash();

/* ---------- Splunk Setup tab: sources ---------- */
const SPL_KEY = "oaozline.splunk.v2"; // v2: Country/OAO table (v1 had Label/Source)
const S = window.OAOZSplunk;
let splCfg = loadSplunkConfig();

function loadSplunkConfig() {
  try {
    const raw = localStorage.getItem(SPL_KEY);
    if (raw) {
      const cfg = JSON.parse(raw);
      if (cfg && Array.isArray(cfg.sources)) {
        const merged = Object.assign(S.clone(S.DEFAULT_CONFIG), cfg);
        // Older saves had one free-text "filter"; carry it over as the first term.
        if (!Array.isArray(cfg.terms)) merged.terms = [String(cfg.filter || "")];
        delete merged.filter;
        if (!merged.terms.length) merged.terms = [""];
        return merged;
      }
    }
  } catch (e) { /* bad JSON or storage blocked: fall back to default */ }
  return S.clone(S.DEFAULT_CONFIG);
}

function saveSplunkConfig() {
  try { localStorage.setItem(SPL_KEY, JSON.stringify(splCfg)); } catch (e) { /* storage blocked */ }
}

const TRASH_SVG =
  '<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><polyline points="3 6 5 6 21 6"/>' +
  '<path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6M14 11v6"/>' +
  '<path d="M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/></svg>';

function renderSourceRows() {
  const tbody = $("src-rows");
  tbody.textContent = "";
  splCfg.sources.forEach((src, i) => {
    const tr = document.createElement("tr");
    tr.className = src.enabled === false ? "off" : "";

    const on = document.createElement("input");
    on.type = "checkbox";
    on.checked = src.enabled !== false;
    on.setAttribute("aria-label", "Select " + (src.country || "row " + (i + 1)));
    on.addEventListener("change", () => {
      src.enabled = on.checked;
      tr.className = on.checked ? "" : "off";
      onSplunkChange();
    });

    const country = document.createElement("input");
    country.type = "text";
    country.value = src.country || "";
    country.placeholder = "e.g. SG";
    country.setAttribute("aria-label", "Country, row " + (i + 1));
    country.addEventListener("input", () => {
      src.country = country.value;
      on.setAttribute("aria-label", "Select " + (src.country || "row " + (i + 1)));
      onSplunkChange();
    });

    const source = document.createElement("input");
    source.type = "text";
    source.value = src.source || "";
    source.placeholder = "/var/xx/log/pods/spl-banking-*log";
    source.setAttribute("aria-label", "Source file, row " + (i + 1));
    source.addEventListener("input", () => { src.source = source.value; onSplunkChange(); });

    const pattern = document.createElement("input");
    pattern.type = "text";
    pattern.value = src.pattern || "";
    pattern.placeholder = "e.g. /sg/ (blank = source file)";
    pattern.spellcheck = false;
    pattern.setAttribute("aria-label", "Log file name pattern, row " + (i + 1));
    pattern.addEventListener("input", () => { src.pattern = pattern.value; onSplunkChange(); });

    const raw = document.createElement("select");
    raw.innerHTML = '<option value="yes">Yes</option><option value="no">No (JSON)</option>';
    raw.value = src.raw === false ? "no" : "yes";
    raw.setAttribute("aria-label", "Raw message, row " + (i + 1));
    raw.addEventListener("change", () => { src.raw = raw.value === "yes"; onSplunkChange(); });

    const del = document.createElement("button");
    del.type = "button";
    del.className = "icon-btn";
    del.title = "Remove row";
    del.setAttribute("aria-label", "Remove row " + (i + 1));
    del.innerHTML = TRASH_SVG;
    del.addEventListener("click", () => {
      splCfg.sources.splice(i, 1);
      renderSourceRows();
      onSplunkChange();
    });

    for (const el of [on, country, source, pattern, raw, del]) {
      const td = document.createElement("td");
      td.appendChild(el);
      tr.appendChild(td);
    }
    tbody.appendChild(tr);
  });
}

// Editable list of quoted search terms, stored in splCfg[key].
const TERM_LISTS = {
  terms: { ul: "term-rows", first: "e.g. Session Id or Trace Id", other: "Another term", name: "Search term" },
  uriTerms: { ul: "uri-term-rows", first: "e.g. /api/", other: "Another term", name: "URI search term" },
  perfTerms: { ul: "perf-term-rows", first: "e.g. diffTime in ms::", other: "Another term", name: "Performance search term" },
};

function renderTermList(key) {
  const conf = TERM_LISTS[key];
  if (!Array.isArray(splCfg[key])) splCfg[key] = [""];
  if (!splCfg[key].length) splCfg[key].push(""); // always keep one box
  const ul = $(conf.ul);
  ul.textContent = "";
  splCfg[key].forEach((term, i) => {
    const li = document.createElement("li");

    const input = document.createElement("input");
    input.type = "text";
    input.value = term;
    input.placeholder = i === 0 ? conf.first : conf.other;
    input.setAttribute("aria-label", conf.name + " " + (i + 1));
    input.addEventListener("input", () => { splCfg[key][i] = input.value; onSplunkChange(); });
    input.addEventListener("keydown", (e) => {
      if (e.key === "Enter") { e.preventDefault(); addTerm(key); }
    });

    const del = document.createElement("button");
    del.type = "button";
    del.className = "icon-btn";
    del.title = "Remove term";
    del.setAttribute("aria-label", "Remove " + conf.name.toLowerCase() + " " + (i + 1));
    del.innerHTML = TRASH_SVG;
    del.addEventListener("click", () => {
      splCfg[key].splice(i, 1);
      renderTermList(key);
      onSplunkChange();
    });

    li.append(input, del);
    ul.appendChild(li);
  });
}

function addTerm(key) {
  splCfg[key].push("");
  renderTermList(key);
  onSplunkChange();
  const inputs = $(TERM_LISTS[key].ul).querySelectorAll("input");
  inputs[inputs.length - 1].focus();
}

function renderSplunkFields() {
  $("spl-index").value = splCfg.index || "";
  $("spl-earliest").value = splCfg.earliest || "";
  $("spl-from").value = splCfg.from || "";
  $("spl-json-msg").value = splCfg.jsonMessageField || "";
  $("spl-json-seq").value = splCfg.jsonSequenceField || "";
  $("spl-json-trace").value = splCfg.jsonTraceField || "";
  $("spl-json-span").value = splCfg.jsonSpanField || "";
  $("spl-raw-app").value = splCfg.rawApp || "";
  $("spl-json-level").value = splCfg.jsonLevelField || "";
  $("spl-to").value = splCfg.to || "";
  $("uri-enabled").checked = splCfg.uriEnabled !== false;
  $("uri-pipeline").value = splCfg.uriPipeline || "";
  $("perf-enabled").checked = splCfg.perfEnabled !== false;
  $("perf-pipeline").value = splCfg.perfPipeline || "";
  renderSourceRows();
  renderTermList("terms");
  renderTermList("uriTerms");
  renderTermList("perfTerms");
  renderQuery();
}

// Hide/Show for the URI list and performance boxes (remembered; the checkbox still turns the search off).
const BOX_OPEN_KEY = "oaozline.boxOpen";
let boxOpen = { uri: true, perf: true, query: true };
try { Object.assign(boxOpen, JSON.parse(localStorage.getItem(BOX_OPEN_KEY) || "{}")); } catch (e) { /* bad JSON or storage blocked */ }

function showBox(k, enabled) {
  const open = boxOpen[k] !== false;
  $(k + "-fields").hidden = !enabled || !open;
  const btn = $(k + "-toggle");
  btn.hidden = !enabled;
  btn.setAttribute("aria-expanded", String(open));
  btn.querySelector("span").textContent = open ? "Hide" : "Show";
}

["uri", "perf", "query"].forEach((k) => {
  $(k + "-toggle").addEventListener("click", () => {
    boxOpen[k] = boxOpen[k] === false;
    try { localStorage.setItem(BOX_OPEN_KEY, JSON.stringify(boxOpen)); } catch (e) { /* storage blocked */ }
    renderQuery();
  });
});

function renderQuery() {
  $("range-fields").hidden = splCfg.earliest !== "custom";
  $("range-problem").textContent = S.rangeProblem(splCfg);
  const q = S.buildQuery(splCfg);
  $("spl-query").textContent = q || "(select at least one country in Splunk Setup)";
  const uriOn = splCfg.uriEnabled !== false;
  showBox("uri", uriOn);
  $("uri-query-box").hidden = !uriOn;
  $("uri-query").textContent = S.buildUriQuery(splCfg) || "(select at least one country in Splunk Setup)";
  const perfOn = splCfg.perfEnabled !== false;
  showBox("perf", perfOn);
  showBox("query", true);
  $("perf-query-box").hidden = !perfOn;
  $("perf-query").textContent = S.buildPerfQuery(splCfg) || "(select at least one country in Splunk Setup)";
  updateSelectionUI();
}

function updateSelectionUI() {
  const rows = splCfg.sources;
  const picked = rows.filter((s) => s.enabled !== false && String(s.source || "").trim());
  const nOn = rows.filter((s) => s.enabled !== false).length;
  const all = $("src-all");
  all.checked = rows.length > 0 && nOn === rows.length;
  all.indeterminate = nOn > 0 && nOn < rows.length;
  $("src-summary").textContent = picked.length
    ? "Selected: " + picked.map((s) => String(s.country || "").trim() || "(no country)").join(", ")
    : "No country selected";
}

function onSplunkChange() {
  saveSplunkConfig();
  renderQuery();
}

$("spl-index").addEventListener("input", (e) => { splCfg.index = e.target.value; onSplunkChange(); });
$("spl-earliest").addEventListener("change", (e) => { splCfg.earliest = e.target.value; onSplunkChange(); });
$("spl-from").addEventListener("input", (e) => { splCfg.from = e.target.value; onSplunkChange(); });
$("spl-json-msg").addEventListener("input", (e) => { splCfg.jsonMessageField = e.target.value; onSplunkChange(); });
$("spl-json-seq").addEventListener("input", (e) => { splCfg.jsonSequenceField = e.target.value; onSplunkChange(); });
$("spl-json-trace").addEventListener("input", (e) => { splCfg.jsonTraceField = e.target.value; onSplunkChange(); });
$("spl-json-span").addEventListener("input", (e) => { splCfg.jsonSpanField = e.target.value; onSplunkChange(); });
$("spl-raw-app").addEventListener("input", (e) => { splCfg.rawApp = e.target.value; onSplunkChange(); });
$("spl-json-level").addEventListener("input", (e) => { splCfg.jsonLevelField = e.target.value; onSplunkChange(); });
$("spl-to").addEventListener("input", (e) => { splCfg.to = e.target.value; onSplunkChange(); });
$("term-add").addEventListener("click", () => addTerm("terms"));
$("uri-term-add").addEventListener("click", () => addTerm("uriTerms"));
$("uri-enabled").addEventListener("change", (e) => { splCfg.uriEnabled = e.target.checked; onSplunkChange(); });
$("uri-pipeline").addEventListener("input", (e) => { splCfg.uriPipeline = e.target.value; onSplunkChange(); });
$("perf-term-add").addEventListener("click", () => addTerm("perfTerms"));
$("perf-enabled").addEventListener("change", (e) => { splCfg.perfEnabled = e.target.checked; onSplunkChange(); });
$("perf-pipeline").addEventListener("input", (e) => { splCfg.perfPipeline = e.target.value; onSplunkChange(); });
$("src-add").addEventListener("click", () => {
  splCfg.sources.push({ enabled: true, country: "", source: "", pattern: "", raw: true });
  renderSourceRows();
  onSplunkChange();
  const inputs = $("src-rows").querySelectorAll('input[type="text"]');
  inputs[inputs.length - 3].focus(); // new row's Country cell
});
$("src-all").addEventListener("change", (e) => {
  splCfg.sources.forEach((s) => { s.enabled = e.target.checked; });
  renderSourceRows();
  onSplunkChange();
});

$("src-reset").addEventListener("click", () => {
  if (!confirm("Replace your table with the default SG/MY list?")) return;
  splCfg.sources = S.clone(S.DEFAULT_CONFIG.sources); // only the table; search terms are kept
  renderSplunkFields();
  saveSplunkConfig();
});
async function copyQuery(btn, pre, q) {
  if (!q) return;
  try {
    await navigator.clipboard.writeText(q);
    btn.textContent = "Copied";
  } catch (e) {
    const range = document.createRange();
    range.selectNodeContents(pre);
    getSelection().removeAllRanges();
    getSelection().addRange(range);
    btn.textContent = "Press Ctrl+C";
  }
  setTimeout(() => { btn.textContent = "Copy"; }, 1500);
}
$("spl-copy").addEventListener("click", () => copyQuery($("spl-copy"), $("spl-query"), S.buildQuery(splCfg)));
$("uri-copy").addEventListener("click", () => copyQuery($("uri-copy"), $("uri-query"), S.buildUriQuery(splCfg)));
$("perf-copy").addEventListener("click", () => copyQuery($("perf-copy"), $("perf-query"), S.buildPerfQuery(splCfg)));

renderSplunkFields();

/* ---------- Splunk Setup tab: connection + Run in Splunk ---------- */
const CONN_KEY = "oaozline.conn"; // password is never saved
const MODE_INFO = {
  web: {
    port: "8000",
    placeholder: "https://splunk.example.com:8000",
  },
  rest: {
    port: "8089",
    placeholder: "https://splunk.example.com:8089",
  },
};
let conn = loadConn();

function loadConn() {
  const d = { mode: "web", url: "", username: "", count: "100", acceptSelfSigned: true };
  try {
    const saved = JSON.parse(localStorage.getItem(CONN_KEY) || "null");
    if (saved && typeof saved === "object") {
      delete saved.password;
      delete saved.insecure; // old "Skip certificate check" setting; replaced by acceptSelfSigned (default on)
      Object.assign(d, saved);
    }
  } catch (e) { /* bad JSON or storage blocked */ }
  if (!MODE_INFO[d.mode]) d.mode = "web";
  return d;
}

function saveConn() {
  const { mode, url, username, count, acceptSelfSigned } = conn;
  try { localStorage.setItem(CONN_KEY, JSON.stringify({ mode, url, username, count, acceptSelfSigned })); } catch (e) { /* storage blocked */ }
}

function renderConn() {
  document.querySelectorAll('input[name="spl-mode"]').forEach((r) => { r.checked = r.value === conn.mode; });
  $("conn-url").value = conn.url;
  $("conn-url").placeholder = MODE_INFO[conn.mode].placeholder;
  $("conn-user").value = conn.username;
  $("conn-count").value = conn.count;
  $("conn-selfsigned").checked = conn.acceptSelfSigned !== false;
}

document.querySelectorAll('input[name="spl-mode"]').forEach((r) => {
  r.addEventListener("change", () => {
    const from = MODE_INFO[conn.mode].port;
    conn.mode = r.value;
    // Switching mode swaps the default port in the URL (8000 <-> 8089).
    const u = S.checkUrl(conn.url);
    if (u && u.port === from) {
      u.port = MODE_INFO[conn.mode].port;
      conn.url = u.origin + u.pathname.replace(/\/$/, "");
    }
    saveConn();
    renderConn();
    hideRunMessage();
  });
});
$("conn-url").addEventListener("input", (e) => { conn.url = e.target.value.trim(); saveConn(); });
$("conn-user").addEventListener("input", (e) => { conn.username = e.target.value; saveConn(); });
$("conn-count").addEventListener("change", (e) => { conn.count = e.target.value; saveConn(); });
$("conn-selfsigned").addEventListener("change", (e) => { conn.acceptSelfSigned = e.target.checked; saveConn(); });

function showRunMessage(text, kind) {
  const p = $("run-msg");
  p.textContent = text;
  p.className = "run-msg" + (kind ? " " + kind : "");
  p.hidden = false;
}
function hideRunMessage() { $("run-msg").hidden = true; }

// Checks before running. The settings live on the Splunk Setup tab and the Run
// button on API Trace, so the message says where to go instead of moving focus.
function setupProblem() {
  if (!S.activeSources(splCfg).length) return "Select at least one country in Splunk Setup first.";
  const range = S.rangeProblem(splCfg);
  if (range) return range + " (Time range in Splunk Search)";
  if (!S.checkUrl(conn.url)) return "Enter the Splunk URL in Splunk Setup, e.g. " + MODE_INFO[conn.mode].placeholder;
  if (!conn.username) return "Enter your Splunk username in Splunk Setup.";
  if (!$("conn-pass").value) return "Enter your Splunk password in Splunk Setup.";
  return "";
}

async function runInSplunk() {
  const query = S.buildQuery(splCfg);
  const problem = setupProblem();
  if (problem) return showRunMessage(problem, "bad");
  const password = $("conn-pass").value;

  const uriQuery = splCfg.uriEnabled !== false ? S.buildUriQuery(splCfg) : "";
  const perfQuery = splCfg.perfEnabled !== false ? S.buildPerfQuery(splCfg) : "";

  const btn = $("spl-run");
  btn.disabled = true;
  const nSearches = 1 + (uriQuery ? 1 : 0) + (perfQuery ? 1 : 0);
  showRunMessage(nSearches > 1 ? "Running " + nSearches + " searches in Splunk…" : "Running in Splunk…");
  const started = performance.now();

  async function search(q) {
    let r;
    try {
      r = await fetch("/api/splunk/search", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mode: conn.mode, url: conn.url, username: conn.username, password,
          query: q, count: Number(conn.count), insecure: conn.acceptSelfSigned !== false,
        }),
      });
    } catch (e) {
      throw new Error("Cannot reach the OAOZline server. Is server.py still running?");
    }
    let j;
    try { j = await r.json(); } catch (e) { j = { ok: false, error: "The OAOZline server sent an unreadable reply (HTTP " + r.status + ")." }; }
    if (!j.ok) throw new Error(j.error || "Search failed (HTTP " + r.status + ").");
    return j;
  }

  try {
    const [main, uris, perf] = await Promise.allSettled([
      search(query),
      uriQuery ? search(uriQuery) : Promise.resolve(null),
      perfQuery ? search(perfQuery) : Promise.resolve(null),
    ]);
    if (main.status === "rejected") throw main.reason;
    const j = main.value;
    const secs = ((performance.now() - started) / 1000).toFixed(1);
    lastUri = !uriQuery ? null
      : uris.status === "fulfilled" ? { data: uris.value } : { error: uris.reason.message };
    lastPerf = !perfQuery ? null
      : perf.status === "fulfilled" ? { data: perf.value } : { error: perf.reason.message };
    renderResults(j, secs);

    let msg = "Done: " + j.count + " event" + (j.count === 1 ? "" : "s");
    if (lastUri && lastUri.data) msg += ", " + lastUri.data.count + " URI" + (lastUri.data.count === 1 ? "" : "s");
    if (lastPerf && lastPerf.data) msg += ", " + lastPerf.data.count + " timing" + (lastPerf.data.count === 1 ? "" : "s");
    msg += " in " + secs + " s.";
    const said = [].concat(j.messages || [], (lastUri && lastUri.data && lastUri.data.messages) || [],
      (lastPerf && lastPerf.data && lastPerf.data.messages) || []);
    if (said.length) msg += " Splunk says: " + said.join("; ");
    const failed = [];
    if (lastUri && lastUri.error) failed.push(" The URI list search failed: " + lastUri.error);
    if (lastPerf && lastPerf.error) failed.push(" The performance search failed: " + lastPerf.error);
    showRunMessage(msg + failed.join(""), failed.length ? "bad" : "ok");
  } catch (e) {
    showRunMessage(e.message, "bad");
  } finally {
    btn.disabled = false;
  }
}

const PREFERRED_COLS = ["Sequence", "_time", "Country", "Level", "SessionId", "SpanId", "host", "source", "sourcetype", "Message", "_raw"];
const MAX_COLS = 10;

function pickColumns(fields) {
  const cols = PREFERRED_COLS.filter((f) => fields.includes(f));
  for (const f of fields) {
    if (cols.length >= MAX_COLS) break;
    if (!cols.includes(f) && f[0] !== "_") cols.push(f);
  }
  // Keep Message and _raw last: they are the widest columns.
  for (const wide of ["Message", "_raw"]) {
    const i = cols.indexOf(wide);
    if (i !== -1) cols.push(cols.splice(i, 1)[0]);
  }
  return cols;
}

let lastResults = null; // kept so the table can be re-masked when rules change
let lastUri = null;     // URI list search: { data } or { error }, or null when not run
let lastPerf = null;    // performance search: { data } or { error }, or null when not run

// The URI column of the URI list results: "URI" if present, else the first non-internal field.
function uriItems(data) {
  const fields = data.fields || [];
  const f = fields.includes("URI") ? "URI" : fields.find((x) => x[0] !== "_");
  if (!f) return [];
  return (data.results || []).map((row) => {
    const v = Array.isArray(row[f]) ? row[f][0] : row[f];
    const t = Array.isArray(row._time) ? row._time[0] : row._time;
    return { uri: v, time: t ? Date.parse(t) : NaN, timeText: t || "" };
  });
}

function openCall(i) {
  const d = $("api-call-" + i);
  if (!d) return;
  d.open = true;
  d.scrollIntoView({ behavior: "smooth", block: "start" });
  d.classList.add("flash");
  setTimeout(() => d.classList.remove("flash"), 1500);
}

function fmtEpoch(n) {
  const ms = T.epochMs(n);
  if (ms == null) return n == null ? "" : String(n);
  const d = new Date(ms);
  const p = (x, w) => String(x).padStart(w || 2, "0");
  return d.getFullYear() + "-" + p(d.getMonth() + 1) + "-" + p(d.getDate()) + " " +
    p(d.getHours()) + ":" + p(d.getMinutes()) + ":" + p(d.getSeconds()) + "." + p(d.getMilliseconds(), 3);
}
const fmtMs = (n) => (n == null ? "" : (Math.round(n * 10) / 10).toLocaleString());

function renderPerf(show) {
  const box = $("perf-box");
  const body = $("perf-body");
  body.textContent = "";
  if (!lastPerf) { box.hidden = true; return; }
  box.hidden = false;
  const note = (text, cls) => {
    const tr = el("tr");
    const td = el("td", cls || null, text);
    td.colSpan = 6;
    tr.appendChild(td);
    body.appendChild(tr);
  };
  if (lastPerf.error) {
    $("perf-info").textContent = "";
    return note("The performance search failed: " + lastPerf.error, "uri-missing");
  }
  const rows = T.perfRows(lastPerf.data.results, lastPerf.data.fields);
  const st = T.perfStats(rows);
  $("perf-info").textContent = !rows.length ? "" : st.count + " timing" + (st.count === 1 ? "" : "s") +
    (st.timed ? " · total " + fmtMs(st.total) + " ms · avg " + fmtMs(st.avg) + " ms · max " + fmtMs(st.max) +
      " ms (" + (show(rows[st.slowest].endpoint) || "no endpoint") + ")" : "");
  if (!rows.length) return note("No timings found. Check the performance search terms and the pipeline.");
  rows.forEach((r, i) => {
    const tr = el("tr", i === st.slowest ? "perf-slowest" : null);
    tr.appendChild(el("td", null, String(i + 1)));
    tr.appendChild(el("td", "perf-ep", show(r.endpoint)));
    tr.appendChild(el("td", "time", fmtEpoch(r.start)));
    tr.appendChild(el("td", "time", fmtEpoch(r.end)));
    tr.appendChild(el("td", "num", fmtMs(r.diff)));
    const bar = el("td", "bar-col");
    if (r.diff != null && st.max > 0) {
      const b = el("span", "perf-bar");
      b.style.width = Math.max(2, (r.diff / st.max) * 100) + "%";
      bar.appendChild(b);
    }
    tr.appendChild(bar);
    body.appendChild(tr);
  });
}

function renderUriList(calls, show, mappedIn) {
  const box = $("uri-list-box");
  const body = $("uri-list-body");
  body.textContent = "";
  if (!lastUri) { box.hidden = true; return; }
  box.hidden = false;
  if (lastUri.error) {
    $("uri-list-info").textContent = "";
    const tr = el("tr");
    const td = el("td", "uri-missing", "The URI list search failed: " + lastUri.error);
    td.colSpan = 4;
    tr.appendChild(td);
    body.appendChild(tr);
    return;
  }
  const items = uriItems(lastUri.data);
  const mapped = mappedIn || T.mapUris(items, calls);
  const timeText = new Map(items.map((it) => [it.time + "|" + String(it.uri || "").trim(), it.timeText]));
  const found = mapped.filter((m) => m.call !== -1).length;
  const nInferred = mapped.filter((m) => m.inferred).length;
  $("uri-list-info").textContent = mapped.length + " URI" + (mapped.length === 1 ? "" : "s") + " · " +
    found + " matched" + (nInferred ? " (" + nInferred + " inferred)" : "") + " · " +
    (mapped.length - found) + " not in the extract";
  if (!mapped.length) {
    const tr = el("tr");
    const td = el("td", null, "No URIs found. Check the URI search terms and the pipeline.");
    td.colSpan = 4;
    tr.appendChild(td);
    body.appendChild(tr);
    return;
  }
  mapped.forEach((m, i) => {
    const tr = el("tr");
    tr.appendChild(el("td", null, String(i + 1)));
    tr.appendChild(el("td", null, timeText.get(m.time + "|" + m.uri) || ""));
    tr.appendChild(el("td", null, show(m.uri)));
    const cell = el("td");
    if (m.call === -1) {
      cell.appendChild(el("span", "uri-missing", "not in the extract"));
    } else {
      const c = calls[m.call];
      const a = el("button", "uri-link", "#" + (m.call + 1) + " " + (c.method || "") + " · " + (c.status || "no status"));
      a.type = "button";
      a.addEventListener("click", () => openCall(m.call));
      cell.appendChild(a);
      if (m.inferred) {
        // The log starts or ends mid-call, so the call has no URI line of its own.
        c.inferredUri = m.uri;
        cell.appendChild(el("div", "hint", {
          request: "inferred: Request body before the first request begin",
          response: "inferred: Response after the last response end",
          "request+response": "inferred: Request body before the first request begin + a later Response with no URI",
        }[m.inferred] || "inferred"));
      }
    }
    tr.appendChild(cell);
    body.appendChild(tr);
  });
}

function renderResults(data, secs) {
  lastResults = { data, secs };
  const masking = $("results-mask").checked;
  const show = (text) => (masking ? M.applyRules(text, maskRules, SALT) : text);
  const cols = pickColumns(data.fields || []);
  const head = $("results-head");
  const body = $("results-body");
  head.textContent = "";
  body.textContent = "";

  const tr = document.createElement("tr");
  for (const c of cols) {
    const th = document.createElement("th");
    th.textContent = c;
    tr.appendChild(th);
  }
  head.appendChild(tr);

  for (const row of data.results || []) {
    const r = document.createElement("tr");
    for (const c of cols) {
      const td = document.createElement("td");
      const v = row[c];
      td.textContent = show(Array.isArray(v) ? v.join("\n") : v == null ? "" : String(v));
      if (c === "_raw" || c === "Message") td.className = "raw";
      else if (c === "_time") td.className = "time";
      else if (c === "Level") td.className = "lvl lvl-" + String(T.normLevel(v) || "").toLowerCase();
      r.appendChild(td);
    }
    body.appendChild(r);
  }
  if (!(data.results || []).length) {
    const r = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = Math.max(cols.length, 1);
    td.textContent = "No events matched.";
    r.appendChild(td);
    body.appendChild(r);
  }

  $("results-info").textContent = data.count + " event" + (data.count === 1 ? "" : "s") + " · " + secs + " s";
  $("results-card").hidden = false;
  renderAnalysis(data, show);
}

/* ---------- API Trace > API Analysis ---------- */
const T = window.OAOZTrace;

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
}

// One side (request or response) of a call: headers and formatted body.
const maskAlways = (text) => M.applyRules(text, maskRules, SALT);

function apiSide(title, part, show) {
  const box = el("div");
  box.appendChild(el("h3", null, title));
  box.appendChild(el("div", "lbl", "Headers"));
  box.appendChild(el("pre", null, show(part.headers) || "—"));
  // Bodies are always masked with the Data Masking rules, whatever the Results checkbox says.
  const f = T.formatBody(part.body, maskAlways);
  const head = el("div", "lbl body-head");
  head.appendChild(el("span", null, maskRules.some((r) => r.enabled !== false && String(r.pattern || "").trim())
    ? "Body · masked" : "Body"));
  const pre = el("pre", null, f.text || "—");
  if (f.text) {
    const copy = el("button", "ghost small", "Copy");
    copy.type = "button";
    copy.title = "Copy the body as shown (masked)";
    copy.setAttribute("aria-label", "Copy " + title.split(" ")[0].toLowerCase() + " body");
    copy.addEventListener("click", () => copyQuery(copy, pre, f.text)); // copies the masked text shown
    head.appendChild(copy);
  }
  box.appendChild(head);
  box.appendChild(pre);
  if (f.note) box.appendChild(el("p", "note", f.note));
  return box;
}

// "2026-03-10T10:00:01.123+08:00" -> "10:00:01.123"; anything else as is.
function shortTime(t) {
  const m = /T(\d{2}:\d{2}:\d{2}(?:\.\d+)?)/.exec(String(t || ""));
  return m ? m[1] : String(t || "");
}
const baseName = (p) => String(p || "").split("/").pop();

// Reference columns for one call (the call itself is rebuilt from Message only).
function refPanel(c, show) {
  const r = c.ref;
  const box = el("dl", "api-ref");
  const add = (label, value, title) => {
    if (!value) return;
    box.appendChild(el("dt", null, label));
    const dd = el("dd", null, value);
    if (title) dd.title = title;
    box.appendChild(dd);
  };
  add("Country", r.countries.join(", "));
  add("Session Id", show(r.sessionIds.join(", ")));
  add("Span Id", show(r.spanIds.join(", ")));
  add("Sequence", r.seqFirst == null ? "" : r.seqFirst === r.seqLast ? "#" + r.seqFirst : "#" + r.seqFirst + " – #" + r.seqLast);
  add("Time", !r.timeFirst ? "" : r.timeFirst === r.timeLast ? r.timeFirst : r.timeFirst + " → " + shortTime(r.timeLast));
  add("Host", show(r.hosts.join(", ")));
  add("Source file", show(r.sources.map(baseName).join(", ")), show(r.sources.join("\n")));
  return box;
}

const WHERE_TEXT = { inside: "inside the call", before: "before the call", after: "after the call" };
const MATCH_TEXT = { span: "same span", session: "same session", country: "same country" };
const issueHow = (x) => [MATCH_TEXT[x.match], WHERE_TEXT[x.where]].filter(Boolean).join(", ");
const issueSeq = (x) => (x.seq != null ? "#" + x.seq : "");

// The ERROR / WARN lines tied to one call, folded (closed) by default.
// Log lines may carry data, so they are always masked.
function issuePanel(issues) {
  const box = el("details", "api-issues");
  box.appendChild(el("summary", null, "Errors and warnings (" + issues.length + ")"));
  for (const x of issues) {
    const row = el("div", "issue-row");
    row.appendChild(el("span", "pill lvl-" + x.level.toLowerCase(), x.level));
    row.appendChild(el("span", "issue-meta", [issueSeq(x), shortTime(x.timeText), issueHow(x)].filter(Boolean).join(" · ")));
    row.appendChild(el("pre", null, maskAlways(x.text)));
    box.appendChild(row);
  }
  return box;
}

// Errors and warnings card: hidden by default each time the page opens.
function setIssuesOpen(open) {
  $("issue-wrap").hidden = !open;
  $("issue-card").classList.toggle("collapsed", !open);
  const btn = $("issue-toggle");
  btn.setAttribute("aria-expanded", String(open));
  btn.querySelector("span").textContent = open ? "Hide" : "Show";
}
$("issue-toggle").addEventListener("click", () => setIssuesOpen($("issue-wrap").hidden));

// ERROR / WARN lines not linked to any API call (linked ones show inside their call).
function renderIssues(issues) {
  const box = $("issue-card");
  const body = $("issue-body");
  body.textContent = "";
  const loose = issues.filter((x) => x.call === -1);
  box.hidden = !loose.length;
  if (!loose.length) return;
  const e = loose.filter((x) => x.level !== "WARN").length, w = loose.length - e;
  $("issue-info").textContent = loose.length + " line" + (loose.length === 1 ? "" : "s") + " · " +
    [e ? e + " ERROR" : "", w ? w + " WARN" : ""].filter(Boolean).join(" · ");
  loose.forEach((x, i) => {
    const tr = el("tr");
    tr.appendChild(el("td", null, String(i + 1)));
    tr.appendChild(el("td", "lvl lvl-" + x.level.toLowerCase(), x.level));
    tr.appendChild(el("td", null, issueSeq(x)));
    tr.appendChild(el("td", "time", x.timeText));
    tr.appendChild(el("td", null, x.country));
    tr.appendChild(el("td", "raw", maskAlways(x.text)));
    tr.appendChild(el("td", "uri-missing", x.sessionId ? "no call in this session" : "no call found"));
    body.appendChild(tr);
  });
}

// One row per Session Id (or Country when no id): calls, OK/other, spans, time range, hosts.
function renderSessions(calls, show) {
  const box = $("session-box");
  const body = $("session-body");
  body.textContent = "";
  const groups = new Map();
  for (const c of calls) {
    const id = c.ref.sessionIds[0] || c.traceId || "";
    const key = id || "(no id) " + c.ref.countries.join("/");
    if (!groups.has(key)) groups.set(key, { id, countries: [], calls: 0, ok: 0, spans: new Set(), issues: 0, first: "", last: "", hosts: [] });
    const g = groups.get(key);
    g.calls++;
    if (T.statusClass(c.status) === "2xx") g.ok++;
    c.ref.countries.forEach((x) => { if (!g.countries.includes(x)) g.countries.push(x); });
    c.ref.spanIds.forEach((x) => g.spans.add(x));
    g.issues += c.issues.length;
    c.ref.hosts.forEach((x) => { if (!g.hosts.includes(x)) g.hosts.push(x); });
    if (c.ref.timeFirst && (!g.first || c.ref.timeFirst < g.first)) g.first = c.ref.timeFirst;
    if (c.ref.timeLast && (!g.last || c.ref.timeLast > g.last)) g.last = c.ref.timeLast;
  }
  box.hidden = !calls.length;
  $("session-info").textContent = groups.size + " session" + (groups.size === 1 ? "" : "s");
  for (const g of groups.values()) {
    const tr = el("tr");
    tr.appendChild(el("td", "mono", show(g.id) || "(no id)"));
    tr.appendChild(el("td", null, g.countries.join(", ")));
    tr.appendChild(el("td", "num", String(g.calls)));
    tr.appendChild(el("td", "num", String(g.ok)));
    tr.appendChild(el("td", "num", String(g.calls - g.ok)));
    tr.appendChild(el("td", "num", String(g.spans.size)));
    tr.appendChild(el("td", "num" + (g.issues ? " lvl-error" : ""), String(g.issues)));
    tr.appendChild(el("td", "time", g.first));
    tr.appendChild(el("td", "time", g.last));
    tr.appendChild(el("td", null, show(g.hosts.join(", "))));
    body.appendChild(tr);
  }
}

function renderAnalysis(data, show) {
  const list = $("api-calls");
  list.textContent = "";
  const r = T.parseEvents(data.results || []);
  // Map the URI List first: a Response at the end of the extract may join the first URI's call.
  let mapped = null;
  if (lastUri && !lastUri.error) {
    const j = T.joinCalls(r.calls, T.mapUris(uriItems(lastUri.data), r.calls), r.issues);
    r.calls = j.calls;
    mapped = j.mapped;
  }
  $("api-empty").hidden = r.calls.length > 0;
  if (!r.calls.length) {
    $("api-empty").textContent = "No API calls (RequestLogging request/response lines) found in " +
      (data.results || []).length + " event" + ((data.results || []).length === 1 ? "" : "s") + ".";
  }
  $("api-expand").hidden = $("api-collapse").hidden = r.calls.length < 2;
  const ok = r.calls.filter((c) => T.statusClass(c.status) === "2xx").length;
  $("api-info").textContent = r.calls.length
    ? r.calls.length + " call" + (r.calls.length === 1 ? "" : "s") + " · " + ok + " OK · " + (r.calls.length - ok) + " other"
    : "";
  const nErr = r.issues.filter((x) => x.level !== "WARN").length;
  const nWarn = r.issues.length - nErr;
  if (r.issues.length) {
    $("api-info").textContent += (r.calls.length ? " · " : "") + nErr + " error" + (nErr === 1 ? "" : "s") +
      " · " + nWarn + " warning" + (nWarn === 1 ? "" : "s");
  }
  renderSessions(r.calls, show);
  renderIssues(r.issues);
  renderPerf(show);
  renderUriList(r.calls, show, mapped);
  // A call with no URI of its own that the URI List could not place is named after the
  // first (oldest) URI of the URI List instead of "(no URI logged)".
  const firstUri = mapped && mapped.length ? mapped[0].uri : "";

  r.calls.forEach((c, i) => {
    const d = el("details", "api-call");
    d.id = "api-call-" + i;
    if (r.calls.length === 1) d.open = true;
    const s = el("summary");
    s.appendChild(el("span", "api-num", "#" + (i + 1)));
    s.appendChild(el("span", "pill method", c.method || "?"));
    const guessUri = !c.uri && !c.inferredUri ? firstUri : "";
    s.appendChild(el("span", "api-uri", show(c.uri) || show(c.inferredUri || guessUri) || "(no URI logged)"));
    if (guessUri) {
      const tag = el("span", "pill incomplete", "First URI (guess)");
      tag.title = "No URI logged and this call could not be matched: the first URI of the URI List is shown";
      s.appendChild(tag);
    }
    if (!c.uri && c.inferredUri) {
      const tag = el("span", "pill incomplete", "URI from URI List");
      tag.title = c.joined
        ? "Not in the extract: the Request body is at the start of the log and the Response at the end, so this URI is taken from the URI List"
        : "Not in the extract: the log starts or ends mid-call, so this URI is taken from the URI List";
      s.appendChild(tag);
    }
    const sc = T.statusClass(c.status);
    s.appendChild(el("span", "pill " + (sc ? "s" + sc : "incomplete"), c.status || (c.complete.response || String(c.response.body || "").trim() ? "no status" : "no response")));
    if (c.issues.length) {
      const e = c.issues.filter((x) => x.level !== "WARN").length, w = c.issues.length - e;
      const badge = el("span", "pill " + (e ? "lvl-error" : "lvl-warn"),
        [e ? e + " ERROR" : "", w ? w + " WARN" : ""].filter(Boolean).join(" · "));
      badge.title = "Error / warning lines tied to this call";
      s.appendChild(badge);
    }
    // 0 ms usually means Splunk's _time has no milliseconds, so leave it out.
    const meta = [c.ref.countries.join("/"), c.startTs || shortTime(c.ref.timeFirst),
      c.durationMs ? c.durationMs + " ms" : ""].filter(Boolean).join(" · ");
    s.appendChild(el("span", "api-meta", show(meta)));
    d.appendChild(s);
    d.appendChild(refPanel(c, show));

    // A partial call (the extract starts or ends mid-call) shows only the side it has.
    const has = (v) => !!String(v || "").trim();
    const hasReq = has(c.method) || has(c.request.headers) || has(c.request.body);
    const hasResp = has(c.status) || has(c.statusText) || has(c.response.headers) || has(c.response.body);
    const showReq = hasReq || c.begun || !hasResp;
    const showResp = hasResp || c.complete.response || !hasReq;
    const body = el("div", "api-body" + (showReq && showResp ? "" : " single"));
    if (showReq) body.appendChild(apiSide("Request", c.request, show));
    if (showResp) body.appendChild(apiSide("Response" + (c.statusText ? " · " + c.statusText : ""), c.response, show));
    d.appendChild(body);

    const lines = el("details", "api-lines");
    lines.appendChild(el("summary", null, "Log lines (" + c.lines.length + ")" +
      (c.ref.seqFirst != null ? " · Sequence " + c.ref.seqFirst + "–" + c.ref.seqLast : "")));
    // Each line starts with its Sequence (as in Results). The lines contain the bodies too,
    // so they are always masked as well.
    const seqW = String(c.ref.seqLast == null ? "" : c.ref.seqLast).length;
    const text = c.lines.map((l, k) => (c.lineSeq[k] != null ? "#" + String(c.lineSeq[k]).padEnd(seqW) + "  " : "") + l).join("\n");
    lines.appendChild(el("pre", null, maskAlways(text)));
    d.appendChild(lines);
    if (c.issues.length) d.appendChild(issuePanel(c.issues));
    list.appendChild(d);
  });
}

// Results: expand / hide the table (remembered in this browser).
const RESULTS_OPEN_KEY = "oaozline.resultsOpen";
function setResultsOpen(open) {
  $("results-wrap").hidden = !open;
  $("results-card").classList.toggle("collapsed", !open);
  const btn = $("results-toggle");
  btn.setAttribute("aria-expanded", String(open));
  btn.querySelector("span").textContent = open ? "Hide" : "Show";
  try { localStorage.setItem(RESULTS_OPEN_KEY, open ? "1" : "0"); } catch (e) { /* storage blocked */ }
}
$("results-toggle").addEventListener("click", () => setResultsOpen($("results-wrap").hidden));
let resultsOpen = true;
try { resultsOpen = localStorage.getItem(RESULTS_OPEN_KEY) !== "0"; } catch (e) { /* storage blocked */ }
setResultsOpen(resultsOpen);

$("api-expand").addEventListener("click", () => {
  document.querySelectorAll("#api-calls > .api-call").forEach((d) => { d.open = true; });
});
$("api-collapse").addEventListener("click", () => {
  document.querySelectorAll("#api-calls > .api-call").forEach((d) => { d.open = false; });
});
$("spl-run").addEventListener("click", runInSplunk);
renderConn();

/* ---------- API Trace > Data Masking ---------- */
const M = window.OAOZMask;
const MASK_KEY = "oaozline.masking.v1";
// Random per page load: "Hash token" stays consistent while you look at the page,
// but can't be looked up by hashing guesses of short values (PINs, account numbers).
const SALT = Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, "0")).join("");
let maskRules = loadMaskRules();

function loadMaskRules() {
  try {
    const saved = JSON.parse(localStorage.getItem(MASK_KEY) || "null");
    if (Array.isArray(saved)) return saved;
  } catch (e) { /* bad JSON or storage blocked */ }
  return M.clone(M.PRESET_RULES);
}

function saveMaskRules() {
  try { localStorage.setItem(MASK_KEY, JSON.stringify(maskRules)); } catch (e) { /* storage blocked */ }
}

function makeSelect(options, value, label) {
  const sel = document.createElement("select");
  sel.setAttribute("aria-label", label);
  for (const o of options) {
    const opt = document.createElement("option");
    opt.value = o.id;
    opt.textContent = o.label;
    sel.appendChild(opt);
  }
  sel.value = value;
  return sel;
}

const PATTERN_HINT = { json: "e.g. accountNumber", xml: "e.g. AccountNo", text: "exact text to hide" };

function renderMaskRows() {
  const tbody = $("mask-rows");
  tbody.textContent = "";
  maskRules.forEach((rule, i) => {
    const tr = document.createElement("tr");
    tr.className = rule.enabled === false ? "off" : "";

    const on = document.createElement("input");
    on.type = "checkbox";
    on.checked = rule.enabled !== false;
    on.setAttribute("aria-label", "Use rule " + (i + 1));
    on.addEventListener("change", () => {
      rule.enabled = on.checked;
      tr.className = on.checked ? "" : "off";
      onMaskChange();
    });

    const type = makeSelect(M.TYPES, rule.type, "Match by, rule " + (i + 1));
    const pattern = document.createElement("input");
    pattern.type = "text";
    pattern.value = rule.pattern || "";
    pattern.placeholder = PATTERN_HINT[rule.type] || "";
    pattern.spellcheck = false;
    pattern.setAttribute("aria-label", "JSON key, XML tag or text, rule " + (i + 1));
    type.addEventListener("change", () => {
      rule.type = type.value;
      pattern.placeholder = PATTERN_HINT[rule.type] || "";
      onMaskChange();
    });
    pattern.addEventListener("input", () => { rule.pattern = pattern.value; onMaskChange(); });

    const mode = makeSelect(M.MODES, rule.mode, "Masking mode, rule " + (i + 1));
    // "Replace with text": the text to put in place of the value.
    const repl = document.createElement("input");
    repl.type = "text";
    repl.className = "repl-input";
    repl.value = rule.replacement || "";
    repl.placeholder = "[MASKED]";
    repl.spellcheck = false;
    repl.setAttribute("aria-label", "Replacement text, rule " + (i + 1));
    repl.hidden = rule.mode !== "replace";
    repl.addEventListener("input", () => { rule.replacement = repl.value; onMaskChange(); });
    mode.addEventListener("change", () => {
      rule.mode = mode.value;
      repl.hidden = rule.mode !== "replace";
      if (!repl.hidden) repl.focus();
      onMaskChange();
    });
    const modeCell = document.createElement("div");
    modeCell.className = "mode-cell";
    modeCell.append(mode, repl);

    const del = document.createElement("button");
    del.type = "button";
    del.className = "icon-btn";
    del.title = "Remove rule";
    del.setAttribute("aria-label", "Remove rule " + (i + 1));
    del.innerHTML = TRASH_SVG;
    del.addEventListener("click", () => {
      maskRules.splice(i, 1);
      renderMaskRows();
      onMaskChange();
    });

    for (const el of [on, type, pattern, modeCell, del]) {
      const td = document.createElement("td");
      td.appendChild(el);
      tr.appendChild(td);
    }
    tbody.appendChild(tr);
  });
  updateMaskSummary();
}

function updateMaskSummary() {
  const n = maskRules.length;
  const nOn = maskRules.filter((r) => r.enabled !== false).length;
  $("mask-all").checked = n > 0 && nOn === n;
  $("mask-all").indeterminate = nOn > 0 && nOn < n;
  $("mask-summary").textContent = nOn + " of " + n + " rule" + (n === 1 ? "" : "s") + " in use";
}

function renderModeRows() {
  const tbody = $("mode-rows");
  tbody.textContent = "";
  for (const m of M.MODES) {
    const tr = document.createElement("tr");
    const name = document.createElement("td");
    name.textContent = m.label;
    const ex = document.createElement("td");
    const out = m.id === "replace" ? "your text" : M.maskValue(m.example, m.id, SALT);
    ex.append(m.example);
    const arrow = document.createElement("span");
    arrow.className = "arrow";
    arrow.textContent = "→";
    ex.append(arrow, out === "" ? "(empty)" : out);
    const use = document.createElement("td");
    use.textContent = m.use;
    tr.append(name, ex, use);
    tbody.appendChild(tr);
  }
}

// Made-up sample data covering each rule type.
const MASK_SAMPLE = [
  '{"customerName":"Jane Doe","email":"jane.doe@example.com","accountNumber":"0123456789",',
  ' "cardNumber":"4111111111111111","pin":"1234","amount":150.25,"sessionId":"SESSION-0042"}',
  "",
  '<Request><CustName>Jane Doe</CustName><AccountNo>0123456789</AccountNo><Password>S3cret!</Password></Request>',
  "",
  'INFO payload={\\"accountNo\\":\\"0123456789\\",\\"otp\\":987654}',
].join("\n");

function renderTry() {
  $("mask-out").textContent = M.applyRules($("mask-in").value, maskRules, SALT);
}

function onMaskChange() {
  saveMaskRules();
  updateMaskSummary();
  renderTry();
  if (lastResults) renderResults(lastResults.data, lastResults.secs); // bodies are always masked
}

$("mask-add").addEventListener("click", () => {
  maskRules.push({ enabled: true, type: "json", pattern: "", mode: "fixed" });
  renderMaskRows();
  onMaskChange();
  const inputs = $("mask-rows").querySelectorAll('input[type="text"]');
  inputs[inputs.length - 1].focus();
});
$("mask-all").addEventListener("change", (e) => {
  maskRules.forEach((r) => { r.enabled = e.target.checked; });
  renderMaskRows();
  onMaskChange();
});
$("mask-reset").addEventListener("click", () => {
  if (!confirm("Replace your masking rules with the preset list?")) return;
  maskRules = M.clone(M.PRESET_RULES);
  renderMaskRows();
  onMaskChange();
});
$("mask-in").addEventListener("input", renderTry);
$("results-mask").addEventListener("change", () => {
  if (lastResults) renderResults(lastResults.data, lastResults.secs);
});

$("mask-in").value = MASK_SAMPLE;
renderMaskRows();
renderModeRows();
renderTry();

/* ---------- Server status ---------- */
async function checkHealth() {
  const badge = $("status");
  try {
    const r = await fetch("/api/health");
    const j = await r.json();
    badge.textContent = "server v" + j.version;
    badge.className = "badge ok";
  } catch (e) {
    badge.textContent = "server offline";
    badge.className = "badge bad";
  }
}

checkHealth();
