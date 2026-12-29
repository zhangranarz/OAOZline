"use strict";

const byId = (id) => document.getElementById(id);
const S = window.OAOZSplunk;

/* ---------- Application Trace: a copy of API Trace ----------
 * The API Trace panel and its Splunk Sources card are copied at load; every id in the copy
 * gets the prefix "app-", so the same trace code runs on it with its own settings.
 */
function buildAppTrace() {
  const P = "app-";
  const ATTRS = ["id", "for", "aria-controls", "aria-labelledby", "aria-describedby"];
  const fix = (root) => {
    for (const node of [root, ...root.querySelectorAll("*")]) {
      for (const a of ATTRS) {
        const v = node.getAttribute(a);
        if (v) node.setAttribute(a, v.split(/\s+/).map((x) => P + x).join(" "));
      }
    }
  };
  const panel = byId("panel-trace").cloneNode(true);
  fix(panel);
  // Radio groups go by name: the copy needs its own, or it would share API Trace's.
  panel.querySelectorAll('input[type="radio"][name]').forEach((r) => { r.name = P + r.name; });
  const sub = panel.querySelector('[data-group="trace"]');
  sub.dataset.group = "apptrace";
  sub.setAttribute("aria-label", "Application Trace");
  byId("panel-trace").after(panel);

  buildSessionSearch(panel);
  // Data Masking lives on Setup and its rules are shared; a hidden copy of its panel keeps the
  // trace code (which binds every control by id) working here.
  const masking = byId("panel-masking").cloneNode(true);
  fix(masking);
  masking.hidden = true;
  masking.removeAttribute("role");
  panel.appendChild(masking);
  sub.querySelector('[data-tab="analysis"] span').textContent = "Application Analysis";

  const tab = byId("tab-trace").cloneNode(true);
  tab.id = "tab-apptrace";
  tab.dataset.tab = "apptrace";
  tab.setAttribute("aria-controls", panel.id);
  tab.querySelector("span").textContent = "Application Trace";
  // Layers icon: the application's log layers (API Trace keeps its pulse line).
  tab.querySelector("svg").innerHTML =
    '<polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/>';
  byId("tab-trace").after(tab);
  panel.setAttribute("aria-labelledby", tab.id);

  const card = byId("src-rows").closest(".card");
  const copy = card.cloneNode(true);
  fix(copy);
  // Application Trace uses the main Splunk Sources card; its copy stays in the page, hidden.
  copy.hidden = true;
  card.after(copy);
}

// Application Trace > Splunk Search: a Session Id search replaces the log extract search.
// The old card stays in the page, hidden; its Time range and Index fields move to the new card.
function buildSessionSearch(panel) {
  const search = panel.querySelector("#app-panel-search");
  const old = search.querySelector(".card");
  old.hidden = true;
  // The old card's Query Setup Hide/Show ids go to the new card's box (same code, own setting).
  old.querySelector("#app-more-toggle").id = "app-more-toggle-old";
  old.querySelector("#app-more-fields").id = "app-more-fields-old";
  const card = document.createElement("div");
  card.className = "card";
  card.innerHTML =
    '<h2>Session Search</h2>' +
    '<div>' +
    '  <label id="app-sess-terms-label">Search Terms</label>' +
    '  <ul id="app-sess-term-rows" class="term-list" aria-labelledby="app-sess-terms-label"></ul>' +
    '  <button id="app-sess-term-add" class="ghost" type="button">+ Add term</button>' +
    '</div>' +
    '<div class="sess-time"></div>' +
    '<div class="run-row">' +
    '  <button id="app-sess-run" class="primary" type="button">' +
    '    <svg class="icon" viewBox="0 0 24 24" aria-hidden="true" style="fill:none;stroke:currentColor;stroke-width:2.5"><circle cx="11" cy="11" r="7"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>' +
    '    <span>Run in Splunk</span>' +
    '  </button>' +
    '</div>' +
    '<p id="app-sess-msg" class="run-msg" role="status" hidden></p>' +
    '<div class="uri-box spaced more-box">' +
    '<div class="box-head">' +
    '  <strong>Query Setup</strong>' +
    '  <button id="app-more-toggle" class="ghost toggle small" type="button" aria-expanded="false" aria-controls="app-more-fields">' +
    '    <svg class="icon chevron" viewBox="0 0 24 24" aria-hidden="true"><polyline points="6 9 12 15 18 9"/></svg>' +
    '    <span>Show</span>' +
    '  </button>' +
    '</div>' +
    '<div id="app-more-fields" class="uri-fields" hidden>' +
    '<div class="uri-box spaced">' +
    '  <strong>API list</strong> <span class="hint">(second search: the API calls of the Session Ids found)</span>' +
    '  <label id="app-api-terms-label" class="spaced">API search terms <span class="hint">(each is added in "quotes", all must match; "a OR b" in one box = either)</span></label>' +
    '  <ul id="app-api-term-rows" class="term-list" aria-labelledby="app-api-terms-label"></ul>' +
    '  <button id="app-api-term-add" class="ghost" type="button">+ Add term</button>' +
    '  <label id="app-mk-label" class="spaced">API markers <span class="hint">(a line with any of these terms is an API call; each rex takes the API, the first that matches wins; blank rex = built from the term)</span></label>' +
    '  <div class="table-wrap"><table class="results-table mk-table" aria-labelledby="app-mk-label">' +
    '    <thead><tr><th>Search term</th><th>rex <span class="hint">(as written in SPL)</span></th><th></th></tr></thead>' +
    '    <tbody id="app-mk-rows"></tbody>' +
    '  </table></div>' +
    '  <button id="app-mk-add" class="ghost spaced" type="button">+ Add marker</button>' +
    '  <div class="card-head spaced">' +
    '    <label for="app-mk-eval">API eval <span id="app-mk-eval-hint" class="hint"></span></label>' +
    '    <button id="app-mk-eval-auto" class="ghost" type="button" title="Build it from the markers again">Rebuild</button>' +
    '  </div>' +
    '  <input id="app-mk-eval" class="mk-eval" type="text" spellcheck="false">' +
    '  <div class="fields spaced">' +
    '    <div>' +
    '      <label for="app-web-pattern">Web API pattern <span class="hint">(regex on API; {countries} = the selected countries in small letters, e.g. (sg|my))</span></label>' +
    '      <input id="app-web-pattern" type="text" spellcheck="false" placeholder="e.g. ^/bb/api/{countries}/">' +
    '    </div>' +
    '    <div>' +
    '      <label for="app-web-label">Direction when it matches</label>' +
    '      <input id="app-web-label" type="text" spellcheck="false" placeholder="WEB -&gt; BE">' +
    '    </div>' +
    '  </div>' +
    '  <label for="app-be-prefix" class="spaced">Direction otherwise <span class="hint">(text before the service name in capitals, e.g. BE -&gt; CARDSVC; kept as typed)</span></label>' +
    '  <input id="app-be-prefix" type="text" spellcheck="false" placeholder="blank = the service name only">' +
    '</div>' +
    '<div class="uri-box spaced">' +
    '  <strong>Compare API</strong> <span class="hint">(tick API entries in the API List, then Compare API: the messages of their sessions)</span>' +
    '  <div class="fields spaced cmp-sides">' +
    '    <div>' +
    '      <label id="app-cmp-terms-label"><strong>Request</strong> search terms <span class="hint">(each is added in "quotes", all must match)</span></label>' +
    '      <ul id="app-cmp-term-rows" class="term-list" aria-labelledby="app-cmp-terms-label"></ul>' +
    '      <button id="app-cmp-term-add" class="ghost" type="button">+ Add term</button>' +
    '    </div>' +
    '    <div>' +
    '      <label id="app-cmpr-terms-label"><strong>Response</strong> search terms <span class="hint">(each is added in "quotes", all must match)</span></label>' +
    '      <ul id="app-cmpr-term-rows" class="term-list" aria-labelledby="app-cmpr-terms-label"></ul>' +
    '      <button id="app-cmpr-term-add" class="ghost" type="button">+ Add term</button>' +
    '    </div>' +
    '  </div>' +
    '</div>' +
    '<div class="uri-box spaced">' +
    '  <div class="card-head">' +
    '    <label for="app-sess-query">Session Id query</label>' +
    '    <button id="app-sess-copy" class="ghost" type="button">Copy</button>' +
    '  </div>' +
    '  <pre id="app-sess-query" class="query" tabindex="0"></pre>' +
    '  <div class="card-head spaced">' +
    '    <label for="app-apil-query">API list query <span class="hint">(the Session Ids are filled in when it runs)</span></label>' +
    '    <button id="app-apil-copy" class="ghost" type="button">Copy</button>' +
    '  </div>' +
    '  <pre id="app-apil-query" class="query" tabindex="0"></pre>' +
    '  <div class="card-head spaced">' +
    '    <label for="app-cmp-query">Compare Request query <span class="hint">(the Session Ids of the ticked API entries are filled in when it runs)</span></label>' +
    '    <button id="app-cmp-copy" class="ghost" type="button">Copy</button>' +
    '  </div>' +
    '  <pre id="app-cmp-query" class="query" tabindex="0"></pre>' +
    '  <div class="card-head spaced">' +
    '    <label for="app-cmpr-query">Compare Response query <span class="hint">(the Session Ids of the ticked API entries are filled in when it runs)</span></label>' +
    '    <button id="app-cmpr-copy" class="ghost" type="button">Copy</button>' +
    '  </div>' +
    '  <pre id="app-cmpr-query" class="query" tabindex="0"></pre>' +
    '</div>' +
    '</div>' +
    '</div>';
  const time = card.querySelector(".sess-time");
  time.append(old.querySelector("#app-spl-earliest").closest(".fields"), old.querySelector("#app-range-fields"));
  const list = document.createElement("div");
  list.className = "card";
  list.id = "app-sess-card";
  list.hidden = true;
  list.innerHTML =
    '<div class="card-head"><h2>Session Ids</h2><div class="row-actions"><span id="app-sess-info" class="hint"></span>' +
    '<button id="app-sess-toggle" class="ghost toggle" type="button" aria-expanded="false" aria-controls="app-sess-wrap">' +
    '<svg class="icon chevron" viewBox="0 0 24 24" aria-hidden="true"><polyline points="6 9 12 15 18 9"/></svg><span>Show</span></button>' +
    '</div></div>' +
    '<div id="app-sess-wrap" class="table-wrap" hidden><table class="results-table">' +
    '<thead><tr><th>#</th><th>Session Id</th></tr></thead><tbody id="app-sess-body"></tbody>' +
    '</table></div>';
  const apis = document.createElement("div");
  apis.className = "card";
  apis.id = "app-apil-card";
  apis.hidden = true;
  apis.innerHTML =
    '<div class="card-head"><h2>API List</h2><div class="row-actions"><span id="app-apil-info" class="hint"></span>' +
    '<button id="app-apil-copyres" class="ghost" type="button" title="Copy as tab-separated text (pastes into Excel as columns)" hidden>Copy</button>' +
    '<button id="app-cmp-run" class="primary" type="button" disabled hidden title="Tick API entries first">Compare API</button>' +
    '</div></div>' +
    '<div class="table-wrap"><table id="app-apil-table" class="results-table">' +
    '<thead><tr><th class="pick"><input type="checkbox" id="app-apil-all" aria-label="Tick all API entries"></th><th>Sequence</th><th>Time</th><th>Country</th><th>Session Id</th><th>Direction</th><th>API</th></tr></thead>' +
    '<tbody id="app-apil-body"></tbody>' +
    '</table></div>';
  search.prepend(card);
  // Application Analysis: the results of Run in Splunk (Session Ids, API List). The API Trace
  // analysis cards copied with the panel stay in the page, hidden.
  const analysis = panel.querySelector("#app-panel-analysis");
  for (const c of analysis.children) c.hidden = true;
  const empty = document.createElement("div");
  empty.className = "card";
  empty.id = "app-apil-empty";
  empty.innerHTML = '<p class="hint api-empty">Run in Splunk on the Splunk Search tab to see the Session Ids and the API list here.</p>';
  // Two inner tabs: API Result (Session Ids, API List) and Sequence (diagram of the API List).
  const nav = document.createElement("nav");
  nav.className = "subtabs";
  nav.setAttribute("role", "tablist");
  nav.setAttribute("aria-label", "Application Analysis");
  nav.dataset.group = "appanalysis";
  nav.innerHTML =
    '<button class="tab sub" role="tab" id="app-tab-result" data-tab="result" aria-controls="app-panel-result">' +
    '  <svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="4" width="18" height="16" rx="2"/><line x1="3" y1="10" x2="21" y2="10"/><line x1="9" y1="10" x2="9" y2="20"/></svg>' +
    '  <span>API Result</span></button>' +
    '<button class="tab sub" role="tab" id="app-tab-sequence" data-tab="sequence" aria-controls="app-panel-sequence">' +
    '  <svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><line x1="5" y1="3" x2="5" y2="21"/><line x1="19" y1="3" x2="19" y2="21"/><polyline points="5 8 19 8 16 5"/><polyline points="19 15 5 15 8 18"/></svg>' +
    '  <span>Sequence</span></button>' +
    '<button class="tab sub" role="tab" id="app-tab-compare" data-tab="compare" aria-controls="app-panel-compare">' +
    '  <svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="4" width="7" height="16" rx="1"/><rect x="14" y="4" width="7" height="16" rx="1"/><line x1="12" y1="2" x2="12" y2="22"/></svg>' +
    '  <span>Compare</span></button>';
  const result = document.createElement("section");
  result.className = "panel";
  result.id = "app-panel-result";
  result.setAttribute("role", "tabpanel");
  result.setAttribute("aria-labelledby", "app-tab-result");
  result.append(empty, list, apis);
  const seq = document.createElement("section");
  seq.className = "panel";
  seq.id = "app-panel-sequence";
  seq.setAttribute("role", "tabpanel");
  seq.setAttribute("aria-labelledby", "app-tab-sequence");
  seq.hidden = true;
  seq.innerHTML =
    '<div class="card">' +
    '  <div class="card-head">' +
    '    <h2>Sequence diagram</h2>' +
    '    <div class="row-actions">' +
    '      <span id="app-seq-info" class="hint"></span>' +
    '      <button id="app-seq-copy" class="ghost" type="button" hidden>Copy PlantUML</button>' +
    '      <button id="app-seq-download" class="ghost" type="button" hidden>Download .puml</button>' +
    '    </div>' +
    '  </div>' +
    '  <p id="app-seq-empty" class="hint api-empty">Run in Splunk on the Splunk Search tab to build the sequence diagram from the API list.</p>' +
    '  <div id="app-seq-wrap" hidden>' +
    '    <p class="hint">Preview drawn in this page (not sent anywhere). For the PlantUML picture, paste the source below into your PlantUML tool.</p>' +
    '    <div id="app-seq-preview" class="seq-preview"></div>' +
    '    <div class="card-head spaced">' +
    '      <label for="app-seq-uml">PlantUML</label>' +
    '      <button id="app-seq-copy2" class="ghost" type="button">Copy</button>' +
    '    </div>' +
    '    <pre id="app-seq-uml" class="query" tabindex="0"></pre>' +
    '  </div>' +
    '</div>';
  const cmp = document.createElement("section");
  cmp.className = "panel";
  cmp.id = "app-panel-compare";
  cmp.setAttribute("role", "tabpanel");
  cmp.setAttribute("aria-labelledby", "app-tab-compare");
  cmp.hidden = true;
  cmp.innerHTML =
    '<div class="card">' +
    '  <div class="card-head">' +
    '    <h2>Compare API</h2>' +
    '    <div class="row-actions">' +
    '      <span id="app-cmp-info" class="hint"></span>' +
    '      <button id="app-cmp-copyres" class="ghost" type="button" title="Copy as tab-separated text (pastes into Excel as columns)" hidden>Copy</button>' +
    '    </div>' +
    '  </div>' +
    '  <fieldset class="mode">' +
    '    <legend>Compare</legend>' +
    '    <label class="radio"><input type="checkbox" id="app-cmp-side-req"> Request</label>' +
    '    <label class="radio"><input type="checkbox" id="app-cmp-side-resp"> Response</label>' +
    '    <span class="hint">(both: each session\'s Request and Response, paired by Session Id)</span>' +
    '  </fieldset>' +
    '  <p id="app-cmp-msg" class="run-msg" role="status" hidden></p>' +
    '  <p id="app-cmp-empty" class="hint api-empty">Tick API entries in API Result and click Compare API to compare their messages here.</p>' +
    '  <div id="app-cmp-wrap" hidden>' +
    '    <div class="row-actions">' +
    '      <label class="radio hint"><input type="checkbox" id="app-cmp-diff"> Only differences</label>' +
    '      <label class="radio hint"><input type="checkbox" id="app-cmp-mask" checked> Mask with Data Masking rules</label>' +
    '    </div>' +
    '    <div class="table-wrap spaced"><table id="app-cmp-table" class="results-table cmp-table"></table></div>' +
    '    <details class="spaced"><summary>Messages</summary><div id="app-cmp-msgs" class="cmp-msgs"></div></details>' +
    '    <div class="card-head spaced">' +
    '      <label for="app-cmp-used">Query run</label>' +
    '      <button id="app-cmp-copy2" class="ghost" type="button">Copy</button>' +
    '    </div>' +
    '    <pre id="app-cmp-used" class="query" tabindex="0"></pre>' +
    '  </div>' +
    '</div>';
  analysis.prepend(nav, result, seq, cmp);
}
buildAppTrace();

/* ---------- Tabs ----------
 * Each tablist has data-group; its tabs are in display order and the first is
 * the default. A tab shows the panel named in its aria-controls. The address keeps
 * the main tab and, where there is one, its sub-tab: #settings/splunk, #settings/masking, #trace/search,
 * #apptrace/analysis.
 */
const tabGroups = {}; // group -> [tab names]
const tabLists = {};  // group -> tablist element
const current = {};   // group -> selected tab name
document.querySelectorAll("[role=tablist][data-group]").forEach((list) => {
  const names = [...list.querySelectorAll(":scope > [role=tab]")].map((b) => b.dataset.tab);
  tabGroups[list.dataset.group] = names;
  tabLists[list.dataset.group] = list;
  current[list.dataset.group] = names[0];
});
const tabButton = (group, name) => tabLists[group].querySelector(':scope > [role=tab][data-tab="' + name + '"]');

function selectTab(group, name) {
  const names = tabGroups[group];
  if (!names.includes(name)) name = names[0];
  current[group] = name;
  for (const t of names) {
    const on = t === name;
    const btn = tabButton(group, t);
    btn.setAttribute("aria-selected", String(on));
    btn.tabIndex = on ? 0 : -1;
    byId(btn.getAttribute("aria-controls")).hidden = !on;
  }
  if (group === "main") document.body.dataset.tab = name; // lets CSS widen the trace tabs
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
      tabButton(group, next).focus();
    });
  });
});
window.addEventListener("hashchange", readHash);
Object.keys(tabGroups).forEach((g) => selectTab(g, current[g])); // inner tab groups start on their first tab
readHash();

/* ---------- Setup > Splunk tab: connection + Run in Splunk ---------- */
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
  byId("conn-url").value = conn.url;
  byId("conn-url").placeholder = MODE_INFO[conn.mode].placeholder;
  byId("conn-user").value = conn.username;
  byId("conn-count").value = conn.count;
  byId("conn-selfsigned").checked = conn.acceptSelfSigned !== false;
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
    traces.forEach((t) => t.hideRunMessage());
  });
});
byId("conn-url").addEventListener("input", (e) => { conn.url = e.target.value.trim(); saveConn(); });
byId("conn-user").addEventListener("input", (e) => { conn.username = e.target.value; saveConn(); });
byId("conn-count").addEventListener("change", (e) => { conn.count = e.target.value; saveConn(); });
byId("conn-selfsigned").addEventListener("change", (e) => { conn.acceptSelfSigned = e.target.checked; saveConn(); });
renderConn();

// One search through the OAOZline server, with the shared connection. Returns the reply JSON.
async function splunkSearch(query, password) {
  let r;
  try {
    r = await fetch("/api/splunk/search", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        mode: conn.mode, url: conn.url, username: conn.username, password,
        query, count: Number(conn.count), insecure: conn.acceptSelfSigned !== false,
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

/* ---------- Sequence diagram preview ----------
 * Draws T.apiSequence(...) as SVG in the page: participants across the top (and bottom),
 * one numbered arrow per call, a dashed divider per session.
 */
// Split text into lines of at most max characters, breaking after / ? & . - _ = or a space
// where possible (else mid-word). Nothing is cut off.
function wrapText(text, max) {
  const lines = [];
  let rest = String(text);
  while (rest.length > max) {
    let cut = -1;
    for (let k = max; k > Math.floor(max / 3); k--) {
      if ("/?&.-_= ".includes(rest[k - 1])) { cut = k; break; }
    }
    if (cut === -1) cut = max;
    lines.push(rest.slice(0, cut));
    rest = rest.slice(cut);
  }
  lines.push(rest);
  return lines;
}

function sequenceSvg(sq) {
  const NS = "http://www.w3.org/2000/svg";
  const COL = 190, PAD = 16, HEAD = 34, ROW = 30, GAP = 14;
  const n = sq.participants.length;
  const width = PAD * 2 + n * COL + (sq.steps.some((st) => !st.divider && st.from === st.to) ? 300 : 0);
  const LINE = 14, CHAR = 7.2; // label line height and character width (12px monospace)
  const bodyTop = PAD + HEAD + GAP;
  // Each message's label is wrapped to the space between its lifelines; its row grows to fit.
  const idx = (name) => sq.participants.indexOf(name);
  const rows = sq.steps.map((st) => {
    if (st.divider) return { h: ROW };
    const i = idx(st.from), j = idx(st.to);
    const max = i === j ? 40 : Math.max(12, Math.floor((Math.abs(j - i) * COL - 16) / CHAR));
    return { lines: wrapText(st.label, max), h: 0 };
  });
  let num = 0;
  rows.forEach((r, k) => {
    if (!r.lines) return;
    num++;
    r.lines[0] = num + ". " + r.lines[0];
    r.h = Math.max(ROW, r.lines.length * LINE + 16);
  });
  const height = bodyTop + rows.reduce((a, r) => a + r.h, 0) + GAP + HEAD + PAD;
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("width", width);
  svg.setAttribute("height", height);
  svg.setAttribute("viewBox", "0 0 " + width + " " + height);
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", "Sequence diagram of " + sq.steps.filter((x) => !x.divider && !x.response).length + " API calls");
  const add = (tag, attrs, text) => {
    const e = document.createElementNS(NS, tag);
    for (const k in attrs) e.setAttribute(k, attrs[k]);
    if (text != null) e.textContent = text;
    svg.appendChild(e);
    return e;
  };
  const fit = (text, max) => (text.length > max ? text.slice(0, max - 1) + "…" : text);
  const defs = add("defs", {});
  const marker = document.createElementNS(NS, "marker");
  for (const [k, v] of Object.entries({ id: "seq-arrow", viewBox: "0 0 10 10", refX: "10", refY: "5", markerWidth: "8", markerHeight: "8", orient: "auto-start-reverse" })) marker.setAttribute(k, v);
  const tip = document.createElementNS(NS, "path");
  tip.setAttribute("d", "M0 0 L10 5 L0 10 z");
  tip.setAttribute("class", "seq-tip");
  marker.appendChild(tip);
  defs.appendChild(marker);
  const x = (i) => PAD + i * COL + COL / 2;
  const heads = (y) => sq.participants.forEach((p, i) => {
    add("rect", { x: x(i) - COL / 2 + 10, y, width: COL - 20, height: HEAD, rx: 6, class: "seq-box" });
    const t = add("text", { x: x(i), y: y + HEAD / 2 + 5, "text-anchor": "middle", class: "seq-name" }, fit(p, 22));
    if (p.length > 22) t.appendChild(Object.assign(document.createElementNS(NS, "title"), { textContent: p }));
  });
  sq.participants.forEach((p, i) => add("line", { x1: x(i), y1: PAD + HEAD, x2: x(i), y2: height - PAD - HEAD, class: "seq-life" }));
  heads(PAD);
  heads(height - PAD - HEAD);
  let top = bodyTop;
  sq.steps.forEach((st, k) => {
    const row = rows[k];
    const rowTop = top;
    top += row.h;
    const y = rowTop + row.h / 2;
    if (st.divider) {
      add("line", { x1: PAD, y1: y, x2: width - PAD, y2: y, class: "seq-div" });
      const label = fit(st.divider, 60);
      add("rect", { x: width / 2 - label.length * 3.6 - 8, y: y - 10, width: label.length * 7.2 + 16, height: 20, rx: 4, class: "seq-divbox" });
      add("text", { x: width / 2, y: y + 4, "text-anchor": "middle", class: "seq-divtext" }, label);
      return;
    }
    const i = idx(st.from), j = idx(st.to);
    const cls = "seq-msg" + (st.response ? " seq-resp" : "");
    const arrowY = rowTop + row.h - 8;
    // Label lines stacked just above the arrow (or beside a call to itself).
    const label = (lx, anchor, lastY) => {
      const t = add("text", { x: lx, y: lastY - (row.lines.length - 1) * LINE, "text-anchor": anchor, class: "seq-label" });
      row.lines.forEach((ln, n) => {
        const span = document.createElementNS(NS, "tspan");
        span.setAttribute("x", lx);
        if (n) span.setAttribute("dy", LINE);
        span.textContent = ln;
        t.appendChild(span);
      });
      return t;
    };
    if (i === j) {
      add("path", { d: "M" + x(i) + " " + (arrowY - 12) + " h28 v12 h-28", class: cls, "marker-end": "url(#seq-arrow)" });
      label(x(i) + 34, "start", arrowY - 2);
      return;
    }
    add("line", { x1: x(i), y1: arrowY, x2: x(j), y2: arrowY, class: cls, "marker-end": "url(#seq-arrow)" });
    const t = label((x(i) + x(j)) / 2, "middle", arrowY - 6);
    t.appendChild(Object.assign(document.createElementNS(NS, "title"), { textContent: st.from + (st.response ? " --> " : " -> ") + st.to + " : " + st.label + (st.response ? " (response)" : "") }));
  });
  return svg;
}

/* ---------- One trace (API Trace, Application Trace) ----------
 * o.prefix: id prefix of its elements; o.key: localStorage key prefix; o.seed: key prefix
 * to copy settings from the first time (Application Trace starts as a copy of API Trace).
 */
function createTrace(o) {
  const $ = (id) => byId(o.prefix + id);

  /* ---------- Setup > Splunk tab: sources ---------- */
  const SPL_KEY = o.key + ".splunk.v2"; // v2: Country/OAO table (v1 had Label/Source)
  let splCfg = loadSplunkConfig();

  function loadSplunkConfig() {
    try {
      const raw = localStorage.getItem(SPL_KEY) || (o.seed ? localStorage.getItem(o.seed + ".splunk.v2") : null);
      if (raw) {
        const cfg = JSON.parse(raw);
        if (cfg && Array.isArray(cfg.sources)) {
          const merged = Object.assign(S.clone(S.DEFAULT_CONFIG), cfg);
          // Older saves had one free-text "filter"; carry it over as the first term.
          if (!Array.isArray(cfg.terms)) merged.terms = [String(cfg.filter || "")];
          delete merged.filter;
          if (!merged.terms.length) merged.terms = [""];
          // API list: the older built-in "URI ..." term is now the API markers table.
          // Web API pattern: the old default becomes the one that follows the selected countries.
          if (String(merged.webApiPattern || "").trim() === "^/aa/bb/api/") merged.webApiPattern = S.DEFAULT_CONFIG.webApiPattern;
          // URI list: the old "URI" term is now the URI markers table.
          if (Array.isArray(merged.uriTerms)) merged.uriTerms = merged.uriTerms.filter((t) => String(t).trim() !== "URI");
          delete merged.uriPipeline;
          const OLD_API_TERMS = ["URI", "URI OR URL= OR Pattern=", "URI OR URL= OR Pattern= OR requestUri ="];
          if (Array.isArray(merged.apiTerms)) merged.apiTerms = merged.apiTerms.filter((t) => !OLD_API_TERMS.includes(String(t).trim()));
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

  /*
   * Markers editor (URI list, API list): rows of search term + rex, and the "| eval <target>="
   * line under them. ids: id stem of the table body (<ids>-rows), add button (<ids>-add),
   * eval box (<ids>-eval, -eval-hint, -eval-auto). The eval box shows the line built from the
   * markers until edited (splCfg[evalKey]); blank or Rebuild = built again.
   */
  function markerEditor(c) {
    const suffix = "_" + c.target;
    const built = (term) => S.markerRex({ term }, suffix) || "built from the search term";
    const renderEval = () => {
      const own = String(splCfg[c.evalKey] || "").trim();
      const box = $(c.ids + "-eval");
      if (document.activeElement !== box) box.value = own || c.auto(qcfg());
      box.placeholder = c.auto(qcfg());
      $(c.ids + "-eval-hint").textContent = own ? "(edited: used as typed; Rebuild to follow the markers again)" : "(built from the markers; edit to change)";
      $(c.ids + "-eval-auto").hidden = !own;
    };
    const changed = () => { onSplunkChange(); renderEval(); };
    const render = () => {
      if (!Array.isArray(splCfg[c.key])) splCfg[c.key] = S.clone(S.DEFAULT_CONFIG[c.key]);
      const body = $(c.ids + "-rows");
      body.textContent = "";
      splCfg[c.key].forEach((m, i) => {
        const tr = el("tr");
        const term = el("input");
        term.type = "text";
        term.spellcheck = false;
        term.value = m.term || "";
        term.placeholder = "e.g. requestUri =";
        term.setAttribute("aria-label", c.target + " marker " + (i + 1) + " search term");
        const rex = el("input");
        rex.type = "text";
        rex.spellcheck = false;
        rex.value = m.rex || "";
        rex.placeholder = built(m.term);
        rex.setAttribute("aria-label", c.target + " marker " + (i + 1) + " rex");
        term.addEventListener("input", () => { m.term = term.value; rex.placeholder = built(m.term); changed(); });
        rex.addEventListener("input", () => { m.rex = rex.value; changed(); });
        const del = el("button", "icon-btn");
        del.type = "button";
        del.title = "Remove marker";
        del.setAttribute("aria-label", "Remove " + c.target + " marker " + (i + 1));
        del.innerHTML = TRASH_SVG;
        del.addEventListener("click", () => { splCfg[c.key].splice(i, 1); render(); changed(); });
        const td1 = el("td", "mk-term"), td2 = el("td", "mk-rex"), td3 = el("td", "pick");
        td1.appendChild(term);
        td2.appendChild(rex);
        td3.appendChild(del);
        tr.append(td1, td2, td3);
        body.appendChild(tr);
      });
    };
    $(c.ids + "-add").addEventListener("click", () => {
      splCfg[c.key].push({ term: "", rex: "" });
      render();
      changed();
      const inputs = $(c.ids + "-rows").querySelectorAll(".mk-term input");
      inputs[inputs.length - 1].focus();
    });
    $(c.ids + "-eval").addEventListener("input", (e) => {
      const v = e.target.value.trim();
      splCfg[c.evalKey] = v === c.auto(qcfg()) ? "" : v; // typing it back as built = not edited
      changed();
    });
    $(c.ids + "-eval").addEventListener("blur", renderEval);
    $(c.ids + "-eval-auto").addEventListener("click", () => { splCfg[c.evalKey] = ""; changed(); });
    render();
    renderEval();
    listeners.push(renderEval); // e.g. a source change on another tab
  }

  // Editable list of quoted search terms, stored in splCfg[key].
  const TERM_LISTS = {
    terms: { ul: "term-rows", first: "e.g. Session Id or Trace Id", other: "Another term", name: "Search term" },
    sessionIds: { ul: "sid-rows", first: "e.g. 0123456789abcdef0123456789abcdef", other: "Another Session Id", name: "Session Id" },
    uriTerms: { ul: "uri-term-rows", first: "e.g. /api/", other: "Another term", name: "URI search term" },
    perfTerms: { ul: "perf-term-rows", first: "e.g. diffTime in ms::", other: "Another term", name: "Performance search term" },
    sessionTerms: { ul: "sess-term-rows", first: "e.g. an application id", other: "Another term", name: "Session search term" },
    apiTerms: { ul: "api-term-rows", first: "e.g. /api", other: "Another term", name: "API search term" },
    compareTerms: { ul: "cmp-term-rows", first: "e.g. Request body", other: "e.g. an application id", name: "Compare request search term" },
    compareResponseTerms: { ul: "cmpr-term-rows", first: "e.g. Response body", other: "e.g. an application id", name: "Compare response search term" },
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
    $("perf-enabled").checked = splCfg.perfEnabled !== false;
    $("perf-pipeline").value = splCfg.perfPipeline || "";
    renderSourceRows();
    renderTermList("terms");
    renderTermList("sessionIds");
    renderSearchBy();
    renderTermList("uriTerms");
    renderTermList("perfTerms");
    if ($("sess-term-rows")) renderTermList("sessionTerms");
    if ($("api-term-rows")) renderTermList("apiTerms");
    if ($("cmp-term-rows")) renderTermList("compareTerms");
    if ($("cmpr-term-rows")) renderTermList("compareResponseTerms");
    if ($("web-pattern")) $("web-pattern").value = splCfg.webApiPattern || "";
    if ($("web-label")) $("web-label").value = splCfg.webApiLabel || "";
    if ($("be-prefix")) $("be-prefix").value = splCfg.beApiPrefix == null ? "BE -> " : splCfg.beApiPrefix;
    renderQuery();
  }

  // Hide/Show for the URI list and performance boxes (remembered; the checkbox still turns the search off).
  const BOX_OPEN_KEY = o.key + ".boxOpen";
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

  // Query Setup (URI list, performance, queries): one Hide/Show, hidden until opened.
  function showMore() {
    const open = boxOpen.more === true;
    $("more-fields").hidden = !open;
    const btn = $("more-toggle");
    btn.setAttribute("aria-expanded", String(open));
    btn.querySelector("span").textContent = open ? "Hide" : "Show";
  }
  $("more-toggle").addEventListener("click", () => {
    boxOpen.more = boxOpen.more !== true;
    try { localStorage.setItem(BOX_OPEN_KEY, JSON.stringify(boxOpen)); } catch (e) { /* storage blocked */ }
    showMore();
  });
  showMore();

  ["uri", "perf", "query"].forEach((k) => {
    $(k + "-toggle").addEventListener("click", () => {
      boxOpen[k] = boxOpen[k] === false;
      try { localStorage.setItem(BOX_OPEN_KEY, JSON.stringify(boxOpen)); } catch (e) { /* storage blocked */ }
      renderQuery();
    });
  });

  function renderQuery() {
    $("range-fields").hidden = splCfg.earliest !== "custom";
    $("range-problem").textContent = S.rangeProblem(qcfg());
    const q = S.buildQuery(qcfg());
    $("spl-query").textContent = q || "(select at least one country in Setup > Splunk)";
    const uriOn = splCfg.uriEnabled !== false;
    showBox("uri", uriOn);
    $("uri-query-box").hidden = !uriOn;
    $("uri-query").textContent = S.buildUriQuery(qcfg()) || "(select at least one country in Setup > Splunk)";
    const perfOn = splCfg.perfEnabled !== false;
    showBox("perf", perfOn);
    showBox("query", true);
    $("perf-query-box").hidden = !perfOn;
    $("perf-query").textContent = S.buildPerfQuery(qcfg()) || "(select at least one country in Setup > Splunk)";
    if ($("sess-query")) {
      $("sess-query").textContent = S.buildSessionQuery(qcfg()) ||
        "(enter a search term, and select at least one country in Setup > Splunk)";
      $("apil-query").textContent = S.buildApiListQuery(qcfg(), null) || "(select at least one country in Setup > Splunk)";
      $("cmp-query").textContent = S.buildCompareQuery(qcfg(), null, "request") ||
        "(enter at least one Request search term and select at least one country in Setup > Splunk)";
      $("cmpr-query").textContent = S.buildCompareQuery(qcfg(), null, "response") ||
        "(enter at least one Response search term and select at least one country in Setup > Splunk)";
    }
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
    listeners.forEach((f) => f());
  }

  // The settings the queries use. With o.sourcesFrom (Application Trace), the sources and how
  // the log lines are read come from that trace (the main Splunk Sources card); the search
  // terms, time range and index stay this trace's own.
  const SOURCE_KEYS = ["sources", "jsonMessageField", "jsonSequenceField", "jsonTraceField",
    "jsonSpanField", "rawApp", "jsonLevelField"];
  function qcfg() {
    if (!o.sourcesFrom) return splCfg;
    const from = o.sourcesFrom.cfg();
    const c = Object.assign({}, splCfg);
    for (const k of SOURCE_KEYS) c[k] = from[k];
    return c;
  }
  const listeners = []; // called when this trace's settings change
  if (o.sourcesFrom) o.sourcesFrom.onChange(() => renderQuery());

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
  $("sid-add").addEventListener("click", () => addTerm("sessionIds"));
  // Search by: the extra search terms, or the Session Ids (only their lines are kept).
  function renderSearchBy() {
    const by = splCfg.searchBy === "session" ? "session" : "terms";
    $("by-terms").hidden = by !== "terms";
    $("by-session").hidden = by !== "session";
    $("by-terms").closest(".card").querySelectorAll('input[name="' + o.prefix + 'search-by"]').forEach((r) => { r.checked = r.value === by; });
  }
  $("by-terms").closest(".card").querySelectorAll('input[name="' + o.prefix + 'search-by"]').forEach((r) => {
    r.addEventListener("change", () => {
      splCfg.searchBy = r.value;
      renderSearchBy();
      onSplunkChange();
    });
  });
  $("uri-term-add").addEventListener("click", () => addTerm("uriTerms"));
  $("uri-enabled").addEventListener("change", (e) => { splCfg.uriEnabled = e.target.checked; onSplunkChange(); });
  markerEditor({ ids: "uri-mk", key: "uriMarkers", evalKey: "uriEval", target: "URI", auto: S.autoUriEval });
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
    const label = btn.dataset.label || (btn.dataset.label = btn.textContent); // e.g. "Copy PlantUML"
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
    setTimeout(() => { btn.textContent = label; }, 1500);
  }
  $("spl-copy").addEventListener("click", () => copyQuery($("spl-copy"), $("spl-query"), S.buildQuery(qcfg())));
  $("uri-copy").addEventListener("click", () => copyQuery($("uri-copy"), $("uri-query"), S.buildUriQuery(qcfg())));
  $("perf-copy").addEventListener("click", () => copyQuery($("perf-copy"), $("perf-query"), S.buildPerfQuery(qcfg())));

  renderSplunkFields();

  function showRunMessage(text, kind) {
    const p = $("run-msg");
    p.textContent = text;
    p.className = "run-msg" + (kind ? " " + kind : "");
    p.hidden = false;
  }
  function hideRunMessage() { $("run-msg").hidden = true; }

  // Checks before running. The settings live on the Setup > Splunk tab and the Run
  // button on API Trace, so the message says where to go instead of moving focus.
  function setupProblem() {
    if (!S.activeSources(qcfg()).length) return "Select at least one country in Setup > Splunk first.";
    const range = S.rangeProblem(qcfg());
    if (range) return range + " (Time range in Splunk Search)";
    if (!S.checkUrl(conn.url)) return "Enter the Splunk URL in Setup > Splunk, e.g. " + MODE_INFO[conn.mode].placeholder;
    if (!conn.username) return "Enter your Splunk username in Setup > Splunk.";
    if (!byId("conn-pass").value) return "Enter your Splunk password in Setup > Splunk.";
    return "";
  }

  async function runInSplunk() {
    const query = S.buildQuery(qcfg());
    const problem = setupProblem() ||
      (splCfg.searchBy === "session" && !S.activeSessionIds(qcfg()).length ? "Enter at least one Session Id (Search by Session Id)." : "");
    if (problem) return showRunMessage(problem, "bad");
    const password = byId("conn-pass").value;

    const uriQuery = splCfg.uriEnabled !== false ? S.buildUriQuery(qcfg()) : "";
    const perfQuery = splCfg.perfEnabled !== false ? S.buildPerfQuery(qcfg()) : "";

    const btn = $("spl-run");
    btn.disabled = true;
    const nSearches = 1 + (uriQuery ? 1 : 0) + (perfQuery ? 1 : 0);
    showRunMessage(nSearches > 1 ? "Running " + nSearches + " searches in Splunk…" : "Running in Splunk…");
    const started = performance.now();

    const search = (q) => splunkSearch(q, password);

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
    if (o.maskKey) maskRules = loadMaskRules(); // the rules may have changed on the other tab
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
      d.id = o.prefix + "api-call-" + i;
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
  const RESULTS_OPEN_KEY = o.key + ".resultsOpen";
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
    $("api-calls").querySelectorAll(":scope > .api-call").forEach((d) => { d.open = true; });
  });
  $("api-collapse").addEventListener("click", () => {
    $("api-calls").querySelectorAll(":scope > .api-call").forEach((d) => { d.open = false; });
  });
  $("spl-run").addEventListener("click", runInSplunk);

  /* ---------- Session Search (Application Trace) ----------
   * Finds the Session Ids of the logs that contain any of the search terms.
   */
  if ($("sess-run")) {
    const sessMsg = (text, kind) => {
      const p = $("sess-msg");
      p.textContent = text;
      p.className = "run-msg" + (kind ? " " + kind : "");
      p.hidden = !text;
    };
    // Session Ids table: hidden by default, Hide/Show remembered.
    const SESS_OPEN_KEY = o.key + ".sessOpen";
    const setSessOpen = (open, save) => {
      $("sess-wrap").hidden = !open;
      $("sess-card").classList.toggle("collapsed", !open);
      const btn = $("sess-toggle");
      btn.setAttribute("aria-expanded", String(open));
      btn.querySelector("span").textContent = open ? "Hide" : "Show";
      if (save) { try { localStorage.setItem(SESS_OPEN_KEY, open ? "1" : "0"); } catch (e) { /* storage blocked */ } }
    };
    $("sess-toggle").addEventListener("click", () => setSessOpen($("sess-wrap").hidden, true));
    let sessOpen = false;
    try { sessOpen = localStorage.getItem(SESS_OPEN_KEY) === "1"; } catch (e) { /* storage blocked */ }
    setSessOpen(sessOpen, false);

    const renderSessionIds = (ids, data) => {
      const body = $("sess-body");
      body.textContent = "";
      $("sess-card").hidden = false;
      const capped = data.count >= Number(conn.count);
      $("sess-info").textContent = ids.length + " Session Id" + (ids.length === 1 ? "" : "s") +
        (capped ? " · limited by Max results (" + conn.count + ")" : "");
      if (!ids.length) {
        const tr = el("tr");
        const td = el("td", null, "No Session Ids found. Check the search terms, the time range and the sources.");
        td.colSpan = 2;
        tr.appendChild(td);
        body.appendChild(tr);
        return;
      }
      ids.forEach((id, i) => {
        const tr = el("tr");
        tr.appendChild(el("td", null, String(i + 1)));
        tr.appendChild(el("td", "sess-id", id));
        body.appendChild(tr);
      });
    };
    const cell = (row, k) => {
      const v = Array.isArray(row[k]) ? row[k][0] : row[k];
      return v == null ? "" : String(v);
    };
    // API List card: one row per API call, in log order. null data = hide (no Session Ids).
    // Sequence tab: PlantUML source and an in-page preview of the API List rows.
    let lastUml = "";
    const renderSequence = (rows) => {
      const has = !!(rows && rows.length);
      const sq = has ? T.apiSequence(rows) : null;
      lastUml = sq ? sq.uml : "";
      $("seq-empty").hidden = has;
      $("seq-wrap").hidden = !has;
      $("seq-copy").hidden = $("seq-download").hidden = !has;
      $("seq-info").textContent = has ? sq.steps.filter((x) => !x.divider && !x.response).length + " calls · " +
        sq.participants.length + " participants" : "";
      $("seq-uml").textContent = lastUml;
      $("seq-preview").textContent = "";
      if (has) $("seq-preview").appendChild(sequenceSvg(sq));
      if (!has && rows) $("seq-empty").textContent = "No API calls to draw.";
    };
    // Ticked API List entries, for Compare API.
    let apiRows = [];
    const pickedRows = () => [...$("apil-body").querySelectorAll("input[type=checkbox]:checked")]
      .map((cb) => apiRows[Number(cb.dataset.i)]).filter(Boolean);
    const updatePicked = () => {
      const n = pickedRows().length;
      const all = $("apil-body").querySelectorAll("input[type=checkbox]").length;
      const btn = $("cmp-run");
      btn.hidden = !apiRows.length;
      btn.disabled = !n;
      btn.textContent = n ? "Compare API (" + n + ")" : "Compare API";
      btn.title = n ? "" : "Tick API entries first";
      $("apil-all").checked = !!all && n === all;
      $("apil-all").indeterminate = n > 0 && n < all;
    };
    $("apil-all").addEventListener("change", (e) => {
      $("apil-body").querySelectorAll("input[type=checkbox]").forEach((cb) => { cb.checked = e.target.checked; });
      updatePicked();
    });

    const API_COLS = [["Sequence", "Sequence"], ["_time", "Time"], ["Country", "Country"],
      ["SessionId", "Session Id"], ["Direction", "Direction"], ["API", "API"]];
    let apiListText = "";
    const renderApiList = (data, error) => {
      renderSequence(data ? data.results || [] : null);
      const body = $("apil-body");
      body.textContent = "";
      apiListText = "";
      apiRows = [];
      $("apil-copyres").hidden = true;
      $("apil-all").checked = false;
      updatePicked();
      $("apil-card").hidden = !data && !error;
      if (!data && !error) return;
      const note = (text, cls) => {
        const tr = el("tr");
        const td = el("td", cls || null, text);
        td.colSpan = 7;
        tr.appendChild(td);
        body.appendChild(tr);
      };
      if (error) {
        $("apil-info").textContent = "";
        return note("The API list search failed: " + error, "uri-missing");
      }
      const rows = data.results || [];
      const capped = data.count >= Number(conn.count);
      const nSess = new Set(rows.map((r) => cell(r, "SessionId"))).size;
      $("apil-info").textContent = rows.length + " API call" + (rows.length === 1 ? "" : "s") + " · " +
        nSess + " session" + (nSess === 1 ? "" : "s") + (capped ? " · limited by Max results (" + conn.count + ")" : "");
      if (!rows.length) return note("No API calls found for these Session Ids. Check the API search terms.");
      const tsv = (v) => String(v).replace(/[\t\r\n]+/g, " ");
      apiListText = [API_COLS.map((c) => c[1]).join("\t")]
        .concat(rows.map((r) => API_COLS.map((c) => tsv(cell(r, c[0]))).join("\t"))).join("\n");
      $("apil-copyres").hidden = false;
      apiRows = rows;
      updatePicked();
      rows.forEach((r, i) => {
        const tr = el("tr");
        const pick = el("td", "pick");
        const cb = el("input");
        cb.type = "checkbox";
        cb.dataset.i = String(i);
        cb.setAttribute("aria-label", "Tick API entry " + cell(r, "Sequence"));
        cb.addEventListener("change", updatePicked);
        pick.appendChild(cb);
        tr.appendChild(pick);
        tr.appendChild(el("td", null, cell(r, "Sequence")));
        tr.appendChild(el("td", "time", cell(r, "_time")));
        tr.appendChild(el("td", null, cell(r, "Country")));
        tr.appendChild(el("td", "sess-id", cell(r, "SessionId")));
        const dir = cell(r, "Direction");
        const webLabel = String(splCfg.webApiLabel || "").trim() || "WEB -> BE";
        tr.appendChild(el("td", "api-dir" + (dir === webLabel ? " web" : ""), dir));
        tr.appendChild(el("td", "sess-id", cell(r, "API")));
        body.appendChild(tr);
      });
    };
    const findSessions = async () => {
      const problem = setupProblem() ||
        (!S.activeTerms({ terms: splCfg.sessionTerms }).length ? "Enter at least one search term." : "");
      if (problem) return sessMsg(problem, "bad");
      const btn = $("sess-run");
      btn.disabled = true;
      sessMsg("Finding Session Ids in Splunk…");
      const started = performance.now();
      try {
        const j = await splunkSearch(S.buildSessionQuery(qcfg()), byId("conn-pass").value);
        const secs = ((performance.now() - started) / 1000).toFixed(1);
        const ids = [];
        for (const row of j.results || []) {
          const v = String((Array.isArray(row.SessionId) ? row.SessionId[0] : row.SessionId) || "").trim();
          if (v && !ids.includes(v)) ids.push(v);
        }
        renderSessionIds(ids, j);
        renderApiList(null);
        const said = [].concat(j.messages || []);
        let apiText = "", failed = "";
        if (ids.length) {
          // Second search: the API calls of those sessions.
          sessMsg("Found " + ids.length + " Session Id" + (ids.length === 1 ? "" : "s") + "; getting the API list…");
          try {
            const a = await splunkSearch(S.buildApiListQuery(qcfg(), ids), byId("conn-pass").value);
            renderApiList(a);
            said.push(...(a.messages || []));
            apiText = ", " + a.count + " API call" + (a.count === 1 ? "" : "s");
          } catch (e) {
            renderApiList(null, e.message);
            failed = " The API list search failed: " + e.message;
          }
        }
        const total = ((performance.now() - started) / 1000).toFixed(1);
        let msg = "Done: " + ids.length + " Session Id" + (ids.length === 1 ? "" : "s") + apiText + " in " + (ids.length ? total : secs) + " s.";
        if (said.length) msg += " Splunk says: " + said.join("; ");
        sessMsg(msg + failed, failed ? "bad" : "ok");
        // Show the results on Application Analysis.
        $("apil-empty").hidden = true;
        selectTab("apptrace", "analysis");
        writeHash();
        window.scrollTo(0, 0);
      } catch (e) {
        sessMsg(e.message, "bad");
      } finally {
        btn.disabled = false;
      }
    };
    /* Compare API: the messages (with the compare terms) of the ticked entries' sessions,
       their JSON bodies side by side, field by field. */
    const cmpMsg = (text, kind) => {
      const p = $("cmp-msg");
      p.textContent = text;
      p.className = "run-msg" + (kind ? " " + kind : "");
      p.hidden = !text;
    };
    let cmpLast = null; // { picked, ids, data, query } of the last compare, redrawn when Mask changes
    let cmpText = "";
    const SIDES = ["request", "response"];
    const sideName = (side) => (side === "response" ? "Response" : "Request");
    // Compared parts: "request", "response" or "both" (Request and Response paired by Session Id).
    const cmpSides = () => (splCfg.compareSide === "both" ? SIDES : splCfg.compareSide === "response" ? ["response"] : ["request"]);
    const renderCompare = () => {
      const { picked, ids, data, sides } = cmpLast;
      if (o.maskKey) maskRules = loadMaskRules(); // the rules may have changed on Setup > Data Masking
      const show = (text) => ($("cmp-mask").checked ? maskAlways(text) : text);
      // Sessions numbered as in the sequence diagram: order of first appearance in the API List.
      const order = [];
      for (const r of apiRows) { const sid = cell(r, "SessionId"); if (!order.includes(sid)) order.push(sid); }
      const bySide = {};
      for (const side of sides) {
        bySide[side] = (data[side].results || []).map((row) => ({ SessionId: cell(row, "SessionId"), Message: show(cell(row, "Message")) }));
      }
      const cols = T.compareColumns(ids, bySide).map((c) => Object.assign(c, {
        title: "Session " + (order.indexOf(c.sid) + 1) + (c.count > 1 ? " · #" + (c.k + 1) : ""),
        apis: [...new Set(picked.filter((r) => cell(r, "SessionId") === c.sid).map((r) => cell(r, "API")))],
      }));
      // One comparison per part; with both, the Request rows come first, then the Response rows.
      const parts = sides.map((side) => ({ side, cmp: T.compareBodies(cols.map((c) => (c.parts[side] ? c.parts[side].body : ""))) }));
      const nFields = parts.reduce((n, p) => n + p.cmp.rows.length, 0);
      const diff = parts.reduce((n, p) => n + p.cmp.rows.filter((r) => !r.same).length, 0);
      $("cmp-info").textContent = sides.map(sideName).join(" + ") + " · " + cols.length + " column" + (cols.length === 1 ? "" : "s") + " · " +
        nFields + " field" + (nFields === 1 ? "" : "s") + " · " + diff + " different";
      const notes = [];
      for (const side of sides) {
        const none = ids.filter((sid) => !bySide[side].some((m) => m.SessionId === sid)).map((sid) => "Session " + (order.indexOf(sid) + 1));
        if (none.length) notes.push("No " + sideName(side) + " message for " + none.join(", ") + ".");
        const notJson = cols.filter((c) => c.parts[side] && !T.parseJson(c.parts[side].body)).map((c) => c.title);
        if (notJson.length) notes.push("No JSON " + sideName(side) + " body in " + notJson.join(", ") + ": see Messages.");
        if (data[side].count >= Number(conn.count)) notes.push(sideName(side) + " limited by Max results (" + conn.count + ").");
      }
      cmpMsg(notes.join(" "), notes.length ? "bad" : "");
      $("cmp-empty").hidden = true;
      $("cmp-wrap").hidden = false;
      $("cmp-copyres").hidden = !cols.length;
      // Field table: one column per session (per message pair when a session has several).
      const table = $("cmp-table");
      table.textContent = "";
      const thead = el("thead");
      const htr = el("tr");
      htr.appendChild(el("th", null, "Field"));
      for (const c of cols) {
        const th = el("th", "cmp-col");
        th.appendChild(el("div", null, c.title));
        const sub = el("div", "hint sess-id", c.sid.slice(0, 8) + "…");
        sub.title = c.sid;
        th.appendChild(sub);
        for (const a of c.apis) th.appendChild(el("div", "hint sess-id", a));
        if (sides.length === 1 && c.parts[sides[0]] && c.parts[sides[0]].text) th.appendChild(el("div", "hint", c.parts[sides[0]].text));
        htr.appendChild(th);
      }
      thead.appendChild(htr);
      const tbody = el("tbody");
      const both = sides.length > 1;
      for (const { side, cmp } of parts) {
        if (both) {
          const tr = el("tr", "cmp-section");
          tr.appendChild(el("td", null, sideName(side)));
          for (const c of cols) tr.appendChild(el("td", "hint", c.parts[side] ? c.parts[side].text : "(no " + sideName(side).toLowerCase() + ")"));
          tbody.appendChild(tr);
        }
        for (const row of cmp.rows) {
          const tr = el("tr", row.same ? "cmp-same" : "cmp-diff");
          tr.appendChild(el("td", "sess-id cmp-path", row.path));
          row.values.forEach((v, i) => {
            if (!cmp.json[i]) return tr.appendChild(el("td", "hint", "–"));
            tr.appendChild(v === undefined ? el("td", "hint cmp-missing", "(missing)") : el("td", "sess-id", v));
          });
          tbody.appendChild(tr);
        }
        if (!cmp.rows.length && cols.length) {
          const tr = el("tr");
          const td = el("td", null, "No JSON " + sideName(side) + " fields to compare: see Messages.");
          td.colSpan = cols.length + 1;
          tr.appendChild(td);
          tbody.appendChild(tr);
        }
      }
      if (!cols.length) {
        const tr = el("tr");
        const td = el("td", null, "No messages found. Check the compare search terms and the time range.");
        tr.appendChild(td);
        tbody.appendChild(tr);
      }
      table.append(thead, tbody);
      table.classList.toggle("only-diff", $("cmp-diff").checked);
      // Messages: each body formatted, side by side (Request above Response).
      const box = $("cmp-msgs");
      box.textContent = "";
      for (const c of cols) {
        const d = el("div", "cmp-msg");
        d.appendChild(el("h3", null, c.title));
        for (const side of sides) {
          if (both) d.appendChild(el("div", "lbl", sideName(side)));
          const pt = c.parts[side];
          d.appendChild(el("pre", "query", !pt ? "(no " + sideName(side).toLowerCase() + ")" : pt.body ? T.formatBody(pt.body).text : pt.message));
        }
        box.appendChild(d);
      }
      // Copy text: tab-separated, header row first (Part column when both are compared).
      const tsv = (v) => String(v == null ? "" : v).replace(/[\t\r\n]+/g, " ");
      const lines = [(both ? ["Part"] : []).concat(["Field"], cols.map((c) => c.title + " (" + c.sid + ")")).join("\t")];
      for (const { side, cmp } of parts) {
        for (const row of cmp.rows) {
          lines.push((both ? [sideName(side)] : []).concat([row.path],
            row.values.map((v, i) => (!cmp.json[i] ? "" : v === undefined ? "(missing)" : tsv(v)))).join("\t"));
        }
      }
      cmpText = lines.join("\n");
    };
    // picked: the API entries to compare (default: the ticked ones).
    const compareApis = async (picked) => {
      if (!Array.isArray(picked)) picked = pickedRows();
      const sides = cmpSides();
      const ids = [...new Set(picked.map((r) => cell(r, "SessionId")))].filter(Boolean);
      selectTab("appanalysis", "compare");
      const noTerms = sides.filter((side) => !S.activeTerms({ terms: splCfg[S.compareTermsKey(side)] }).length);
      const problem = setupProblem() || (!ids.length ? "Tick at least one API entry in the API List." : "") ||
        (noTerms.length ? "Enter at least one " + noTerms.map(sideName).join(" and ") + " search term (Splunk Search > Query Setup > Compare API)." : "");
      if (problem) return cmpMsg(problem, "bad");
      const btn = $("cmp-run");
      btn.disabled = true;
      cmpMsg("Getting the " + sides.map(sideName).join(" and ") + " messages of " + ids.length + " session" + (ids.length === 1 ? "" : "s") + " from Splunk…");
      const queries = {};
      for (const side of sides) queries[side] = S.buildCompareQuery(qcfg(), ids, side);
      try {
        const pass = byId("conn-pass").value;
        const data = {};
        for (const side of sides) data[side] = await splunkSearch(queries[side], pass); // one search at a time
        const query = sides.map((side) => (sides.length > 1 ? "// " + sideName(side) + "\n" : "") + queries[side]).join("\n\n");
        cmpLast = { picked, ids, data, query, sides };
        $("cmp-used").textContent = query;
        renderCompare();
      } catch (e) {
        cmpMsg("The compare search failed: " + e.message, "bad");
      } finally {
        updatePicked();
      }
    };
    $("cmp-run").addEventListener("click", () => compareApis());
    // Request / Response tick boxes (at least one stays ticked): remembered; a change compares
    // the same entries again.
    const sideBoxes = { request: $("cmp-side-req"), response: $("cmp-side-resp") };
    const renderSide = () => { const on = cmpSides(); for (const side of SIDES) sideBoxes[side].checked = on.includes(side); };
    for (const side of SIDES) {
      sideBoxes[side].addEventListener("change", () => {
        const req = sideBoxes.request.checked, resp = sideBoxes.response.checked;
        if (!req && !resp) { sideBoxes[side].checked = true; return; } // keep at least one
        splCfg.compareSide = req && resp ? "both" : resp ? "response" : "request";
        onSplunkChange();
        if (cmpLast) compareApis(cmpLast.picked);
      });
    }
    renderSide();
    $("cmpr-term-add").addEventListener("click", () => addTerm("compareResponseTerms"));
    $("cmpr-copy").addEventListener("click", () => copyQuery($("cmpr-copy"), $("cmpr-query"), S.buildCompareQuery(qcfg(), null, "response")));
    $("cmp-term-add").addEventListener("click", () => addTerm("compareTerms"));
    $("cmp-copy").addEventListener("click", () => copyQuery($("cmp-copy"), $("cmp-query"), S.buildCompareQuery(qcfg(), null, "request")));
    $("cmp-copy2").addEventListener("click", () => copyQuery($("cmp-copy2"), $("cmp-used"), cmpLast && cmpLast.query));
    $("cmp-copyres").addEventListener("click", () => copyQuery($("cmp-copyres"), $("cmp-table"), cmpText));
    $("cmp-diff").addEventListener("change", (e) => $("cmp-table").classList.toggle("only-diff", e.target.checked));
    $("cmp-mask").addEventListener("change", () => { if (cmpLast) renderCompare(); });
    $("sess-term-add").addEventListener("click", () => addTerm("sessionTerms"));
    $("api-term-add").addEventListener("click", () => addTerm("apiTerms"));
    markerEditor({ ids: "mk", key: "apiMarkers", evalKey: "apiEval", target: "API", auto: S.autoApiEval });
    $("web-pattern").addEventListener("input", (e) => { splCfg.webApiPattern = e.target.value; onSplunkChange(); });
    $("web-label").addEventListener("input", (e) => { splCfg.webApiLabel = e.target.value; onSplunkChange(); });
    $("be-prefix").addEventListener("input", (e) => { splCfg.beApiPrefix = e.target.value; onSplunkChange(); });
    $("apil-copyres").addEventListener("click", () => copyQuery($("apil-copyres"), $("apil-table"), apiListText));
    $("seq-copy").addEventListener("click", () => copyQuery($("seq-copy"), $("seq-uml"), lastUml));
    $("seq-copy2").addEventListener("click", () => copyQuery($("seq-copy2"), $("seq-uml"), lastUml));
    $("seq-download").addEventListener("click", () => {
      const a = document.createElement("a");
      a.href = URL.createObjectURL(new Blob([lastUml + "\n"], { type: "text/plain" }));
      a.download = "sequence.puml";
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    });
    $("apil-copy").addEventListener("click", () => copyQuery($("apil-copy"), $("apil-query"), S.buildApiListQuery(qcfg(), null)));
    $("sess-run").addEventListener("click", findSessions);
    $("sess-copy").addEventListener("click", () => copyQuery($("sess-copy"), $("sess-query"), S.buildSessionQuery(qcfg())));
    renderTermList("sessionTerms");
    renderTermList("apiTerms");
    renderTermList("compareTerms");
    renderTermList("compareResponseTerms");
    $("web-pattern").value = splCfg.webApiPattern || "";
    $("web-label").value = splCfg.webApiLabel || "";
    $("be-prefix").value = splCfg.beApiPrefix == null ? "BE -> " : splCfg.beApiPrefix;
    renderQuery();
  }

  /* ---------- Trace > Data Masking ---------- */
  const M = window.OAOZMask;
  // o.maskKey: use another trace's masking rules (Application Trace shares API Trace's rules, set on Setup > Data Masking).
  const MASK_KEY = (o.maskKey || o.key) + ".masking.v1";
  // Random per page load: "Hash token" stays consistent while you look at the page,
  // but can't be looked up by hashing guesses of short values (PINs, account numbers).
  const SALT = Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, "0")).join("");
  let maskRules = loadMaskRules();

  function loadMaskRules() {
    try {
      const saved = JSON.parse(localStorage.getItem(MASK_KEY) || (o.seed && localStorage.getItem(o.seed + ".masking.v1")) || "null");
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

  return { hideRunMessage, cfg: () => splCfg, onChange: (f) => listeners.push(f) };
}

const apiTrace = createTrace({ prefix: "", key: "oaozline" });
// Application Trace: its own search; sources and masking rules from API Trace.
const appTrace = createTrace({ prefix: "app-", key: "oaozline.app", seed: "oaozline", maskKey: "oaozline", sourcesFrom: apiTrace });
const traces = [apiTrace, appTrace];

/* ---------- Server status ---------- */
async function checkHealth() {
  const badge = byId("status");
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
