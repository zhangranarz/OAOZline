"use strict";
/*
 * API trace parser: turns RequestLogging log lines back into API calls.
 * Pure functions, usable in the browser (window.OAOZTrace) and in Node tests.
 *
 * Expected line shape (one log line per Splunk event, or several lines in one event):
 *   <time> [<thread>] <level> [<app>] [<traceId>] [<spanId>] <logger> - <message>
 * Messages of one call:
 *   ==============request begin=============
 *   URI : https://host/path        Method : POST        Headers : [...]
 *   Requst body:{...}              (also "Request body:")
 *   ==============request end=============
 *   ==============response begin=============
 *   Status code : 200 OK           Status text : OK     Headers : [...]body:{...}
 *   Response body:{...}
 *   ==============response end=============
 */
(function (root) {
  const LINE_RE = /^(\S+)\s+\[([^\]]*)\]\s+(\w+)\s+\[([^\]]*)\]\s+\[([^\]]*)\]\s+\[([^\]]*)\]\s+(\S+)\s+-\s?(.*)$/;
  const MARK_RE = /^=+\s*(request|response)\s+(begin|end)\s*=+\s*$/i;
  const FIELD_RE = /^(URI|Method|Headers|Status code|Status text)\s*:\s?(.*)$/i;
  const BODY_RE = /^(Request|Requst|Response)\s*body\s*:\s?(.*)$/i;
  // Tags some loggers put before the message, e.g. "[AUDIT ok guest] Request body: {...}".
  const TAGS_RE = /^(?:\[[^\]]*\]\s*)+/;
  const core = (msg) => String(msg).trim().replace(TAGS_RE, "");
  // Free-text body lines with a JSON value, e.g. "notify client Response: {...}" or
  // "https://host/path -New Response body : {...}".
  const NAMED_BODY_RE = /^(.*?)\b(Request|Requst|Response)(?:\s*body)?\s*:\s*([[{].*)$/i;
  // Returns { part, body } for a body line, else null.
  function bodyOf(msg) {
    const m = BODY_RE.exec(msg) || NAMED_BODY_RE.exec(msg);
    if (!m) return null;
    const named = m.length === 4;
    // Free-text lines may have text after the JSON (e.g. "{...}_"): keep it up to the last } or ].
    let body = m[m.length - 1];
    if (named) body = body.replace(/([}\]])[^}\]]*$/, "$1");
    return { part: m[m.length - 2].toLowerCase() === "response" ? "response" : "request", body, named };
  }

  function parseLine(text) {
    const m = LINE_RE.exec(String(text).replace(/\s+$/, ""));
    if (!m) return null;
    return { ts: m[1], thread: m[2], level: m[3], app: m[4], traceId: m[5], spanId: m[6], logger: m[7], message: m[8] };
  }

  const first = (v) => (Array.isArray(v) ? v[0] : v);

  // A line without the usual prefix (e.g. the message of a JSON log) still counts when it
  // is a RequestLogging message; it is grouped by the row's SessionId/SpanId when the
  // query gave them, else by country.
  function parseBare(text, country, sessionId, spanId) {
    const msg = core(text);
    if (!MARK_RE.test(msg) && !FIELD_RE.test(msg) && !bodyOf(msg)) return null;
    return {
      ts: "", thread: "", level: "", app: country || "", logger: "", message: msg,
      traceId: sessionId || "", spanId: sessionId || spanId ? spanId || "" : country || "",
    };
  }

  /*
   * events: [{ _raw, _time }] in any order (Splunk returns newest first), or the rows of the
   * analysis query: [{ Sequence, _time, Country, Message }] (Message used instead of _raw,
   * and Sequence gives the order). Returns { calls, lines, unmatched }.
   */
  function parseEvents(events) {
    const lines = [];
    (events || []).forEach((ev, evIndex) => {
      if (!ev) return;
      const src = ev.Message != null ? ev.Message : ev._raw;
      const raw = src != null ? (Array.isArray(src) ? src.join("\n") : String(src)) : "";
      const t = ev._time ? Date.parse(first(ev._time)) : NaN;
      const seqText = String(first(ev.Sequence) == null ? "" : first(ev.Sequence)).trim();
      const seq = seqText !== "" && isFinite(seqText) ? Number(seqText) : NaN;
      const country = String(first(ev.Country) || "");
      const sessionId = String(first(ev.SessionId) || "").trim();
      const spanId = String(first(ev.SpanId) || "").trim();
      // Reference columns kept with each line (the analysis reads Message only).
      const ref = {
        seq, timeText: String(first(ev._time) || ""), country, sessionId, spanId,
        host: String(first(ev.host) || "").trim(), source: String(first(ev.source) || "").trim(),
        level: String(first(ev.Level) || "").trim(),
      };
      raw.split(/\r?\n/).forEach((text, lineIndex) => {
        if (!text.trim()) return;
        lines.push({ text, time: t, seq, ref, evIndex, lineIndex, parsed: parseLine(text) || parseBare(text, country, sessionId, spanId) });
      });
    });

    // Oldest first. Lines inside one event keep their order; between events use Sequence
    // when both have one, else event time, then the log's own timestamp text, then
    // reverse Splunk order.
    lines.sort((a, b) => {
      if (a.evIndex === b.evIndex) return a.lineIndex - b.lineIndex;
      if (!isNaN(a.seq) && !isNaN(b.seq)) return a.seq - b.seq;
      const ta = isNaN(a.time) ? 0 : a.time;
      const tb = isNaN(b.time) ? 0 : b.time;
      if (ta !== tb) return ta - tb;
      const sa = a.parsed ? a.parsed.ts : "";
      const sb = b.parsed ? b.parsed.ts : "";
      if (sa !== sb) return sa < sb ? -1 : 1;
      return b.evIndex - a.evIndex;
    });

    const calls = [];
    const open = {}; // traceId|spanId -> call being built
    let unmatched = 0;

    function newCall(p, line) {
      const call = {
        traceId: p.traceId, spanId: p.spanId, app: p.app, startTs: p.ts, startTime: line.time,
        endTime: line.time, uri: "", method: "", status: "", statusText: "",
        request: { headers: "", body: "" }, response: { headers: "", body: "" },
        phase: "request", complete: { request: false, response: false }, begun: false, lines: [], lineSeq: [], issues: [],
        ref: { seqFirst: null, seqLast: null, timeFirst: "", timeLast: "", countries: [], sessionIds: [], spanIds: [], hosts: [], sources: [] },
      };
      calls.push(call);
      return call;
    }

    const addTo = (list, v) => { if (v && !list.includes(v)) list.push(v); };
    // Add a line to a call, with its reference columns (Sequence, time, country, ids, host, source).
    function addLine(call, line) {
      line.inCall = true;
      call.lines.push(line.text);
      call.lineSeq.push(isNaN(line.seq) ? null : line.seq);
      const r = line.ref, ref = call.ref, p = line.parsed;
      if (!isNaN(line.seq)) {
        if (ref.seqFirst == null) ref.seqFirst = line.seq;
        ref.seqLast = line.seq;
      }
      if (r.timeText) {
        if (!ref.timeFirst) ref.timeFirst = r.timeText;
        ref.timeLast = r.timeText;
      }
      addTo(ref.countries, r.country);
      addTo(ref.sessionIds, r.sessionId || (p && p.ts ? p.traceId : ""));
      addTo(ref.spanIds, r.spanId || (p && p.ts ? p.spanId : ""));
      addTo(ref.hosts, r.host);
      addTo(ref.sources, r.source);
    }

    for (const line of lines) {
      const p = line.parsed;
      if (!p) { unmatched++; continue; }
      const key = p.traceId + "|" + p.spanId;
      const msg = core(p.message);
      let call = open[key];

      const mark = MARK_RE.exec(msg);
      if (mark) {
        const part = mark[1].toLowerCase();
        const begin = mark[2].toLowerCase() === "begin";
        if (begin && part === "request") {
          call = open[key] = newCall(p, line);
          call.begun = true; // started with "request begin" (not mid-call)
        } else if (begin && part === "response") {
          if (!call || call.phase === "response") call = open[key] = newCall(p, line);
          call.phase = "response";
        } else if (call) {
          call.complete[part] = true;
          if (part === "response") delete open[key]; // call finished
        }
        if (call) { addLine(call, line); if (!isNaN(line.time)) call.endTime = line.time; }
        continue;
      }

      const field = FIELD_RE.exec(msg);
      const body = field ? null : bodyOf(msg);
      if (!field && !body) { unmatched++; continue; }
      if (!call) call = open[key] = newCall(p, line); // log started mid-call (e.g. max results)
      addLine(call, line);
      if (!isNaN(line.time)) call.endTime = line.time;

      if (body) {
        // A free-text body line does not replace a body the call already has.
        if (!body.named || !call[body.part].body) call[body.part].body = body.body;
        continue;
      }
      const name = field[1].toLowerCase();
      const value = field[2].trim();
      if (name === "uri") call.uri = value;
      else if (name === "method") call.method = value;
      else if (name === "status code") call.status = value;
      else if (name === "status text") call.statusText = value;
      else if (name === "headers") {
        // Response lines may carry the body after the headers: "[...]body:{...}"
        const hb = /^(.*?\])\s*body\s*:\s?(.*)$/i.exec(value);
        const target = call[call.phase];
        if (hb) {
          target.headers = hb[1];
          if (!target.body) target.body = hb[2];
        } else {
          target.headers = value;
        }
      }
    }

    for (const c of calls) {
      c.durationMs = !isNaN(c.startTime) && !isNaN(c.endTime) ? c.endTime - c.startTime : null;
      delete c.phase;
    }
    const issues = findIssues(lines, calls);
    return { calls, lines: lines.length, unmatched, issues };
  }

  // "ERROR", "WARN" (WARNING), "FATAL" (SEVERE counts as ERROR); "" for other levels.
  function normLevel(l) {
    const u = String(l || "").trim().toUpperCase();
    if (u === "ERROR" || u === "SEVERE") return "ERROR";
    if (u === "WARN" || u === "WARNING") return "WARN";
    if (u === "FATAL") return "FATAL";
    return "";
  }
  const LEVEL_IN_TEXT = /\b(FATAL|ERROR|WARN(?:ING)?)\b/;

  // Level of a line: the query's Level column, else the log prefix, else an upper-case
  // ERROR/WARN/FATAL word when neither gives a level.
  function lineLevel(line) {
    const known = line.ref.level || (line.parsed && line.parsed.ts ? line.parsed.level : "");
    if (known) return normLevel(known);
    const m = LEVEL_IN_TEXT.exec(line.text);
    return m ? normLevel(m[1]) : "";
  }

  /*
   * ERROR / WARN / FATAL lines that are not part of a call, each tied to the call it most
   * likely belongs to: same SessionId + SpanId, else same SessionId, else (no id at all)
   * same Country. Among those, the call it falls inside (by Sequence, else time), else the
   * nearest one. call -1 = no call found. Each call also gets its own list (call.issues).
   */
  function findIssues(lines, calls) {
    const issues = [];
    for (const line of lines) {
      if (line.inCall) continue;
      const level = lineLevel(line);
      if (!level) continue;
      const p = line.parsed && line.parsed.ts ? line.parsed : null;
      const sessionId = line.ref.sessionId || (p ? p.traceId : "");
      const spanId = line.ref.spanId || (p ? p.spanId : "");
      const issue = {
        level, text: line.text, seq: isNaN(line.seq) ? null : line.seq, time: line.time,
        timeText: line.ref.timeText, country: line.ref.country, sessionId, spanId,
        host: line.ref.host, source: line.ref.source, call: -1, match: "", where: "",
      };
      const idx = (test) => calls.map((c, i) => (test(c) ? i : -1)).filter((i) => i !== -1);
      let cands = [];
      if (sessionId && spanId) {
        cands = idx((c) => c.ref.sessionIds.includes(sessionId) && c.ref.spanIds.includes(spanId));
        issue.match = "span";
      }
      if (!cands.length && sessionId) {
        cands = idx((c) => c.ref.sessionIds.includes(sessionId));
        issue.match = "session";
      }
      if (!cands.length && !sessionId && issue.country) {
        cands = idx((c) => c.ref.countries.includes(issue.country));
        issue.match = "country";
      }
      if (cands.length) {
        let best = null;
        for (const i of cands) {
          const c = calls[i];
          const bySeq = issue.seq != null && c.ref.seqFirst != null;
          const pos = bySeq ? issue.seq : issue.time;
          const lo = bySeq ? c.ref.seqFirst : c.startTime;
          const hi = bySeq ? c.ref.seqLast : c.endTime;
          let dist = Infinity, where = "";
          if (pos != null && !isNaN(pos) && !isNaN(lo) && !isNaN(hi)) {
            if (pos < lo) { dist = lo - pos; where = "before"; }
            else if (pos > hi) { dist = pos - hi; where = "after"; }
            else { dist = 0; where = "inside"; }
          }
          if (!best || dist < best.dist) best = { i, dist, where };
        }
        issue.call = best.i;
        issue.where = best.where;
        calls[best.i].issues.push(issue);
      } else {
        issue.match = "";
      }
      issues.push(issue);
    }
    return issues;
  }

  /*
   * Pretty-print a body for display. Returns { text, note }.
   * Logged bodies are sometimes almost-JSON with a stringified object left
   * unescaped ("key":"{"a":"b"}}); a careful repair is tried before giving up.
   */
  function formatOnly(s) {
    if (!s) return { text: "", note: "" };
    if (s[0] !== "{" && s[0] !== "[") return { text: s, note: "" };
    try {
      return { text: JSON.stringify(JSON.parse(s), null, 2), note: "" };
    } catch (e) { /* try repair */ }
    const repaired = s.replace(/:\s*"\{/g, ":{").replace(/\}"(?=\s*[,}\]])/g, "}");
    try {
      return { text: JSON.stringify(JSON.parse(repaired), null, 2), note: "Formatted after fixing quotes: the logged body is not valid JSON." };
    } catch (e) {
      return { text: s, note: "Not valid JSON: shown as logged." };
    }
  }

  /*
   * mask (optional): function(text) -> masked text. It runs on the formatted
   * body, so keys inside repaired nested objects are matched as real JSON keys;
   * if the body can't be formatted, the text as logged is masked instead.
   */
  function formatBody(body, mask) {
    const f = formatOnly(String(body || "").trim());
    if (typeof mask === "function" && f.text) f.text = mask(f.text);
    return f;
  }

  /*
   * Match URI list rows to extracted calls.
   * items: [{ time (ms, may be NaN), uri }]; calls: from parseEvents.
   * Each call is used once; a row takes the unused call with the same URI whose
   * start time is closest (or the first unused one when times are unknown).
   * Returns rows oldest first: [{ time, uri, call, inferred }] where call is a calls index or -1
   * and inferred is "" (matched by URI), "request" or "response" (see below).
   *
   * The extract may start mid-call: a Request body logged before the first "request begin",
   * whose URI line is missing. When the first (oldest) URI finds no call, it is mapped to the
   * first such call (Request body, no URI, before the first "request begin"); inferred: "request".
   * The extract may also end mid-call: Response lines after the last "response end" with no
   * URI. If the newest URI is unmatched too, it is mapped to the last such call; inferred:
   * "response". If only the first URI was missing (mapped by its Request body), the row gets
   * join: <that call> instead, and joinCalls puts the Response into the first URI's call.
   */
  function mapUris(items, calls) {
    const norm = (u) => String(u || "").trim();
    // A URI list row may give the whole URL or just the path (URL=, Pattern= lines): a path
    // matches a call whose URL has that path (after the host).
    const sameUri = (callUri, rowUri) => {
      const c = norm(callUri);
      if (c === rowUri) return true;
      return rowUri[0] === "/" && c.replace(/^https?:\/\/[^/]+/i, "") === rowUri;
    };
    const rows = (items || []).map((it, i) => ({ time: it.time, uri: norm(it.uri), i }))
      .filter((r) => r.uri)
      .sort((a, b) => {
        const ta = isNaN(a.time) ? 0 : a.time;
        const tb = isNaN(b.time) ? 0 : b.time;
        return ta !== tb ? ta - tb : b.i - a.i; // Splunk lists newest first
      });
    const used = new Set();
    const out = rows.map((r) => {
      let best = -1;
      let bestGap = Infinity;
      (calls || []).forEach((c, ci) => {
        if (used.has(ci) || !sameUri(c.uri, r.uri)) return;
        const gap = isNaN(r.time) || isNaN(c.startTime) ? ci : Math.abs(c.startTime - r.time);
        if (gap < bestGap) { bestGap = gap; best = ci; }
      });
      if (best !== -1) used.add(best);
      return { time: r.time, uri: r.uri, call: best, inferred: "" };
    });
    const list = calls || [];
    const take = (row, ci, how) => { row.call = ci; row.inferred = how; used.add(ci); };

    // Start of the extract: the oldest URI -> the first call with a Request body and no URI
    // logged before the first "request begin".
    if (out.length && out[0].call === -1) {
      const firstBegun = list.findIndex((c) => c.begun);
      const end = firstBegun === -1 ? list.length : firstBegun;
      for (let ci = 0; ci < end; ci++) {
        const c = list[ci];
        if (used.has(ci) || norm(c.uri) || !String(c.request.body || "").trim()) continue;
        take(out[0], ci, "request");
        break;
      }
    }

    // End of the extract: the last call with a Response (status or body) and no URI logged
    // after the last "response end".
    let endCall = -1;
    let lastEnded = -1;
    list.forEach((c, ci) => { if (c.complete.response) lastEnded = ci; });
    for (let ci = list.length - 1; ci > lastEnded; ci--) {
      const c = list[ci];
      if (used.has(ci) || norm(c.uri)) continue;
      if (!String(c.status || "").trim() && !String(c.response.body || "").trim()) continue;
      endCall = ci;
      break;
    }
    const last = out.length ? out[out.length - 1] : null;
    const startRow = out.length && out[0].inferred === "request" ? out[0] : null;
    if (endCall !== -1 && last && last.call === -1) {
      // Another URI is still missing too: the newest one gets that Response.
      take(last, endCall, "response");
    } else if (startRow) {
      // Only the first URI was missing: its Request is at the start of the extract and its
      // Response comes later. Join the last call that has a Response and no URI (logged after
      // the first URI's call, not started by "request begin") into it; see joinCalls.
      for (let ci = list.length - 1; ci > startRow.call; ci--) {
        const c = list[ci];
        if (used.has(ci) || norm(c.uri) || c.begun) continue;
        if (!String(c.status || "").trim() && !String(c.response.body || "").trim()) continue;
        startRow.join = ci;
        used.add(ci);
        break;
      }
    }
    return out;
  }

  /*
   * Applies the joins mapUris found: the Response call at the end of the extract is moved
   * into the Request call at the start, so the first URI has one call with both sides.
   * Returns { calls, mapped } with indexes updated; issues (from parseEvents) are updated too.
   */
  function joinCalls(calls, mapped, issues) {
    // Only the first URI can have a join.
    const m = (mapped || []).find((x) => x.join != null && x.call !== -1);
    if (!m) return { calls, mapped };
    const ai = m.call, bi = m.join;
    const a = calls[ai], b = calls[bi];
    const ref = Object.assign({}, a.ref);
    ref.seqFirst = a.ref.seqFirst != null ? a.ref.seqFirst : b.ref.seqFirst;
    ref.seqLast = Math.max(a.ref.seqLast != null ? a.ref.seqLast : -Infinity, b.ref.seqLast != null ? b.ref.seqLast : -Infinity);
    if (!isFinite(ref.seqLast)) ref.seqLast = null;
    ref.timeFirst = a.ref.timeFirst || b.ref.timeFirst;
    ref.timeLast = b.ref.timeLast || a.ref.timeLast;
    for (const k of ["countries", "sessionIds", "spanIds", "hosts", "sources"]) {
      ref[k] = a.ref[k].concat(b.ref[k].filter((v) => !a.ref[k].includes(v)));
    }
    const endTime = !isNaN(b.endTime) ? b.endTime : a.endTime;
    // The first URI's Request is kept (gaps filled from the later call); the later call's
    // Response is used where it has one. All lines are kept, in Sequence order.
    const pick = (x, y) => (String(x || "").trim() ? x : y);
    const bResp = String(b.status || "").trim() || String(b.response.body || "").trim();
    const resp = bResp ? b : a;
    let pairs = a.lines.map((l, k) => [l, a.lineSeq[k]]).concat(b.lines.map((l, k) => [l, b.lineSeq[k]]));
    if (pairs.every((x) => x[1] != null)) pairs = pairs.map((x, k) => [x, k]).sort((x, y) => x[0][1] - y[0][1] || x[1] - y[1]).map((x) => x[0]);
    const joined = Object.assign({}, a, {
      method: pick(a.method, b.method),
      request: { headers: pick(a.request.headers, b.request.headers), body: pick(a.request.body, b.request.body) },
      status: pick(resp.status, a.status), statusText: pick(resp.statusText, a.statusText),
      response: {
        headers: pick(resp.response.headers, a.response.headers || b.response.headers),
        body: pick(resp.response.body, a.response.body || b.response.body),
      },
      complete: { request: a.complete.request || b.complete.request, response: a.complete.response || b.complete.response },
      lines: pairs.map((x) => x[0]), lineSeq: pairs.map((x) => x[1]),
      issues: a.issues.concat(b.issues), endTime, ref, joined: true,
      durationMs: !isNaN(a.startTime) && !isNaN(endTime) ? endTime - a.startTime : null,
    });
    // New indexes: the end call is removed; whatever pointed at it now points at the joined call.
    const index = (i) => (i === -1 ? -1 : i === bi ? (ai < bi ? ai : ai - 1) : i > bi ? i - 1 : i);
    for (const x of mapped) { x.call = index(x.call); delete x.join; }
    m.inferred = "request+response";
    for (const x of issues || []) x.call = index(x.call);
    const out = calls.map((c, i) => (i === ai ? joined : c)).filter((_, i) => i !== bi);
    return { calls: out, mapped };
  }

  /*
   * Sequence diagram from the API list rows (Application Trace): [{ Sequence, _time, Country,
   * SessionId, Direction, API }] in log order. Direction "A -> B" is an arrow from A to B
   * labelled with the API; "B" alone is an arrow from "Caller". Each call gets a dashed response
   * arrow back, placed where the call ends (after the calls its target makes). Sessions are kept
   * together, in the order they first appear, each under a divider "Session <n> · <first API name>"
   * (no Session Ids in the diagram).
   * Returns { uml (PlantUML text), participants: [name],
   *   steps: [{ divider } | { from, to, label, response? }] }.
   */
  function apiSequence(rows) {
    const val = (r, k) => {
      const v = r ? (Array.isArray(r[k]) ? r[k][0] : r[k]) : "";
      return v == null ? "" : String(v).replace(/[\r\n]+/g, " ").trim();
    };
    const order = [];
    const bySession = new Map();
    for (const r of rows || []) {
      const sid = val(r, "SessionId");
      if (!bySession.has(sid)) { bySession.set(sid, []); order.push(sid); }
      bySession.get(sid).push(r);
    }
    const participants = [];
    const alias = (name) => {
      if (!participants.includes(name)) participants.push(name);
      return "P" + (participants.indexOf(name) + 1);
    };
    const steps = [];
    const body = [];
    // A short name for a session: the last part of its first API path that is not an id
    // (numbers, long hex, UUID), e.g. "/aa/bb/api/apply?x=1" -> "apply".
    const apiName = (api) => {
      const parts = String(api || "").split(/[?#]/)[0].split("/").filter(Boolean);
      for (let k = parts.length - 1; k >= 0; k--) {
        const p = parts[k];
        if (!/^\d+$/.test(p) && !/^[0-9a-f]{12,}$/i.test(p) && !/^[0-9a-f]{8}-[0-9a-f-]{27}$/i.test(p)) return p;
      }
      return "";
    };
    order.forEach((sid, n) => {
      const name = apiName(val(bySession.get(sid)[0], "API"));
      const divider = "Session " + (n + 1) + (name ? " · " + name : "");
      steps.push({ divider });
      body.push("== " + divider + " ==");
      // Calls still open (their target may call further). A new call from X first returns
      // the open calls made after the one into X; the session's end returns all of them.
      const open = [];
      const respond = (c) => {
        steps.push({ from: c.to, to: c.from, label: c.label, response: true });
        body.push(alias(c.to) + " --> " + alias(c.from) + " : " + c.label);
      };
      for (const r of bySession.get(sid)) {
        const dir = val(r, "Direction");
        const m = /^(.*?)\s*->\s*(.*)$/.exec(dir);
        const from = (m ? m[1] : "").trim() || "Caller";
        const to = (m ? m[2] : dir).trim() || "Service";
        const label = val(r, "API") || "(no API)";
        if (open.some((c) => c.to === from)) {
          while (open[open.length - 1].to !== from) respond(open.pop());
        } else {
          while (open.length) respond(open.pop());
        }
        steps.push({ from, to, label });
        body.push(alias(from) + " -> " + alias(to) + " : " + label);
        open.push({ from, to, label });
      }
      while (open.length) respond(open.pop());
    });
    // maxMessageSize: PlantUML wraps long API labels instead of making the picture very wide.
    const uml = ["@startuml", "autonumber", "skinparam maxMessageSize 60"]
      .concat(participants.map((p, i) => 'participant "' + p.replace(/"/g, "'") + '" as P' + (i + 1)))
      .concat(body.length ? [""] : [], body, ["@enduml"]);
    return { uml: uml.join("\n"), participants, steps };
  }

  // "200 OK" -> "2xx" etc., for colouring and counts.
  function statusClass(status) {
    const m = /^\s*(\d)\d\d\b/.exec(String(status || ""));
    return m ? m[1] + "xx" : "";
  }

  // Overall performance rows from the timing search (Endpoint, startTime, endTime, diffTime).
  // Fields are picked by name, case-insensitively, else by position among non-internal fields.
  // diffTime falls back to endTime - startTime. Rows keep Splunk's order sorted by start.
  function num(v) {
    const s = String(Array.isArray(v) ? v[0] : v == null ? "" : v).trim();
    return s !== "" && isFinite(s) ? Number(s) : null;
  }
  function perfRows(results, fields) {
    const pub = (fields || []).filter((f) => f[0] !== "_");
    const find = (name, pos) => (fields || []).find((f) => f.toLowerCase() === name.toLowerCase()) || pub[pos];
    const fE = find("Endpoint", 0), fS = find("startTime", 1), fEnd = find("endTime", 2), fD = find("diffTime", 3);
    const rows = (results || []).map((row, i) => {
      const ep = row[fE];
      const start = num(row[fS]), end = num(row[fEnd]);
      let diff = num(row[fD]);
      if (diff == null && start != null && end != null) diff = end - start;
      return { i, endpoint: String(Array.isArray(ep) ? ep[0] : ep == null ? "" : ep), start, end, diff };
    });
    rows.sort((a, b) => (a.start == null ? Infinity : a.start) - (b.start == null ? Infinity : b.start) || a.i - b.i);
    return rows;
  }
  function perfStats(rows) {
    const d = rows.map((r) => r.diff).filter((x) => x != null);
    if (!d.length) return { count: rows.length, timed: 0, total: 0, avg: null, min: null, max: null, slowest: -1 };
    const total = d.reduce((a, b) => a + b, 0);
    const max = Math.max.apply(null, d);
    return {
      count: rows.length, timed: d.length, total, avg: total / d.length,
      min: Math.min.apply(null, d), max, slowest: rows.findIndex((r) => r.diff === max),
    };
  }
  // Epoch text: > 1e12 is ms, > 1e9 is seconds; anything else is shown as is.
  function epochMs(n) {
    if (n == null) return null;
    if (n > 1e12) return n;
    if (n > 1e9) return n * 1000;
    return null;
  }

  /*
   * Compare API: the JSON body of a log message, e.g. "[AUDIT] Request body: {...}" or a whole
   * raw log line. Returns { text, body } (text = the words before the body), body "" when none.
   */
  function messageBody(msg) {
    let m = String(msg == null ? "" : msg).trim();
    const line = parseLine(m);
    if (line) m = line.message;
    m = core(m);
    const named = bodyOf(m);
    let start = named ? m.lastIndexOf(named.body) : -1;
    if (start < 0 || !/^[[{]/.test(m.slice(start))) start = m.search(/[[{]/);
    const end = Math.max(m.lastIndexOf("}"), m.lastIndexOf("]")); // drops text after the JSON, e.g. "{...}_"
    if (start < 0 || end <= start) return { text: m, body: "" };
    return { text: m.slice(0, start).trim().replace(/\s*:$/, ""), body: m.slice(start, end + 1) };
  }

  // Parse a logged body as JSON (with the same quote repair as formatBody); null when it is not JSON.
  function parseJson(s) {
    s = String(s || "").trim();
    if (!s || (s[0] !== "{" && s[0] !== "[")) return null;
    try { return JSON.parse(s); } catch (e) { /* try repair */ }
    try { return JSON.parse(s.replace(/:\s*"\{/g, ":{").replace(/\}"(?=\s*[,}\]])/g, "}")); } catch (e) { return null; }
  }

  // Leaf values by path: {"a":{"b":[1,{"c":2}]}} -> { "a.b[0]": 1, "a.b[1].c": 2 }.
  function flatten(v, path, out) {
    if (Array.isArray(v)) {
      if (!v.length) out[path || "(body)"] = "[]";
      v.forEach((x, i) => flatten(x, path + "[" + i + "]", out));
    } else if (v && typeof v === "object") {
      const keys = Object.keys(v);
      if (!keys.length) out[path || "(body)"] = "{}";
      for (const k of keys) flatten(v[k], path ? path + "." + k : k, out);
    } else {
      out[path || "(body)"] = typeof v === "string" ? v : JSON.stringify(v);
    }
    return out;
  }

  /*
   * Field-by-field comparison of bodies (JSON text). Returns
   * { json: [bool per body], rows: [{ path, values: [string | undefined per body], same }] }
   * with the paths in first-seen order; same = every body has the field with the same value.
   */
  function compareBodies(bodies) {
    const flat = bodies.map((b) => {
      const v = parseJson(b);
      return v == null ? null : flatten(v, "", {});
    });
    const paths = [];
    const seen = new Set();
    for (const f of flat) for (const k of Object.keys(f || {})) if (!seen.has(k)) { seen.add(k); paths.push(k); }
    const rows = paths.map((path) => {
      const values = flat.map((f) => (f && Object.prototype.hasOwnProperty.call(f, path) ? f[path] : undefined));
      // Only the JSON bodies are compared; a missing field is a difference.
      const vals = values.filter((x, i) => flat[i]);
      return { path, values, same: vals.every((x) => x !== undefined && x === vals[0]) };
    });
    return { json: flat.map((f) => f != null), rows };
  }

  /*
   * Compare API columns: the messages of each session, Request and Response paired by
   * Session Id. ids: the sessions in display order; bySide: { request: [rows], response: [rows] }
   * (rows { SessionId, Message }, a side left out = not compared). The k-th request of a session
   * goes with its k-th response. Returns [{ sid, k, count, parts: { side: { text, body, message } | null } }]
   * and sessions without any message get no column.
   */
  function compareColumns(ids, bySide) {
    const sides = Object.keys(bySide);
    const val = (v) => String((Array.isArray(v) ? v[0] : v) == null ? "" : Array.isArray(v) ? v[0] : v);
    const msgs = {};
    for (const side of sides) {
      msgs[side] = {};
      for (const row of bySide[side] || []) {
        const sid = val(row.SessionId);
        (msgs[side][sid] = msgs[side][sid] || []).push(val(row.Message));
      }
    }
    const cols = [];
    for (const sid of ids) {
      const count = Math.max(0, ...sides.map((side) => (msgs[side][sid] || []).length));
      for (let k = 0; k < count; k++) {
        const parts = {};
        for (const side of sides) {
          const m = (msgs[side][sid] || [])[k];
          parts[side] = m == null ? null : Object.assign({ message: m }, messageBody(m));
        }
        cols.push({ sid, k, count, parts });
      }
    }
    return cols;
  }

  const api = { parseLine, parseEvents, normLevel, formatBody, mapUris, joinCalls, apiSequence, messageBody, parseJson, compareBodies, compareColumns, statusClass, perfRows, perfStats, epochMs };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.OAOZTrace = api;
})(typeof window !== "undefined" ? window : this);
