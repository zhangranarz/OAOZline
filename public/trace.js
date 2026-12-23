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

  function parseLine(text) {
    const m = LINE_RE.exec(String(text).replace(/\s+$/, ""));
    if (!m) return null;
    return { ts: m[1], thread: m[2], level: m[3], app: m[4], traceId: m[5], spanId: m[6], logger: m[7], message: m[8] };
  }

  const first = (v) => (Array.isArray(v) ? v[0] : v);

  // A line without the usual prefix (e.g. the message of a JSON log) still counts when it
  // is a RequestLogging message; it is grouped by country instead of trace/span id.
  function parseBare(text, country) {
    const msg = String(text).trim();
    if (!MARK_RE.test(msg) && !FIELD_RE.test(msg) && !BODY_RE.test(msg)) return null;
    return { ts: "", thread: "", level: "", app: country || "", traceId: "", spanId: country || "", logger: "", message: msg };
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
      raw.split(/\r?\n/).forEach((text, lineIndex) => {
        if (!text.trim()) return;
        lines.push({ text, time: t, seq, evIndex, lineIndex, parsed: parseLine(text) || parseBare(text, country) });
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
        phase: "request", complete: { request: false, response: false }, lines: [],
      };
      calls.push(call);
      return call;
    }

    for (const line of lines) {
      const p = line.parsed;
      if (!p) { unmatched++; continue; }
      const key = p.traceId + "|" + p.spanId;
      const msg = p.message.trim();
      let call = open[key];

      const mark = MARK_RE.exec(msg);
      if (mark) {
        const part = mark[1].toLowerCase();
        const begin = mark[2].toLowerCase() === "begin";
        if (begin && part === "request") {
          call = open[key] = newCall(p, line);
        } else if (begin && part === "response") {
          if (!call || call.phase === "response") call = open[key] = newCall(p, line);
          call.phase = "response";
        } else if (call) {
          call.complete[part] = true;
          if (part === "response") delete open[key]; // call finished
        }
        if (call) { call.lines.push(line.text); if (!isNaN(line.time)) call.endTime = line.time; }
        continue;
      }

      const field = FIELD_RE.exec(msg);
      const body = BODY_RE.exec(msg);
      if (!field && !body) { unmatched++; continue; }
      if (!call) call = open[key] = newCall(p, line); // log started mid-call (e.g. max results)
      call.lines.push(line.text);
      if (!isNaN(line.time)) call.endTime = line.time;

      if (body) {
        const part = body[1].toLowerCase() === "response" ? "response" : "request";
        call[part].body = body[2];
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
    return { calls, lines: lines.length, unmatched };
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
   * Returns rows oldest first: [{ time, uri, call }] where call is a calls index or -1.
   */
  function mapUris(items, calls) {
    const norm = (u) => String(u || "").trim();
    const rows = (items || []).map((it, i) => ({ time: it.time, uri: norm(it.uri), i }))
      .filter((r) => r.uri)
      .sort((a, b) => {
        const ta = isNaN(a.time) ? 0 : a.time;
        const tb = isNaN(b.time) ? 0 : b.time;
        return ta !== tb ? ta - tb : b.i - a.i; // Splunk lists newest first
      });
    const used = new Set();
    return rows.map((r) => {
      let best = -1;
      let bestGap = Infinity;
      (calls || []).forEach((c, ci) => {
        if (used.has(ci) || norm(c.uri) !== r.uri) return;
        const gap = isNaN(r.time) || isNaN(c.startTime) ? ci : Math.abs(c.startTime - r.time);
        if (gap < bestGap) { bestGap = gap; best = ci; }
      });
      if (best !== -1) used.add(best);
      return { time: r.time, uri: r.uri, call: best };
    });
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

  const api = { parseLine, parseEvents, formatBody, mapUris, statusClass, perfRows, perfStats, epochMs };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.OAOZTrace = api;
})(typeof window !== "undefined" ? window : this);
