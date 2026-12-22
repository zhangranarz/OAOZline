"use strict";
/*
 * Splunk query builder. Pure functions, usable in the browser (window.OAOZSplunk)
 * and in Node tests (module.exports).
 */
(function (root) {
  const DEFAULT_CONFIG = {
    index: "",
    earliest: "-24h",
    latest: "now",
    from: "", // custom range (earliest === "custom"): "YYYY-MM-DDTHH:MM[:SS]" as typed, Splunk user's time zone
    to: "",
    terms: [""], // extra search terms (e.g. the Session ID); each is quoted, all must match (AND)
    // URI list query: base query + terms + uriTerms + uriPipeline
    uriEnabled: true,
    uriTerms: ["/api/", "URI"],
    uriPipeline: '| rex field=_raw "(?i)\\bURI\\s*:\\s*(?<URI>https?://[^\\s\\]\\}\\"]+)" | table _time URI',
    // Overall performance query: base query + terms + perfTerms + perfPipeline
    perfEnabled: true,
    perfTerms: ["startTime::", "endTime::", "diffTime in ms::"],
    perfPipeline: '| rex field=_raw "(?<Endpoint>/\\S+)\\s*\\|\\s*startTime::\\s*(?<startTime>\\d+)\\s+endTime::\\s*(?<endTime>\\d+)\\s+diffTime in ms::\\s*(?<diffTime>\\d+)" | table Endpoint startTime endTime diffTime',
    sources: [
      { enabled: true, country: "SG", source: "/var/sg/log/pods/spl-banking-*log" },
      { enabled: false, country: "MY", source: "/var/my/log/pods/spl-banking-*log" },
    ],
  };

  // Value inside a double-quoted Splunk string: escape backslash and quote.
  function quote(value) {
    return '"' + String(value).replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"';
  }

  const CUSTOM = "custom";

  // "2026-12-22T09:30" or "2026-12-22T09:30:15" (datetime-local) -> "12/22/2026:09:30:00",
  // Splunk's default time format. "" when empty or not a valid date and time.
  function splunkTime(value) {
    const m = /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2}))?/.exec(String(value || "").trim());
    if (!m) return "";
    const [, y, mo, d, h, mi, s] = m;
    const dt = new Date(Date.UTC(+y, +mo - 1, +d, +h, +mi, +(s || 0)));
    if (dt.getUTCMonth() !== +mo - 1 || dt.getUTCDate() !== +d || +h > 23 || +mi > 59 || +(s || 0) > 59) return "";
    return mo + "/" + d + "/" + y + ":" + h + ":" + mi + ":" + (s || "00");
  }

  // Problem with a custom range, or "" when fine (or not custom).
  function rangeProblem(config) {
    if (String(config.earliest || "").trim() !== CUSTOM) return "";
    const from = splunkTime(config.from), to = splunkTime(config.to);
    if (!from && !to) return "Enter a From or To time for the custom time range.";
    if (String(config.from || "").trim() && !from) return "The From time is not a valid date and time.";
    if (String(config.to || "").trim() && !to) return "The To time is not a valid date and time.";
    // "MM/DD/YYYY:HH:MM:SS" -> "YYYYMMDDHHMMSS" so the two can be compared as text.
    const key = (t) => t.slice(6, 10) + t.slice(0, 2) + t.slice(3, 5) + t.slice(11).replace(/:/g, "");
    if (from && to && key(from) >= key(to)) return "The From time must be before the To time.";
    return "";
  }

  function activeSources(config) {
    return (config.sources || [])
      .filter((s) => s && s.enabled !== false && String(s.source || "").trim() !== "")
      .map((s) => String(s.source).trim());
  }

  // Non-empty terms, trimmed, with one pair of surrounding quotes removed
  // (so typing "ERROR" or ERROR gives the same result).
  function activeTerms(config) {
    return (config.terms || [])
      .map((t) => String(t == null ? "" : t).trim().replace(/^"(.*)"$/, "$1").trim())
      .filter((t) => t !== "");
  }

  function buildQuery(config) {
    const parts = [];
    const index = String(config.index || "").trim();
    if (index) parts.push("index=" + quote(index));

    const sources = activeSources(config);
    if (sources.length === 1) {
      parts.push("source=" + quote(sources[0]));
    } else if (sources.length > 1) {
      parts.push("(" + sources.map((s) => "source=" + quote(s)).join(" OR ") + ")");
    }

    const earliest = String(config.earliest || "").trim();
    const latest = String(config.latest || "").trim();
    if (earliest === CUSTOM) {
      const from = splunkTime(config.from), to = splunkTime(config.to);
      if (from) parts.push("earliest=" + quote(from));
      if (to) parts.push("latest=" + quote(to));
    } else {
      if (earliest) parts.push("earliest=" + earliest);
      if (earliest && latest && latest !== "now") parts.push("latest=" + latest);
    }

    for (const term of activeTerms(config)) parts.push(quote(term));

    return parts.join(" ");
  }

  /*
   * URI list query: the extract query plus the URI terms (quoted like the extra
   * terms) and the pipeline appended as typed ("| " added if missing).
   * Empty when no source is selected.
   */
  function buildExtraQuery(config, termsKey, pipeKey) {
    const base = buildQuery(Object.assign({}, config, {
      terms: [].concat(config.terms || [], config[termsKey] || []),
    }));
    if (!activeSources(config).length) return "";
    let pipe = String(config[pipeKey] || "").trim();
    if (pipe && pipe[0] !== "|") pipe = "| " + pipe;
    return pipe ? base + " " + pipe : base;
  }

  function buildUriQuery(config) {
    return buildExtraQuery(config, "uriTerms", "uriPipeline");
  }

  // Overall performance query, built the same way as the URI list query.
  function buildPerfQuery(config) {
    return buildExtraQuery(config, "perfTerms", "perfPipeline");
  }

  // Parse a Splunk URL; returns a URL object for http(s) with a host, else null.
  function checkUrl(value) {
    try {
      const u = new URL(String(value || "").trim());
      return (u.protocol === "https:" || u.protocol === "http:") && u.hostname ? u : null;
    } catch (e) {
      return null;
    }
  }

  function clone(obj) {
    return JSON.parse(JSON.stringify(obj));
  }

  const api = { DEFAULT_CONFIG, quote, activeSources, activeTerms, buildQuery, buildUriQuery, buildPerfQuery, splunkTime, rangeProblem, checkUrl, clone };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.OAOZSplunk = api;
})(typeof window !== "undefined" ? window : this);
