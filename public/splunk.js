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
    searchBy: "terms", // API Trace: "terms" = the extra search terms, "session" = the Session Ids
    terms: [""], // extra search terms (e.g. the Session ID); each is quoted, all must match (AND)
    sessionIds: [""], // searchBy "session": each is quoted, any can match (OR), then where in(SessionId, ...)
    sessionTerms: [""], // Session Id search (Application Trace): each is quoted, any can match (OR)
    apiTerms: ["/api"], // API list search (Application Trace): each is quoted, all must match;
                        // "a OR b" in one term = ("a" OR "b")
    // API markers (API list): a line with any of the terms (OR-ed) is an API call; each marker's
    // rex takes the API path from the Message (blank rex = built from the term, see markerRex)
    // and API = the first one found, in this order.
    apiMarkers: [
      { term: "URI", rex: '(?i)\\bURI\\s*:\\s*https?://[^/]+(?<URI_API>/[^\\s\\]\\}\\",]+)' },
      { term: "URL=", rex: "" },
      { term: "Pattern=", rex: "" },
      { term: "requestUri =", rex: "" },
    ],
    apiEval: "", // the "| eval API=..." line as edited; blank = built from the markers (apiEvalLine)
    compareTerms: ["Request body"], // Compare API, Request (Application Trace): each is quoted, all must match
    compareResponseTerms: ["Response body"], // Compare API, Response: each is quoted, all must match
    compareSide: "request", // what Application Analysis compares: "request", "response" or "both"
    webApiPattern: "^/bb/api/{countries}/", // API list: regex on API ({countries} = the selected countries in
                                           // small letters, e.g. (sg|my)); a match gets webApiLabel,
    webApiLabel: "WEB -> BE",      // else beApiPrefix + the service name in capitals
    beApiPrefix: "BE -> ",         // kept as typed ("" = the service name only)
    // URI list query (API Trace): base search + terms + uriTerms + the URI markers (OR-ed); each
    // marker's rex takes the URI from the Message (blank = built from the term) and URI = the
    // first one found (uriEval edits that line). The URI marker keeps the whole URL, as the
    // calls log it; the others give the path.
    uriEnabled: true,
    uriTerms: ["/api/"],
    uriMarkers: [
      { term: "URI", rex: '(?i)\\bURI\\s*:\\s*(?<URI_URI>https?://[^\\s\\]\\}\\",]+)' },
      { term: "URL=", rex: "" },
      { term: "Pattern=", rex: "" },
      { term: "requestUri =", rex: "" },
    ],
    uriEval: "",
    // Overall performance query: base query + terms + perfTerms + perfPipeline
    perfEnabled: true,
    perfTerms: ["startTime::", "endTime::", "diffTime in ms::"],
    perfPipeline: '| rex field=_raw "(?<Endpoint>/\\S+)\\s*\\|\\s*startTime::\\s*(?<startTime>\\d+)\\s+endTime::\\s*(?<endTime>\\d+)\\s+diffTime in ms::\\s*(?<diffTime>\\d+)" | table Endpoint startTime endTime diffTime',
    // Country rows. pattern: regex matched against source to tell the country apart
    // (blank = the source path itself). raw: true = the log line is _raw; false = the
    // event is JSON, the line is in jsonMessageField and the order in jsonSequenceField.
    sources: [
      { enabled: true, country: "SG", source: "/var/sg/log/pods/spl-banking-*log", pattern: "/sg/", raw: true },
      { enabled: false, country: "MY", source: "/var/my/log/pods/spl-banking-*log", pattern: "/my/", raw: true },
      { enabled: false, country: "TH", source: "/var/th/log/pods/spl-banking-*log", pattern: "/th/", raw: false },
    ],
    jsonMessageField: "message",
    jsonSequenceField: "sequence",
    // SessionId / SpanId: from the JSON fields (JSON rows) or, for raw lines, from
    // "[<app>] [<32 hex>] [<16 hex>]". rawApp blank = any app name.
    jsonTraceField: "traceId",
    jsonSpanField: "spanId",
    rawApp: "",
    jsonLevelField: "level", // Level of JSON rows (ERROR / WARN lines in API Analysis)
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

  // Selected rows with a source, trimmed: [{ country, source, pattern, raw }].
  function activeRows(config) {
    return (config.sources || [])
      .filter((s) => s && s.enabled !== false && String(s.source || "").trim() !== "")
      .map((s) => ({
        country: String(s.country || "").trim(),
        source: String(s.source).trim(),
        pattern: String(s.pattern || "").trim(),
        raw: s.raw !== false,
      }));
  }

  function activeSources(config) {
    return activeRows(config).map((r) => r.source);
  }

  // Non-empty terms, trimmed, with one pair of surrounding quotes removed
  // (so typing "ERROR" or ERROR gives the same result).
  function activeTerms(config) {
    return (config.terms || [])
      .map((t) => String(t == null ? "" : t).trim().replace(/^"(.*)"$/, "$1").trim())
      .filter((t) => t !== "");
  }

  // Session Ids to search for (searchBy "session"), trimmed, without quotes and duplicates.
  function activeSessionIds(config) {
    if (config.searchBy !== "session") return [];
    return [...new Set(activeTerms({ terms: config.sessionIds }))];
  }

  // Search part only: index, sources, time range and quoted terms (or the Session Ids, any can match).
  function buildSearch(config) {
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

    const ids = activeSessionIds(config);
    if (ids.length) parts.push(ids.length === 1 ? quote(ids[0]) : "(" + ids.map(quote).join(" OR ") + ")");
    for (const term of activeTerms(config)) parts.push(quote(term));

    return parts.join(" ");
  }

  // spath path: bare when simple, else quoted.
  function spathPath(p) {
    return /^[\w.{}@-]+$/.test(p) ? p : quote(p);
  }

  // SessionId / SpanId from the raw line "[<app>] [<32 hex>] [<16 hex>]", as the text inside
  // a Splunk rex string (single backslashes kept, quotes escaped). rawApp blank = any app.
  function sessionIdRex(config, noSpan) {
    const app = String(config.rawApp || "").trim();
    const appRe = app ? app.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") : "[^\\]]+";
    const span = noSpan ? "" : "\\s+\\[(?<RawSpanId>[a-fA-F0-9]{16})\\]";
    return ("\\[" + appRe + "\\]\\s+\\[(?<RawSessionId>[a-fA-F0-9]{32})\\]" + span).replace(/"/g, '\\"');
  }

  /*
   * Analysis pipeline built from the country rows: tags each event with its Country,
   * takes the log line from _raw (raw rows) or from the JSON message field (JSON rows),
   * orders the events and numbers them. Empty when no source is selected.
   */
  // "| eval Country=case(...)" from the country rows (pattern on source, else the source path).
  const rowLabel = (r) => r.country || r.source;
  function countryEval(rows) {
    const test = (r) => r.pattern
      ? "match(source," + quote(r.pattern) + ")"
      : "like(source," + quote(r.source.replace(/\*/g, "%")) + ")";
    return "| eval Country=case(" + rows.map((r) => test(r) + ", " + quote(rowLabel(r))).join(", ") + ', true(), "Other")';
  }

  // Countries whose events are JSON (Raw message: No), and the eval test for them.
  function jsonCountries(rows) {
    const json = [];
    rows.forEach((r) => { if (!r.raw && !json.includes(rowLabel(r))) json.push(rowLabel(r)); });
    return json;
  }
  const isJsonTest = (json) => (json.length === 1 ? "Country=" + quote(json[0]) : "in(Country, " + json.map(quote).join(", ") + ")");

  function buildPipeline(config) {
    const rows = activeRows(config);
    if (!rows.length) return "";
    const label = rowLabel;
    const p = [countryEval(rows)];

    const json = [];
    rows.forEach((r) => { if (!r.raw && !json.includes(label(r))) json.push(label(r)); });
    const traceField = String(config.jsonTraceField || "").trim();
    const spanField = String(config.jsonSpanField || "").trim();
    const idRex = sessionIdRex(config);
    const levelField = String(config.jsonLevelField || "").trim();
    const sids = activeSessionIds(config);
    const ids = (withJson) => {
      if (withJson && traceField) p.push("| spath path=" + spathPath(traceField) + " output=JsonTraceId");
      if (withJson && spanField) p.push("| spath path=" + spathPath(spanField) + " output=JsonSpanId");
      p.push('| rex field=_raw "' + idRex + '"');
      p.push("| eval SessionId=" + (withJson && traceField ? "coalesce(RawSessionId, JsonTraceId)" : "RawSessionId"));
      p.push("| eval SpanId=" + (withJson && spanField ? "coalesce(RawSpanId, JsonSpanId)" : "RawSpanId"));
      // Level: "<time> [<thread>] <level> [" at the start of the log line, else the JSON field.
      if (withJson && levelField) p.push("| spath path=" + spathPath(levelField) + " output=JsonLevel");
      p.push('| rex field=Message "^\\S+\\s+\\[[^\\]]*\\]\\s+(?<RawLevel>[A-Za-z]+)\\s+\\["');
      p.push("| eval Level=upper(" + (withJson && levelField ? "coalesce(RawLevel, JsonLevel)" : "RawLevel") + ")");
      // Search by Session Id: only the lines of those sessions (not lines that just mention the id).
      if (sids.length) p.push("| where in(SessionId, " + sids.map(quote).join(", ") + ")");
    };
    if (json.length) {
      const isJson = json.length === 1 ? "Country=" + quote(json[0]) : "in(Country, " + json.map(quote).join(", ") + ")";
      const msgField = String(config.jsonMessageField || "").trim() || "message";
      const seqField = String(config.jsonSequenceField || "").trim();
      if (seqField) p.push("| spath path=" + spathPath(seqField) + " output=LogSequence");
      p.push("| spath path=" + spathPath(msgField) + " output=JsonMessage");
      if (seqField) p.push("| eval LogSequence=tonumber(LogSequence)");
      p.push("| eval Message=if(" + isJson + ", coalesce(JsonMessage, _raw), _raw)");
      ids(true);
      if (seqField) {
        p.push("| eval SortSequence=if(" + isJson + ", LogSequence, null())");
        p.push("| sort 0 _time SortSequence source _cd");
      } else {
        p.push("| sort 0 _time source _cd");
      }
    } else {
      p.push("| eval Message=_raw");
      ids(false);
      p.push("| sort 0 _time source _cd");
    }
    p.push("| streamstats count as Sequence");
    p.push("| table Sequence _time Country Level SessionId SpanId host source Message");
    return p.join("\n");
  }

  // Log extract query: the search plus the analysis pipeline, one pipe per line.
  function buildQuery(config) {
    const search = buildSearch(config.searchBy === "session" ? Object.assign({}, config, { terms: [] }) : config);
    const pipe = buildPipeline(config);
    return search && pipe ? search + "\n" + pipe : search;
  }

  /*
   * URI list query: the extract query plus the URI terms (quoted like the extra
   * terms) and the pipeline appended as typed ("| " added if missing).
   * Empty when no source is selected.
   */
  function buildExtraQuery(config, termsKey, pipeKey) {
    const base = buildSearch(Object.assign({}, config, {
      terms: [].concat(config.searchBy === "session" ? [] : config.terms || [], config[termsKey] || []),
    }));
    if (!activeSources(config).length) return "";
    let pipe = String(config[pipeKey] || "").trim();
    if (pipe && pipe[0] !== "|") pipe = "| " + pipe;
    return pipe ? base + " " + pipe : base;
  }

  /*
   * URI list query (API Trace): the search part with the terms (or Session Ids) and the URI
   * terms, the URI markers OR-ed on the next line, then the URI from the Message by each
   * marker's rex, URI = the first found, one row per URI line. Empty when no source is selected.
   */
  function buildUriQuery(config) {
    if (!activeSources(config).length) return "";
    const base = buildSearch(Object.assign({}, config, {
      terms: [].concat(config.searchBy === "session" ? [] : config.terms || [], config.uriTerms || []),
    }));
    const markers = uriMarkers(config);
    const p = [base];
    const g = markerGroup(markers);
    if (g) p.push(g);
    const msgField = String(config.jsonMessageField || "").trim();
    if (msgField) p.push("| spath path=" + spathPath(msgField) + " output=JsonMessage");
    p.push("| eval Message=" + (msgField ? "coalesce(JsonMessage, _raw)" : "_raw"));
    for (const m of markers) p.push('| rex field=Message "' + m.rex + '"');
    p.push(uriEvalLine(config));
    p.push("| where isnotnull(URI)");
    p.push("| table _time URI");
    return p.join("\n");
  }

  // Overall performance query, built the same way as the URI list query.
  function buildPerfQuery(config) {
    return buildExtraQuery(config, "perfTerms", "perfPipeline");
  }

  /*
   * Session Id list (Application Trace): the search part (index, sources, time range), the
   * session terms OR-ed on the next line, then SessionId from the raw line or the JSON trace
   * field, one row per SessionId. Empty when no source is selected or no term is given.
   */
  function buildSessionQuery(config) {
    const terms = activeTerms({ terms: config.sessionTerms });
    if (!activeSources(config).length || !terms.length) return "";
    const search = buildSearch(Object.assign({}, config, { terms: [], searchBy: "terms" }));
    const traceField = String(config.jsonTraceField || "").trim();
    const p = [search, terms.length === 1 ? quote(terms[0]) : "(" + terms.map(quote).join(" OR ") + ")"];
    if (traceField) p.push("| spath path=" + spathPath(traceField) + " output=JsonTraceId");
    p.push('| rex field=_raw "' + sessionIdRex(config, true) + '"');
    p.push("| eval SessionId=" + (traceField ? "coalesce(RawSessionId, JsonTraceId)" : "RawSessionId"));
    p.push("| where isnotnull(SessionId)");
    p.push("| dedup SessionId");
    p.push("| table SessionId");
    return p.join("\n");
  }

  /*
   * API list (Application Trace): the API calls (URI lines) of the given sessions, in log
   * order, with the API path and its direction. sessionIds null = a placeholder for display.
   * Empty when no source is selected (or sessionIds is an empty list).
   */
  // A term with " OR " in it: each part quoted, any can match, e.g. ("URI" OR "URL=" OR "Pattern=").
  function orTerm(t) {
    const parts = t.split(/\s+OR\s+/).map((x) => x.trim().replace(/^"(.*)"$/, "$1")).filter(Boolean);
    return parts.length > 1 ? "(" + parts.map(quote).join(" OR ") + ")" : quote(parts[0] || t);
  }
  /*
   * The rex (as written between the quotes in SPL) for an API marker: its own rex when given,
   * else built from the term, e.g. "requestUri =" -> (?i)\brequestUri\s*=\s*(?<RequestUri_API>/...).
   * The separator is the term's last ":" or "=" ("URI" alone allows either).
   */
  function markerRex(m, suffix) {
    const own = String(m.rex == null ? "" : m.rex).trim();
    if (own) return own;
    const t = String(m.term == null ? "" : m.term).trim().replace(/^"(.*)"$/, "$1").trim();
    const sep = (/([:=])\s*$/.exec(t) || [])[1];
    const key = t.replace(/\s*[:=]\s*$/, "");
    const word = key.replace(/\W+/g, "");
    if (!word) return "";
    const esc = key.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/"/g, '\\"').replace(/\s+/g, "\\s+");
    return "(?i)" + (/^\w/.test(key) ? "\\b" : "") + esc + "\\s*" + (sep ? (sep === "=" ? "=" : ":") : "[:=]") + "\\s*" +
      "(?<" + word[0].toUpperCase() + word.slice(1) + (suffix || "_API") + ">/[^\\s\\]\\}\\\",]+)";
  }
  // Active API markers: [{ term, rex, field }] (field = the rex's first named group); rows with
  // neither a term nor a rex are left out.
  function listMarkers(list, suffix) {
    return (Array.isArray(list) ? list : [])
      .map((m) => {
        const term = String((m && m.term) == null ? "" : m.term).trim().replace(/^"(.*)"$/, "$1").trim();
        const rex = markerRex(m || {}, suffix);
        const field = (/\(\?<([A-Za-z_]\w*)>/.exec(rex) || [])[1] || "";
        return { term, rex, field };
      })
      .filter((m) => m.term || m.rex);
  }
  const apiMarkers = (config) => listMarkers(config.apiMarkers, "_API");
  const uriMarkers = (config) => listMarkers(config.uriMarkers, "_URI");
  // The markers' terms as one OR group (one term alone: just quoted); "" when none.
  function markerGroup(markers) {
    const ts = markers.map((m) => m.term).filter(Boolean);
    return ts.length > 1 ? "(" + ts.map(quote).join(" OR ") + ")" : ts.length ? quote(ts[0]) : "";
  }
  // "{countries}" in a pattern -> the selected countries in small letters, e.g. (sg|my).
  function withCountries(pattern, rows) {
    if (!pattern.includes("{countries}")) return pattern;
    const cs = [...new Set(rows.map((r) => String(r.country || "").trim().toLowerCase()).filter(Boolean))]
      .map((c) => c.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
    return pattern.split("{countries}").join(cs.length ? "(" + cs.join("|") + ")" : "[a-z]+");
  }
  // The "| eval <target>=..." line built from markers: coalesce of their fields, in order.
  function autoEval(markers, target) {
    const fields = [...new Set(markers.map((m) => m.field).filter(Boolean))];
    return "| eval " + target + "=" + (fields.length > 1 ? "coalesce(" + fields.join(", ") + ")" : fields[0] || "null()");
  }
  // The line a query uses: the edited one ("| " added if missing), else the built one.
  function ownOr(own, auto) {
    own = String(own == null ? "" : own).trim();
    return !own ? auto : own[0] === "|" ? own : "| " + own;
  }
  const autoApiEval = (config) => autoEval(apiMarkers(config), "API");
  const apiEvalLine = (config) => ownOr(config.apiEval, autoApiEval(config));
  const autoUriEval = (config) => autoEval(uriMarkers(config), "URI");
  const uriEvalLine = (config) => ownOr(config.uriEval, autoUriEval(config));
  const SESSION_PLACEHOLDER = "<Session Ids from the first query>";
  function buildApiListQuery(config, sessionIds) {
    const rows = activeRows(config);
    if (!rows.length || (sessionIds && !sessionIds.length)) return "";
    const search = buildSearch(Object.assign({}, config, { terms: [], searchBy: "terms" }));
    const terms = activeTerms({ terms: config.apiTerms });
    const traceField = String(config.jsonTraceField || "").trim();
    const seqField = String(config.jsonSequenceField || "").trim();
    const msgField = String(config.jsonMessageField || "").trim();
    const json = jsonCountries(rows);
    const p = [search];
    const markers = apiMarkers(config);
    const termLine = terms.map(orTerm);
    const group = markerGroup(markers);
    if (group) termLine.push(group);
    if (termLine.length) p.push(termLine.join(" "));
    p.push(countryEval(rows));
    if (traceField) p.push("| spath path=" + spathPath(traceField) + " output=JsonTraceId");
    const bySeq = json.length && seqField;
    if (bySeq) p.push("| spath path=" + spathPath(seqField) + " output=LogSequence");
    if (msgField) p.push("| spath path=" + spathPath(msgField) + " output=JsonMessage");
    p.push('| rex field=_raw "' + sessionIdRex(config, true) + '"');
    p.push("| eval SessionId=" + (traceField ? "coalesce(RawSessionId, JsonTraceId)" : "RawSessionId"));
    p.push("| eval Message=" + (msgField ? "coalesce(JsonMessage, _raw)" : "_raw"));
    // API: the path each marker's rex finds in the Message; the first marker that matches wins.
    for (const m of markers) p.push('| rex field=Message "' + m.rex + '"');
    p.push(apiEvalLine(config));
    p.push('| rex field=API "^/(?<ServiceName>[^/]+)"');
    // Token calls are marked on the service, e.g. CARDSVC[CAA] for /cardsvc/auth/token.
    p.push('| eval ServiceName=if(match(API, "(?i)/auth/token(?:[/?]|$)"), ServiceName . "[CAA]", ServiceName)');
    const web = withCountries(String(config.webApiPattern || "").trim(), rows);
    const webLabel = String(config.webApiLabel == null ? "WEB -> BE" : config.webApiLabel).trim() || "WEB -> BE";
    const prefix = config.beApiPrefix == null ? "BE -> " : String(config.beApiPrefix);
    const other = prefix ? quote(prefix) + " . upper(ServiceName)" : "upper(ServiceName)";
    p.push("| eval Direction=" + (web ? "if(match(API, " + quote(web) + "), " + quote(webLabel) + ", " + other + ")" : other));
    p.push("| where isnotnull(SessionId) AND isnotnull(API)");
    if (bySeq) p.push("| eval SortSequence=if(" + isJsonTest(json) + ", tonumber(LogSequence), null())");
    p.push("| where in(SessionId, " + (sessionIds ? sessionIds.map(quote).join(", ") : SESSION_PLACEHOLDER) + ")");
    p.push(bySeq ? "| sort 0 _time SortSequence source _cd" : "| sort 0 _time source _cd");
    p.push("| streamstats count as Sequence");
    p.push("| table Sequence _time Country SessionId Direction API");
    return p.join("\n");
  }

  /*
   * Compare API (Application Trace): the log messages of the given sessions that contain all
   * the compare terms of the side ("request": compareTerms, "response": compareResponseTerms).
   * sessionIds null = a placeholder for display.
   * Empty when no source is selected, no term is given (or sessionIds is an empty list).
   */
  const COMPARE_PLACEHOLDER = "<Session Ids from the selected API entries>";
  const compareTermsKey = (side) => (side === "response" ? "compareResponseTerms" : "compareTerms");
  function buildCompareQuery(config, sessionIds, side) {
    const terms = activeTerms({ terms: config[compareTermsKey(side)] });
    if (!activeSources(config).length || !terms.length || (sessionIds && !sessionIds.length)) return "";
    const search = buildSearch(Object.assign({}, config, { terms: [], searchBy: "terms" }));
    const traceField = String(config.jsonTraceField || "").trim();
    const msgField = String(config.jsonMessageField || "").trim();
    const p = [search, terms.map(quote).join(" ")];
    if (traceField) p.push("| spath path=" + spathPath(traceField) + " output=JsonTraceId");
    if (msgField) p.push("| spath path=" + spathPath(msgField) + " output=JsonMessage");
    p.push('| rex field=_raw "' + sessionIdRex(config, true) + '"');
    p.push("| eval SessionId=" + (traceField ? "coalesce(RawSessionId, JsonTraceId)" : "RawSessionId"));
    p.push("| eval Message=" + (msgField ? "coalesce(JsonMessage, _raw)" : "_raw"));
    p.push("| where isnotnull(SessionId)");
    p.push("| where in(SessionId, " + (sessionIds ? sessionIds.map(quote).join(", ") : COMPARE_PLACEHOLDER) + ")");
    p.push("| table SessionId Message");
    return p.join("\n");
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

  const api = { DEFAULT_CONFIG, quote, activeRows, activeSources, activeTerms, activeSessionIds, buildSearch, buildPipeline, buildQuery, buildUriQuery, buildPerfQuery, buildSessionQuery, buildApiListQuery, buildCompareQuery, compareTermsKey, markerRex, apiMarkers, uriMarkers, withCountries, autoApiEval, apiEvalLine, autoUriEval, uriEvalLine, splunkTime, rangeProblem, checkUrl, clone };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.OAOZSplunk = api;
})(typeof window !== "undefined" ? window : this);
