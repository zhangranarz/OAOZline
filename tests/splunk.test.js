// Run: node tests/splunk.test.js
const assert = require("assert");
const S = require("../public/splunk.js");

// Default: SG selected, MY not.
const d = S.clone(S.DEFAULT_CONFIG);
assert.strictEqual(S.buildSearch(d), 'source="/var/sg/log/pods/spl-banking-*log" earliest=-24h');

// Both countries selected -> OR group; disabled and blank rows are skipped.
d.sources[1].enabled = true;
d.sources.push({ enabled: false, country: "TH", source: "/ignored" });
d.sources.push({ enabled: true, country: "XX", source: "   " });
d.index = "main";
d.terms = ["ERROR"];
assert.strictEqual(S.buildSearch(d),
  'index="main" (source="/var/sg/log/pods/spl-banking-*log" OR source="/var/my/log/pods/spl-banking-*log") earliest=-24h "ERROR"');

// Multiple terms: each quoted, blanks skipped, user-typed outer quotes not doubled,
// inner quotes escaped.
assert.deepStrictEqual(S.activeTerms({ terms: ["", "  "] }), []);
assert.strictEqual(
  S.buildSearch({ earliest: "", sources: [{ source: "/x" }], terms: ["ERROR", "", '"REF123"', " timeout ", 'say "hi"'] }),
  'source="/x" "ERROR" "REF123" "timeout" "say \\"hi\\""');
assert.strictEqual(S.buildSearch({ earliest: "", sources: [] }), ""); // terms missing

// Escaping and empty config.
assert.strictEqual(S.quote('a"b\\c'), '"a\\"b\\\\c"');
assert.strictEqual(S.buildSearch({ sources: [], earliest: "" }), "");

// clone() must not share arrays with the default.
assert.notStrictEqual(d.sources, S.DEFAULT_CONFIG.sources);
assert.strictEqual(S.DEFAULT_CONFIG.sources.length, 3);

// URI list query: terms + URI terms, the URI markers OR-ed, URI from the Message (the URI marker keeps the URL).
const u = S.clone(S.DEFAULT_CONFIG);
u.terms = ["AAAAAAAAA"];
assert.strictEqual(S.buildSearch(u), 'source="/var/sg/log/pods/spl-banking-*log" earliest=-24h "AAAAAAAAA"');
assert.strictEqual(S.buildUriQuery(u), [
  'source="/var/sg/log/pods/spl-banking-*log" earliest=-24h "AAAAAAAAA" "/api/"',
  '("URI" OR "URL=" OR "Pattern=" OR "requestUri =")',
  "| spath path=message output=JsonMessage",
  "| eval Message=coalesce(JsonMessage, _raw)",
  '| rex field=Message "(?i)\\bURI\\s*:\\s*(?<URI_URI>https?://[^\\s\\]\\}\\",]+)"',
  '| rex field=Message "(?i)\\bURL\\s*=\\s*(?<URL_URI>/[^\\s\\]\\}\\",]+)"',
  '| rex field=Message "(?i)\\bPattern\\s*=\\s*(?<Pattern_URI>/[^\\s\\]\\}\\",]+)"',
  '| rex field=Message "(?i)\\brequestUri\\s*=\\s*(?<RequestUri_URI>/[^\\s\\]\\}\\",]+)"',
  "| eval URI=coalesce(URI_URI, URL_URI, Pattern_URI, RequestUri_URI)",
  "| where isnotnull(URI)",
  "| table _time URI",
].join("\n"));
// The URI marker's rex really takes the whole URL from a RequestLogging line.
const uriRe = new RegExp(S.DEFAULT_CONFIG.uriMarkers[0].rex.replace(/\\"/g, '"').replace("(?i)", ""), "i");
const line = "10/03/26.302 [Default] info [DemoApp] [t] [s] c.e.RequestLogging - URI : https://api.example.test/create";
assert.strictEqual(uriRe.exec(line).groups.URI_URI, "https://api.example.test/create");
assert.strictEqual(uriRe.exec('Headers : [x]body:{"u":"URI : https://h.test/a"}').groups.URI_URI, "https://h.test/a");
// One more URI marker: one more term, rex and coalesce field; the URI eval can be edited.
const uMore = S.buildUriQuery(Object.assign({}, u, { uriMarkers: S.DEFAULT_CONFIG.uriMarkers.concat([{ term: "endpoint :", rex: "" }]) })).split("\n");
assert.strictEqual(uMore[1], '("URI" OR "URL=" OR "Pattern=" OR "requestUri =" OR "endpoint :")');
assert.ok(uMore.includes('| rex field=Message "(?i)\\bendpoint\\s*:\\s*(?<Endpoint_URI>/[^\\s\\]\\}\\",]+)"'));
assert.ok(uMore.includes("| eval URI=coalesce(URI_URI, URL_URI, Pattern_URI, RequestUri_URI, Endpoint_URI)"));
assert.ok(S.buildUriQuery(Object.assign({}, u, { uriEval: "eval URI=URI_URI" })).includes("\n| eval URI=URI_URI\n| where"));
assert.strictEqual(S.autoUriEval(u), "| eval URI=coalesce(URI_URI, URL_URI, Pattern_URI, RequestUri_URI)");
// No JSON message field: the raw line; no source -> empty.
assert.ok(S.buildUriQuery(Object.assign({}, u, { jsonMessageField: "" })).includes('"requestUri =")\n| eval Message=_raw\n'));
assert.strictEqual(S.buildUriQuery(Object.assign({}, u, { sources: [] })), "");
// Old saved configs without uri fields still work.
assert.strictEqual(S.buildUriQuery({ earliest: "", sources: [{ source: "/x" }], terms: ["S1"] }),
  'source="/x" "S1"\n| eval Message=_raw\n| eval URI=null()\n| where isnotnull(URI)\n| table _time URI');

// Overall performance query: default terms + corrected rex pipeline.
assert.strictEqual(S.buildPerfQuery(u),
  'source="/var/sg/log/pods/spl-banking-*log" earliest=-24h "AAAAAAAAA" "startTime::" "endTime::" "diffTime in ms::" ' +
  '| rex field=_raw "(?<Endpoint>/\\S+)\\s*\\|\\s*startTime::\\s*(?<startTime>\\d+)\\s+endTime::\\s*(?<endTime>\\d+)' +
  '\\s+diffTime in ms::\\s*(?<diffTime>\\d+)" | table Endpoint startTime endTime diffTime');
// The default rex extracts all four fields from a timing line.
const perfRe = new RegExp(/rex field=_raw "(.*)" \| table/.exec(S.DEFAULT_CONFIG.perfPipeline)[1]);
const pm = perfRe.exec("INFO c.e.Timing - /api/v1/create | startTime:: 1773108000301 endTime:: 1773108000412 diffTime in ms:: 111");
assert.deepStrictEqual({ ...pm.groups },
  { Endpoint: "/api/v1/create", startTime: "1773108000301", endTime: "1773108000412", diffTime: "111" });
assert.strictEqual(S.buildPerfQuery(Object.assign({}, u, { sources: [] })), "");

// Custom time range: from / to in Splunk's default time format.
assert.strictEqual(S.splunkTime("2026-12-22T09:30"), "12/22/2026:09:30:00");
assert.strictEqual(S.splunkTime("2026-12-22T09:30:15"), "12/22/2026:09:30:15");
assert.strictEqual(S.splunkTime("2026-02-30T09:30"), "");
assert.strictEqual(S.splunkTime(""), "");
const cr = { earliest: "custom", from: "2026-12-22T09:00", to: "2026-12-22T10:30:05", sources: [{ source: "/x" }], terms: ["S1"] };
assert.strictEqual(S.buildSearch(cr), 'source="/x" earliest="12/22/2026:09:00:00" latest="12/22/2026:10:30:05" "S1"');
assert.strictEqual(S.buildSearch(Object.assign({}, cr, { to: "" })), 'source="/x" earliest="12/22/2026:09:00:00" "S1"');
assert.strictEqual(S.buildSearch(Object.assign({}, cr, { from: "" })), 'source="/x" latest="12/22/2026:10:30:05" "S1"');
assert.strictEqual(S.rangeProblem(cr), "");
assert.strictEqual(S.rangeProblem({ earliest: "-24h" }), "");
assert.match(S.rangeProblem({ earliest: "custom", from: "", to: "" }), /From or To/);
assert.match(S.rangeProblem(Object.assign({}, cr, { to: "2026-12-22T09:00" })), /before/);
assert.match(S.rangeProblem(Object.assign({}, cr, { from: "2026-13-01T00:00" })), /From time is not valid|not a valid/);

// Analysis pipeline from the country rows: one raw, one JSON country.
const mix = Object.assign(S.clone(S.DEFAULT_CONFIG), {
  earliest: "-24h", terms: ["sessionid"], jsonMessageField: "message", jsonSequenceField: "sequence",
  sources: [
    { country: "SG", source: "/var/sg/log/pods/spl-banking-*log", pattern: "/sg/", raw: true },
    { country: "TH", source: "/var/th/log/pods/spl-banking-*log", pattern: "/th/", raw: false },
  ],
});
assert.strictEqual(S.buildQuery(mix), [
  '(source="/var/sg/log/pods/spl-banking-*log" OR source="/var/th/log/pods/spl-banking-*log") earliest=-24h "sessionid"',
  '| eval Country=case(match(source,"/sg/"), "SG", match(source,"/th/"), "TH", true(), "Other")',
  "| spath path=sequence output=LogSequence",
  "| spath path=message output=JsonMessage",
  "| eval LogSequence=tonumber(LogSequence)",
  '| eval Message=if(Country="TH", coalesce(JsonMessage, _raw), _raw)',
  "| spath path=traceId output=JsonTraceId",
  "| spath path=spanId output=JsonSpanId",
  '| rex field=_raw "\\[[^\\]]+\\]\\s+\\[(?<RawSessionId>[a-fA-F0-9]{32})\\]\\s+\\[(?<RawSpanId>[a-fA-F0-9]{16})\\]"',
  "| eval SessionId=coalesce(RawSessionId, JsonTraceId)",
  "| eval SpanId=coalesce(RawSpanId, JsonSpanId)",
  "| spath path=level output=JsonLevel",
  '| rex field=Message "^\\S+\\s+\\[[^\\]]*\\]\\s+(?<RawLevel>[A-Za-z]+)\\s+\\["',
  "| eval Level=upper(coalesce(RawLevel, JsonLevel))",
  '| eval SortSequence=if(Country="TH", LogSequence, null())',
  "| sort 0 _time SortSequence source _cd",
  "| streamstats count as Sequence",
  "| table Sequence _time Country Level SessionId SpanId host source Message",
].join("\n"));
// The URI list and performance searches use the search part only.
assert.ok(S.buildUriQuery(mix).startsWith('(source="/var/sg/log/pods/spl-banking-*log" OR source="/var/th/log/pods/spl-banking-*log") earliest=-24h "sessionid" "/api/"'));
assert.ok(!S.buildUriQuery(mix).includes("Country"));
// All raw: no spath. Blank pattern: like() on the source. Old rows without raw/pattern count as raw.
assert.strictEqual(S.buildPipeline({ sources: [{ country: "SG", source: "/a/*log" }] }), [
  '| eval Country=case(like(source,"/a/%log"), "SG", true(), "Other")',
  "| eval Message=_raw",
  '| rex field=_raw "\\[[^\\]]+\\]\\s+\\[(?<RawSessionId>[a-fA-F0-9]{32})\\]\\s+\\[(?<RawSpanId>[a-fA-F0-9]{16})\\]"',
  "| eval SessionId=RawSessionId",
  "| eval SpanId=RawSpanId",
  '| rex field=Message "^\\S+\\s+\\[[^\\]]*\\]\\s+(?<RawLevel>[A-Za-z]+)\\s+\\["',
  "| eval Level=upper(RawLevel)",
  "| sort 0 _time source _cd",
  "| streamstats count as Sequence",
  "| table Sequence _time Country Level SessionId SpanId host source Message",
].join("\n"));
// Two JSON countries -> in(); no sequence field -> no SortSequence; odd field names quoted.
const two = S.buildPipeline({ jsonMessageField: "log msg", jsonSequenceField: "", sources: [
  { country: "TH", source: "/th", raw: false }, { country: "VN", source: "/vn", raw: false }] });
assert.ok(two.includes('| spath path="log msg" output=JsonMessage'));
assert.ok(two.includes('| eval Message=if(in(Country, "TH", "VN"), coalesce(JsonMessage, _raw), _raw)'));
assert.ok(!two.includes("SortSequence") && two.includes("| sort 0 _time source _cd"));
assert.strictEqual(S.buildPipeline({ sources: [] }), "");

// SessionId / SpanId rex: named app (regex-escaped), matches a made-up log line.
const appPipe = S.buildPipeline({ rawApp: "Demo.App", sources: [{ country: "SG", source: "/a" }] });
const idRex = /\| rex field=_raw "(.*)"/.exec(appPipe)[1];
assert.ok(idRex.startsWith("\\[Demo\\.App\\]"));
const idm = new RegExp(idRex).exec("10/03/26.301 [Default] info [Demo.App] [0123456789abcdef0123456789abcdef] [fedcba9876543210] c.e.RequestLogging - x");
assert.deepStrictEqual({ ...idm.groups }, { RawSessionId: "0123456789abcdef0123456789abcdef", RawSpanId: "fedcba9876543210" });
assert.strictEqual(new RegExp(idRex).exec("[Other.App] [0123456789abcdef0123456789abcdef] [fedcba9876543210]"), null);
// Blank JSON id fields: no spath for them, ids from the raw line only.
const noIds = S.buildPipeline({ jsonTraceField: "", jsonSpanField: "", sources: [{ country: "TH", source: "/th", raw: false }] });
assert.ok(!noIds.includes("JsonTraceId") && noIds.includes("| eval SessionId=RawSessionId"));
assert.strictEqual(S.buildQuery({ sources: [] }), "");

// Splunk URL check.
assert.ok(S.checkUrl("https://h:8089"));
assert.strictEqual(S.checkUrl("h:8089"), null);
assert.strictEqual(S.checkUrl("ftp://h"), null);
assert.strictEqual(S.checkUrl(""), null);

// Session Id list (Application Trace): sources, time range, terms OR-ed, SessionId per row.
const sessCfg = Object.assign(S.clone(S.DEFAULT_CONFIG), {
  sources: [
    { enabled: true, country: "SG", source: "/var/sg/log/pods/spl-banking-*log", pattern: "/sg/", raw: true },
    { enabled: true, country: "MY", source: "/var/my/log/pods/spl-banking-*log", pattern: "/my/", raw: true },
  ],
  sessionTerms: ["APP-1", " \"APP-2\" ", ""],
});
assert.strictEqual(S.buildSessionQuery(sessCfg), [
  '(source="/var/sg/log/pods/spl-banking-*log" OR source="/var/my/log/pods/spl-banking-*log") earliest=-24h',
  '("APP-1" OR "APP-2")',
  "| spath path=traceId output=JsonTraceId",
  '| rex field=_raw "\\[[^\\]]+\\]\\s+\\[(?<RawSessionId>[a-fA-F0-9]{32})\\]"',
  "| eval SessionId=coalesce(RawSessionId, JsonTraceId)",
  "| where isnotnull(SessionId)",
  "| dedup SessionId",
  "| table SessionId",
].join("\n"));
// One term: no brackets. No JSON trace field: SessionId from the raw line only. App name escaped.
const one = S.buildSessionQuery(Object.assign({}, sessCfg, { sessionTerms: ["APP-1"], jsonTraceField: "", rawApp: "Demo.App" }));
assert.ok(one.split("\n")[1] === '"APP-1"');
assert.ok(!one.includes("spath"));
assert.ok(one.includes("| eval SessionId=RawSessionId\n"));
assert.ok(one.includes('"\\[Demo\\.App\\]\\s+'));
// No term or no source: no query.
assert.strictEqual(S.buildSessionQuery(Object.assign({}, sessCfg, { sessionTerms: [" "] })), "");
assert.strictEqual(S.buildSessionQuery(Object.assign({}, sessCfg, { sources: [] })), "");
// The log extract query still has the same session-id rex.
assert.ok(S.buildQuery(sessCfg).includes('| rex field=_raw "\\[[^\\]]+\\]\\s+\\[(?<RawSessionId>'));

// API list (Application Trace): API calls of the given sessions, with Direction.
const apiCfg = Object.assign(S.clone(sessCfg), {
  sources: [
    { enabled: true, country: "SG", source: "/var/sg/log/pods/spl-banking-*log", pattern: "/sg/", raw: true },
    { enabled: true, country: "MY", source: "/var/my/log/pods/spl-banking-*log", pattern: "/my/", raw: false },
  ],
});
const SID1 = "0123456789abcdef0123456789abcdef", SID2 = "fedcba9876543210fedcba9876543210";
assert.strictEqual(S.buildApiListQuery(apiCfg, [SID1, SID2]), [
  '(source="/var/sg/log/pods/spl-banking-*log" OR source="/var/my/log/pods/spl-banking-*log") earliest=-24h',
  '"/api" ("URI" OR "URL=" OR "Pattern=" OR "requestUri =")',
  '| eval Country=case(match(source,"/sg/"), "SG", match(source,"/my/"), "MY", true(), "Other")',
  "| spath path=traceId output=JsonTraceId",
  "| spath path=sequence output=LogSequence",
  "| spath path=message output=JsonMessage",
  '| rex field=_raw "\\[[^\\]]+\\]\\s+\\[(?<RawSessionId>[a-fA-F0-9]{32})\\]"',
  "| eval SessionId=coalesce(RawSessionId, JsonTraceId)",
  "| eval Message=coalesce(JsonMessage, _raw)",
  '| rex field=Message "(?i)\\bURI\\s*:\\s*https?://[^/]+(?<URI_API>/[^\\s\\]\\}\\",]+)"',
  '| rex field=Message "(?i)\\bURL\\s*=\\s*(?<URL_API>/[^\\s\\]\\}\\",]+)"',
  '| rex field=Message "(?i)\\bPattern\\s*=\\s*(?<Pattern_API>/[^\\s\\]\\}\\",]+)"',
  '| rex field=Message "(?i)\\brequestUri\\s*=\\s*(?<RequestUri_API>/[^\\s\\]\\}\\",]+)"',
  "| eval API=coalesce(URI_API, URL_API, Pattern_API, RequestUri_API)",
  '| rex field=API "^/(?<ServiceName>[^/]+)"',
  '| eval ServiceName=if(match(API, "(?i)/auth/token(?:[/?]|$)"), ServiceName . "[CAA]", ServiceName)',
  '| eval Direction=if(match(API, "^/bb/api/(sg|my)/"), "WEB -> BE", "BE -> " . upper(ServiceName))',
  "| where isnotnull(SessionId) AND isnotnull(API)",
  '| eval SortSequence=if(Country="MY", tonumber(LogSequence), null())',
  '| where in(SessionId, "' + SID1 + '", "' + SID2 + '")',
  "| sort 0 _time SortSequence source _cd",
  "| streamstats count as Sequence",
  "| table Sequence _time Country SessionId Direction API",
].join("\n"));
// All raw: no sequence sort. No web pattern: every call is "BE -> <SERVICE>". Placeholder for display.
const rawApi = S.buildApiListQuery(Object.assign({}, sessCfg, { webApiPattern: " " }), null);
assert.ok(!rawApi.includes("SortSequence") && !rawApi.includes("LogSequence"));
assert.ok(rawApi.includes('| eval Direction="BE -> " . upper(ServiceName)\n'));
assert.ok(rawApi.includes("| where in(SessionId, <Session Ids from the first query>)\n| sort 0 _time source _cd"));
// The direction label of web calls can be changed; blank falls back to "WEB -> BE".
assert.ok(S.buildApiListQuery(Object.assign({}, apiCfg, { webApiLabel: "UI -> GATEWAY" }), [SID1])
  .includes('| eval Direction=if(match(API, "^/bb/api/(sg|my)/"), "UI -> GATEWAY", "BE -> " . upper(ServiceName))\n'));
assert.ok(S.buildApiListQuery(Object.assign({}, apiCfg, { webApiLabel: " " }), [SID1]).includes('"WEB -> BE", "BE -> "'));
// The text before the service name can be changed too, or left out.
assert.ok(S.buildApiListQuery(Object.assign({}, apiCfg, { beApiPrefix: "SVC: " }), [SID1])
  .includes('"WEB -> BE", "SVC: " . upper(ServiceName))\n'));
assert.ok(S.buildApiListQuery(Object.assign({}, apiCfg, { beApiPrefix: "" }), [SID1])
  .includes('"WEB -> BE", upper(ServiceName))\n'));
assert.ok(S.buildApiListQuery(Object.assign({}, apiCfg, { beApiPrefix: "", webApiPattern: "" }), [SID1])
  .includes("| eval Direction=upper(ServiceName)\n"));
// No session ids found, or no source: no query.
assert.strictEqual(S.buildApiListQuery(apiCfg, []), "");
assert.strictEqual(S.buildApiListQuery(Object.assign({}, apiCfg, { sources: [] }), [SID1]), "");
// The log extract pipeline is unchanged by the shared Country helper.
assert.ok(S.buildQuery(apiCfg).includes('| eval Country=case(match(source,"/sg/"), "SG", match(source,"/my/"), "MY", true(), "Other")\n'));

// Compare API query: the compare terms all must match; Session Ids from the selected entries.
const cmpCfg = Object.assign({}, sessCfg, { compareTerms: ["Request body", " APP-1 ", ""] });
assert.deepStrictEqual(S.DEFAULT_CONFIG.compareTerms, ["Request body"]);
assert.strictEqual(S.buildCompareQuery(cmpCfg, ["0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"]), [
  '(source="/var/sg/log/pods/spl-banking-*log" OR source="/var/my/log/pods/spl-banking-*log") earliest=-24h',
  '"Request body" "APP-1"',
  "| spath path=traceId output=JsonTraceId",
  "| spath path=message output=JsonMessage",
  '| rex field=_raw "\\[[^\\]]+\\]\\s+\\[(?<RawSessionId>[a-fA-F0-9]{32})\\]"',
  "| eval SessionId=coalesce(RawSessionId, JsonTraceId)",
  "| eval Message=coalesce(JsonMessage, _raw)",
  "| where isnotnull(SessionId)",
  '| where in(SessionId, "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210")',
  "| table SessionId Message",
].join("\n"));
assert.ok(S.buildCompareQuery(cmpCfg, null).includes("| where in(SessionId, <Session Ids from the selected API entries>)\n"));
// No JSON fields: raw line only.
const cmpRaw = S.buildCompareQuery(Object.assign({}, cmpCfg, { jsonTraceField: "", jsonMessageField: "" }), ["0123456789abcdef0123456789abcdef"]);
assert.ok(!cmpRaw.includes("spath"));
assert.ok(cmpRaw.includes("| eval SessionId=RawSessionId\n| eval Message=_raw\n"));
// Nothing to run: no term, no source, no Session Id.
assert.strictEqual(S.buildCompareQuery(Object.assign({}, cmpCfg, { compareTerms: [" "] }), null), "");
assert.strictEqual(S.buildCompareQuery(Object.assign({}, cmpCfg, { sources: [] }), null), "");
assert.strictEqual(S.buildCompareQuery(cmpCfg, []), "");

// Search by Session Id (API Trace): the ids OR-ed instead of the extra terms, then only their lines.
const byId = Object.assign(S.clone(S.DEFAULT_CONFIG), { searchBy: "session", terms: ["not used"],
  sessionIds: [SID1, ` "${SID2}" `, "", SID1] });
assert.strictEqual(S.DEFAULT_CONFIG.searchBy, "terms");
assert.deepStrictEqual(S.activeSessionIds(byId), [SID1, SID2]);
assert.deepStrictEqual(S.activeSessionIds(Object.assign({}, byId, { searchBy: "terms" })), []);
const byIdQ = S.buildQuery(byId).split("\n");
assert.strictEqual(byIdQ[0], `source="/var/sg/log/pods/spl-banking-*log" earliest=-24h ("${SID1}" OR "${SID2}")`);
assert.ok(!S.buildQuery(byId).includes("not used"));
assert.strictEqual(byIdQ[byIdQ.indexOf("| eval Level=upper(RawLevel)") + 1], `| where in(SessionId, "${SID1}", "${SID2}")`);
assert.strictEqual(byIdQ[byIdQ.length - 3], "| sort 0 _time source _cd");
// One id: no brackets. URI and performance queries search for the ids, not the extra terms.
assert.ok(S.buildQuery(Object.assign({}, byId, { sessionIds: [SID1] })).startsWith(`source="/var/sg/log/pods/spl-banking-*log" earliest=-24h "${SID1}"\n`));
assert.ok(S.buildUriQuery(byId).startsWith(`source="/var/sg/log/pods/spl-banking-*log" earliest=-24h ("${SID1}" OR "${SID2}") "/api/"\n("URI" OR`));
assert.ok(!S.buildPerfQuery(byId).includes("not used"));
// JSON rows: the filter comes after SessionId is worked out, before the sort.
const byIdJson = S.buildQuery(Object.assign({}, byId, { sources: [{ enabled: true, country: "TH", source: "/var/th/x.log", pattern: "/th/", raw: false }] })).split("\n");
assert.ok(byIdJson.indexOf(`| where in(SessionId, "${SID1}", "${SID2}")`) > byIdJson.indexOf("| eval SessionId=coalesce(RawSessionId, JsonTraceId)"));
assert.ok(byIdJson.indexOf(`| where in(SessionId, "${SID1}", "${SID2}")`) < byIdJson.indexOf("| sort 0 _time SortSequence source _cd"));
// Terms mode is unchanged; Application Trace queries ignore API Trace's search-by.
assert.ok(!S.buildQuery(Object.assign({}, byId, { searchBy: "terms" })).includes("where in(SessionId"));
assert.ok(!S.buildSessionQuery(Object.assign({}, sessCfg, { searchBy: "session", sessionIds: [SID1] })).includes(SID1));
assert.ok(!S.buildApiListQuery(Object.assign({}, apiCfg, { searchBy: "session", sessionIds: [SID2] }), [SID1]).includes(SID2));

// Compare API, Response side: its own terms; the Request side stays the default.
const sides = Object.assign({}, cmpCfg, { compareResponseTerms: ["Response body", "APP-1"] });
assert.deepStrictEqual(S.DEFAULT_CONFIG.compareResponseTerms, ["Response body"]);
assert.strictEqual(S.DEFAULT_CONFIG.compareSide, "request");
assert.strictEqual(S.buildCompareQuery(sides, [SID1], "response").split("\n")[1], '"Response body" "APP-1"');
assert.strictEqual(S.buildCompareQuery(sides, [SID1], "request").split("\n")[1], '"Request body" "APP-1"');
assert.strictEqual(S.buildCompareQuery(sides, [SID1]), S.buildCompareQuery(sides, [SID1], "request"));
assert.strictEqual(S.buildCompareQuery(Object.assign({}, sides, { compareResponseTerms: [""] }), [SID1], "response"), "");
assert.strictEqual(S.compareTermsKey("response"), "compareResponseTerms");

// API list terms: "a OR b" in one term is an OR group; plain terms stay quoted alone.
const orQ = (t) => S.buildApiListQuery(Object.assign({}, apiCfg, { apiTerms: t, apiMarkers: [] }), [SID1]).split("\n")[1];
assert.strictEqual(orQ(["/api", ' URI  OR "URL=" OR Pattern= ']), '"/api" ("URI" OR "URL=" OR "Pattern=")');
assert.strictEqual(orQ(["ORDER", "x or y"]), '"ORDER" "x or y"'); // only " OR " in capitals splits
// The rex patterns match the three log styles (Splunk's (?<name>) is JS's (?<name>) too).
const apiRex = S.buildApiListQuery(apiCfg, [SID1]).split("\n").filter((l) => l.startsWith("| rex field=Message"))
  .map((l) => new RegExp(l.match(/"(.*)"$/)[1].replace(/\\"/g, '"').replace("(?i)", ""), "i"));
const apiOf = (msg) => { for (const re of apiRex) { const m = re.exec(msg); if (m) return Object.values(m.groups)[0]; } return null; };
assert.strictEqual(apiOf('URI : https://api.example.test/cardsvc/v1/check?x=1, "Method"'), "/cardsvc/v1/check?x=1");
assert.strictEqual(apiOf("call done URL=/aa/bb/api/apply status=200"), "/aa/bb/api/apply");
assert.strictEqual(apiOf('{"Pattern=/items/{id}"}'), "/items/{id");
assert.strictEqual(apiOf('handled requestUri = /aa/bb/api/status?x=1, "status"'), "/aa/bb/api/status?x=1");
assert.strictEqual(apiOf("no api here"), null);

// The token test: /auth/token at the end or followed by "/" or "?", any case.
const tokenRe = /\/auth\/token(?:[/?]|$)/i;
assert.ok(tokenRe.test("/cardsvc/auth/token") && tokenRe.test("/cardsvc/AUTH/Token/refresh") && tokenRe.test("/cardsvc/auth/token?x=1"));
assert.ok(!tokenRe.test("/cardsvc/auth/tokens"));

// API markers: one more marker = one more term in the OR group, one more rex, one more coalesce field.
assert.deepStrictEqual(S.DEFAULT_CONFIG.apiTerms, ["/api"]);
const mk = (markers) => S.buildApiListQuery(Object.assign({}, apiCfg, { apiMarkers: markers }), [SID1]).split("\n");
const more = mk(S.DEFAULT_CONFIG.apiMarkers.concat([{ term: "endpoint :", rex: "" }]));
assert.strictEqual(more[1], '"/api" ("URI" OR "URL=" OR "Pattern=" OR "requestUri =" OR "endpoint :")');
assert.ok(more.includes('| rex field=Message "(?i)\\bendpoint\\s*:\\s*(?<Endpoint_API>/[^\\s\\]\\}\\",]+)"'));
assert.ok(more.includes("| eval API=coalesce(URI_API, URL_API, Pattern_API, RequestUri_API, Endpoint_API)"));
// Own rex: used as written, its named group goes into coalesce. Blank rows are left out.
const own = mk([{ term: "URL=", rex: "" }, { term: " ", rex: " " }, { term: "svc", rex: '(?i)svc\\s+(?<Svc_API>/\\S+)' }]);
assert.strictEqual(own[1], '"/api" ("URL=" OR "svc")');
assert.ok(own.includes('| rex field=Message "(?i)svc\\s+(?<Svc_API>/\\S+)"'));
assert.ok(own.includes("| eval API=coalesce(URL_API, Svc_API)"));
// One marker: no OR brackets, no coalesce. None: API is null.
const oneMk = mk([{ term: "URL=", rex: "" }]);
assert.strictEqual(oneMk[1], '"/api" "URL="');
assert.ok(oneMk.includes("| eval API=URL_API"));
assert.ok(mk([]).includes("| eval API=null()"));
// markerRex: separator from the term ("URI" alone takes ":" or "="), field name capitalised, specials escaped.
assert.strictEqual(S.markerRex({ term: "URI" }), '(?i)\\bURI\\s*[:=]\\s*(?<URI_API>/[^\\s\\]\\}\\",]+)');
assert.strictEqual(S.markerRex({ term: "x.y=" }), '(?i)\\bx\\.y\\s*=\\s*(?<Xy_API>/[^\\s\\]\\}\\",]+)');
assert.strictEqual(S.markerRex({ term: "=" }), "");
assert.deepStrictEqual(S.apiMarkers({ apiMarkers: [{ term: '"URL="', rex: "" }] }).map((m) => [m.term, m.field]), [["URL=", "URL_API"]]);

// Web API pattern: {countries} = the selected countries in small letters.
assert.strictEqual(S.DEFAULT_CONFIG.webApiPattern, "^/bb/api/{countries}/");
const rowsOf = (...cs) => cs.map((c) => ({ country: c }));
assert.strictEqual(S.withCountries("^/bb/api/{countries}/", rowsOf("SG", "MY", "VN", "TH", "ID")), "^/bb/api/(sg|my|vn|th|id)/");
assert.strictEqual(S.withCountries("^/bb/api/{countries}/", rowsOf("SG", " sg ", "")), "^/bb/api/(sg)/");
assert.strictEqual(S.withCountries("^/bb/api/{countries}/", rowsOf("")), "^/bb/api/[a-z]+/");
assert.strictEqual(S.withCountries("^/x/", rowsOf("SG")), "^/x/");
const thOnly = Object.assign({}, apiCfg, { sources: [{ enabled: true, country: "TH", source: "/var/th/x.log", pattern: "/th/", raw: true },
  { enabled: false, country: "VN", source: "/var/vn/x.log", pattern: "/vn/", raw: true }] });
assert.ok(S.buildApiListQuery(thOnly, [SID1]).includes('match(API, "^/bb/api/(th)/")')); // unticked countries are left out

// API eval: built from the markers until edited; the edited line is used as typed ("| " added).
assert.strictEqual(S.autoApiEval(apiCfg), "| eval API=coalesce(URI_API, URL_API, Pattern_API, RequestUri_API)");
assert.strictEqual(S.apiEvalLine(apiCfg), S.autoApiEval(apiCfg));
const evalQ = (v) => S.buildApiListQuery(Object.assign({}, apiCfg, { apiEval: v }), [SID1]).split("\n");
assert.ok(evalQ("eval API=coalesce(URL_API, URI_API)").includes("| eval API=coalesce(URL_API, URI_API)"));
assert.ok(evalQ("| eval API=lower(coalesce(URI_API, URL_API))").includes("| eval API=lower(coalesce(URI_API, URL_API))"));
assert.ok(evalQ("  ").includes("| eval API=coalesce(URI_API, URL_API, Pattern_API, RequestUri_API)"));
assert.strictEqual(evalQ("eval API=URL_API").filter((l) => l.includes("eval API=")).length, 1); // replaces, not adds

console.log("splunk.test.js: all passed");
