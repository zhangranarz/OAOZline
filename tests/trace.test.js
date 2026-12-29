// Run: node tests/trace.test.js
// Uses made-up app names and IDs in the same shape as the real RequestLogging lines.
const assert = require("assert");
const T = require("../public/trace.js");

const P = "[Default] info [DemoApp] [trace-aaaa] [1111222233334444] c.e.f.l.RequestLogging - ";
const LOG = [
  "10/03/26.301 " + P + "==============request begin=============",
  "10/03/26.302 " + P + "URI : https://api.example.test/create",
  "10/03/26.303 " + P + "Method : POST",
  "10/03/26.304 " + P + 'Headers : [Accept:"application/json"]',
  "10/03/26.305 " + P + 'Requst body:{"serviceRequestHeader":"{"applicationCode":"AAA","applicationSubCode":"BBB"}}',
  "10/03/26.306 " + P + "==============request end=============",
  "10/03/26.307 " + P + "==============response begin=============",
  "10/03/26.308 " + P + "Status code : 200 OK ",
  "10/03/26.309 " + P + "Status text : OK ",
  "10/03/26.310 " + P + 'Headers : [Accept:"application/json"]body:{"serviceRequestHeader":"{"applicationCode":"AAA","applicationSubCode":"BBB"}}',
  "10/03/26.311 " + P + 'Response body:{"serviceResponseHeader":"{"applicationCode":"AAA","applicationSubCode":"BBB"}}',
  "10/03/26.312 " + P + "==============response end=============",
];

// parseLine
const p = T.parseLine(LOG[1]);
assert.deepStrictEqual(
  [p.ts, p.thread, p.level, p.app, p.traceId, p.spanId, p.logger, p.message],
  ["10/03/26.301".replace("301", "302"), "Default", "info", "DemoApp", "trace-aaaa", "1111222233334444",
   "c.e.f.l.RequestLogging", "URI : https://api.example.test/create"]);
assert.strictEqual(T.parseLine("random text"), null);

// One event per line, newest first (as Splunk returns them), with _time.
const base = Date.parse("2026-03-10T10:00:00.301Z");
const events = LOG.map((raw, i) => ({ _raw: raw, _time: new Date(base + i).toISOString() })).reverse();
let r = T.parseEvents(events);
assert.strictEqual(r.calls.length, 1);
assert.strictEqual(r.unmatched, 0);
let c = r.calls[0];
assert.strictEqual(c.uri, "https://api.example.test/create");
assert.strictEqual(c.method, "POST");
assert.strictEqual(c.status, "200 OK");
assert.strictEqual(c.statusText, "OK");
assert.strictEqual(c.traceId, "trace-aaaa");
assert.strictEqual(c.app, "DemoApp");
assert.strictEqual(c.request.headers, '[Accept:"application/json"]');
assert.ok(c.request.body.startsWith('{"serviceRequestHeader"'));
assert.strictEqual(c.response.headers, '[Accept:"application/json"]');
assert.ok(c.response.body.startsWith('{"serviceResponseHeader"'), "explicit Response body wins");
assert.deepStrictEqual(c.complete, { request: true, response: true });
assert.strictEqual(c.durationMs, 11);
assert.strictEqual(c.lines.length, 12);

// Whole log in one multi-line event, no _time: order comes from the lines.
r = T.parseEvents([{ _raw: LOG.join("\n") }]);
assert.strictEqual(r.calls.length, 1);
assert.strictEqual(r.calls[0].method, "POST");
assert.strictEqual(r.calls[0].durationMs, null); // no _time -> duration unknown

// Two interleaved calls with different IDs, plus noise and a call that starts mid-way.
const P2 = P.replace("trace-aaaa", "trace-bbbb");
const mixed = [
  "10/03/26.301 " + P + "==============request begin=============",
  "10/03/26.301 " + P2 + "==============request begin=============",
  "10/03/26.302 " + P2 + "Method : GET",
  "10/03/26.302 " + P + "Method : POST",
  "some unrelated line",
  "10/03/26.303 " + P2 + "==============response begin=============",
  "10/03/26.304 " + P2 + "Status code : 404 Not Found",
  "10/03/26.305 " + P2 + "==============response end=============",
];
r = T.parseEvents([{ _raw: mixed.join("\n") }]);
assert.strictEqual(r.calls.length, 2);
assert.strictEqual(r.unmatched, 1);
const byTrace = Object.fromEntries(r.calls.map((x) => [x.traceId, x]));
assert.strictEqual(byTrace["trace-aaaa"].method, "POST");
assert.strictEqual(byTrace["trace-aaaa"].complete.response, false);
assert.strictEqual(byTrace["trace-bbbb"].method, "GET");
assert.strictEqual(byTrace["trace-bbbb"].status, "404 Not Found");

// Truncated log starting mid-call still yields a call.
r = T.parseEvents([{ _raw: LOG.slice(7).join("\n") }]);
assert.strictEqual(r.calls.length, 1);
assert.strictEqual(r.calls[0].status, "200 OK");

// Same IDs, two calls one after another.
r = T.parseEvents([{ _raw: LOG.concat(LOG).join("\n") }]);
assert.strictEqual(r.calls.length, 2);

// Several sections in one extract: same IDs twice in a row, then a different call,
// one Splunk event per line, newest first. Run with both millisecond _time and with
// _time only to the second (all equal), where order must come from the log timestamps.
function section(prefix, startMs, uri, method, status) {
  const ts = (n) => "10/03/26." + String(startMs + n).padStart(3, "0") + " ";
  return [
    ts(0) + prefix + "==============request begin=============",
    ts(1) + prefix + "URI : " + uri,
    ts(2) + prefix + "Method : " + method,
    ts(3) + prefix + 'Requst body:{"step":"' + uri + '"}',
    ts(4) + prefix + "==============request end=============",
    ts(5) + prefix + "==============response begin=============",
    ts(6) + prefix + "Status code : " + status,
    ts(7) + prefix + 'Response body:{"done":"' + uri + '"}',
    ts(8) + prefix + "==============response end=============",
  ];
}
const PB = P.replace("trace-aaaa", "trace-bbbb").replace("1111222233334444", "5555666677778888");
const multi = []
  .concat(section(P, 100, "https://api.example.test/one", "POST", "200 OK"))
  .concat(section(P, 200, "https://api.example.test/two", "GET", "200 OK"))
  .concat(section(PB, 300, "https://api.example.test/three", "PUT", "500 Internal Server Error"));
for (const msTime of [true, false]) {
  const evs = multi.map((raw, i) => ({
    _raw: raw,
    _time: msTime ? new Date(base + i).toISOString() : "2026-03-10T10:00:00.000Z",
  })).reverse();
  r = T.parseEvents(evs);
  assert.strictEqual(r.calls.length, 3, "msTime=" + msTime);
  assert.deepStrictEqual(r.calls.map((x) => x.uri.split("/").pop()), ["one", "two", "three"]);
  assert.deepStrictEqual(r.calls.map((x) => x.method), ["POST", "GET", "PUT"]);
  assert.deepStrictEqual(r.calls.map((x) => T.statusClass(x.status)), ["2xx", "2xx", "5xx"]);
  r.calls.forEach((x) => {
    const name = x.uri.split("/").pop();
    assert.strictEqual(x.request.body, '{"step":"https://api.example.test/' + name + '"}');
    assert.strictEqual(x.response.body, '{"done":"https://api.example.test/' + name + '"}');
    assert.deepStrictEqual(x.complete, { request: true, response: true });
    assert.strictEqual(x.lines.length, 9);
  });
}
// Same extract as one multi-line event.
r = T.parseEvents([{ _raw: multi.join("\n") }]);
assert.deepStrictEqual(r.calls.map((x) => x.method), ["POST", "GET", "PUT"]);

// Marker lines with any number of "=" (long markers as in the real logs), trailing spaces.
const LONG = "==========================";
const LONG_END = "=============================================";
const longLog = LOG.map((l) => l
  .replace("==============request begin=============", LONG + "request begin" + LONG_END)
  .replace("==============request end=============", LONG + "request end" + LONG_END + "  ")
  .replace("==============response begin=============", LONG + "response begin" + LONG_END)
  .replace("==============response end=============", LONG + "response end" + LONG_END));
assert.ok(longLog[0].endsWith("==========================request begin============================================="));
r = T.parseEvents([{ _raw: longLog.join("\n") }]);
assert.strictEqual(r.calls.length, 1);
assert.strictEqual(r.unmatched, 0);
assert.deepStrictEqual(r.calls[0].complete, { request: true, response: true });
assert.strictEqual(r.calls[0].status, "200 OK");
// Exact marker lines from the real logs (response markers have a different "=" count).
const realMarkers = LOG.map((l) => l
  .replace("==============request begin=============", "==========================request begin=============================================")
  .replace("==============request end=============", "==========================request end=============================================")
  .replace("==============response begin=============", "===========================response begin==========================================")
  .replace("==============response end=============", "===========================response end=========================================="));
r = T.parseEvents([{ _raw: realMarkers.join("\n") }]);
assert.strictEqual(r.calls.length, 1);
assert.strictEqual(r.unmatched, 0);
assert.deepStrictEqual(r.calls[0].complete, { request: true, response: true });
assert.ok(r.calls[0].response.body.startsWith('{"serviceResponseHeader"'));

// Long and short markers mixed across sections.
r = T.parseEvents([{ _raw: longLog.concat(LOG).join("\n") }]);
assert.strictEqual(r.calls.length, 2);

// formatBody
let f = T.formatBody('{"a":1}');
assert.strictEqual(f.text, '{\n  "a": 1\n}');
assert.strictEqual(f.note, "");
f = T.formatBody('{"serviceRequestHeader":"{"applicationCode":"AAA","applicationSubCode":"BBB"}}');
assert.deepStrictEqual(JSON.parse(f.text), { serviceRequestHeader: { applicationCode: "AAA", applicationSubCode: "BBB" } });
assert.ok(f.note.includes("not valid JSON"));
f = T.formatBody("{broken");
assert.strictEqual(f.text, "{broken");
assert.ok(f.note.includes("Not valid JSON"));
assert.deepStrictEqual(T.formatBody("plain text"), { text: "plain text", note: "" });
assert.deepStrictEqual(T.formatBody(""), { text: "", note: "" });

// formatBody with masking: masked after formatting, including keys inside the
// repaired nested object; unformattable bodies are masked as logged.
const M = require("../public/mask.js");
const rules = [
  { enabled: true, type: "json", pattern: "accountNo", mode: "last4" },
  { enabled: true, type: "json", pattern: "pin", mode: "fixed" },
];
const mask = (t) => M.applyRules(t, rules, "s");
f = T.formatBody('{"serviceRequestHeader":"{"accountNo":"0123456789","pin":1234}}', mask);
assert.deepStrictEqual(JSON.parse(f.text), { serviceRequestHeader: { accountNo: "******6789", pin: "********" } });
assert.ok(!f.text.includes("0123456789") && !f.text.includes("1234"));
f = T.formatBody('{"accountNo":"0123456789", broken', mask);
assert.strictEqual(f.text, '{"accountNo":"******6789", broken');
f = T.formatBody('plain pin text', mask); // no JSON key -> unchanged
assert.strictEqual(f.text, "plain pin text");
assert.deepStrictEqual(T.formatBody("", mask), { text: "", note: "" });

// mapUris: URI list rows (newest first, as from "| table _time URI") matched to calls.
{
  const evs = multi.map((raw, i) => ({ _raw: raw, _time: new Date(base + i).toISOString() })).reverse();
  const calls = T.parseEvents(evs).calls; // one, two, three
  const at = (callIdx) => calls[callIdx].startTime;
  const items = [
    { time: at(2) + 1, uri: "https://api.example.test/three" },
    { time: at(1) + 1, uri: "https://api.example.test/two" },
    { time: at(0) + 1, uri: " https://api.example.test/one " },
    { time: at(0) + 5, uri: "https://api.example.test/missing" },
    { time: at(2), uri: "" },
  ];
  const m = T.mapUris(items, calls);
  assert.deepStrictEqual(m.map((x) => x.uri.split("/").pop()), ["one", "missing", "two", "three"]);
  assert.deepStrictEqual(m.map((x) => x.call), [0, -1, 1, 2]);
  // Same URI twice: each row gets its own call, nearest in time; a third row has none left.
  const twice = T.parseEvents([{ _raw: LOG.concat(LOG).join("\n") }]).calls;
  twice[0].startTime = 1000; twice[1].startTime = 5000;
  const uri = twice[0].uri;
  const m2 = T.mapUris([{ time: 5100, uri }, { time: 900, uri }, { time: 9000, uri }], twice);
  assert.deepStrictEqual(m2.map((x) => [x.time, x.call]), [[900, 0], [5100, 1], [9000, -1]]);
  // Unknown times: rows take calls in order.
  const m3 = T.mapUris([{ time: NaN, uri }, { time: NaN, uri }], twice.map((c) => Object.assign({}, c, { startTime: NaN })));
  assert.deepStrictEqual(m3.map((x) => x.call).sort(), [0, 1]);
  assert.deepStrictEqual(T.mapUris([], calls), []);
}

// statusClass
assert.strictEqual(T.statusClass("200 OK"), "2xx");
assert.strictEqual(T.statusClass("503"), "5xx");
assert.strictEqual(T.statusClass(""), "");

// Overall performance rows and stats.
const pr = T.perfRows([
  { Endpoint: "/api/b", startTime: "1773108000500", endTime: "1773108000900", diffTime: "400" },
  { Endpoint: "/api/a", startTime: "1773108000100", endTime: "1773108000250", diffTime: "" },
  { Endpoint: "/api/c", startTime: "", endTime: "", diffTime: "x" },
], ["Endpoint", "startTime", "endTime", "diffTime"]);
assert.deepStrictEqual(pr.map((r) => r.endpoint), ["/api/a", "/api/b", "/api/c"]);
assert.strictEqual(pr[0].diff, 150); // end - start fallback
assert.strictEqual(pr[2].diff, null);
const ps = T.perfStats(pr);
assert.deepStrictEqual([ps.count, ps.timed, ps.total, ps.avg, ps.min, ps.max, ps.slowest], [3, 2, 550, 275, 150, 400, 1]);
assert.strictEqual(T.perfStats([]).avg, null);
// Positional fallback when names differ.
assert.strictEqual(T.perfRows([{ ep: "/x", s: "1", e: "4" }], ["_time", "ep", "s", "e"])[0].diff, 3);
assert.strictEqual(T.epochMs(1773108000100), 1773108000100);
assert.strictEqual(T.epochMs(1773108000), 1773108000000);
assert.strictEqual(T.epochMs(42), null);

// Rows of the analysis query: Message instead of _raw, Sequence gives the order (here the
// rows arrive shuffled and share one _time), and JSON-country messages have no prefix.
const SP = "10/03/26.700 [Default] info [DemoApp] [trace-sg] [span-sg] c.e.RequestLogging - ";
const seqRows = [
  { Sequence: "3", _time: "2026-03-10T10:00:00.000+08:00", Country: "SG", Message: SP + "Requst body:{\"a\":1}" },
  { Sequence: "1", _time: "2026-03-10T10:00:00.000+08:00", Country: "SG", Message: SP + "==========request begin==========" },
  { Sequence: "2", _time: "2026-03-10T10:00:00.000+08:00", Country: "SG", Message: SP + "URI : https://api.example.test/sg" },
  { Sequence: "4", _time: "2026-03-10T10:00:00.000+08:00", Country: "SG", Message: SP + "==========request end==========" },
  { Sequence: "5", _time: "2026-03-10T10:00:01.000+08:00", Country: "TH", Message: "==========request begin==========", _raw: "{\"message\":\"x\"}" },
  { Sequence: "6", _time: "2026-03-10T10:00:01.000+08:00", Country: "TH", Message: "URI : https://api.example.test/th" },
  { Sequence: "7", _time: "2026-03-10T10:00:01.000+08:00", Country: "TH", Message: "Method : GET" },
  { Sequence: "8", _time: "2026-03-10T10:00:01.000+08:00", Country: "TH", Message: "==========response begin==========" },
  { Sequence: "9", _time: "2026-03-10T10:00:01.000+08:00", Country: "TH", Message: "Status code : 200 OK" },
  { Sequence: "10", _time: "2026-03-10T10:00:01.000+08:00", Country: "TH", Message: "==========response end==========" },
  { Sequence: "11", _time: "2026-03-10T10:00:01.000+08:00", Country: "TH", Message: "some other TH line" },
];
const sr = T.parseEvents(seqRows);
assert.strictEqual(sr.calls.length, 2);
assert.strictEqual(sr.calls[0].uri, "https://api.example.test/sg");
assert.strictEqual(sr.calls[0].request.body, "{\"a\":1}");
assert.strictEqual(sr.calls[0].complete.request, true);
assert.strictEqual(sr.calls[1].uri, "https://api.example.test/th");
assert.strictEqual(sr.calls[1].method, "GET");
assert.strictEqual(sr.calls[1].status, "200 OK");
assert.strictEqual(sr.calls[1].app, "TH");
assert.strictEqual(sr.unmatched, 1);

// JSON lines with SessionId/SpanId columns: two interleaved calls stay apart.
const T1 = "0123456789abcdef0123456789abcdef";
const idRows = [
  ["==========request begin==========", "aaaaaaaaaaaaaaaa"],
  ["==========request begin==========", "bbbbbbbbbbbbbbbb"],
  ["URI : https://api.example.test/one", "aaaaaaaaaaaaaaaa"],
  ["URI : https://api.example.test/two", "bbbbbbbbbbbbbbbb"],
  ["==========request end==========", "aaaaaaaaaaaaaaaa"],
  ["==========request end==========", "bbbbbbbbbbbbbbbb"],
].map(([m, span], i) => ({ Sequence: String(i + 1), _time: "2026-03-10T10:00:01.000+08:00", Country: "TH", SessionId: T1, SpanId: span, Message: m }));
const ir = T.parseEvents(idRows);
assert.deepStrictEqual(ir.calls.map((c) => [c.uri, c.traceId, c.spanId]), [
  ["https://api.example.test/one", T1, "aaaaaaaaaaaaaaaa"],
  ["https://api.example.test/two", T1, "bbbbbbbbbbbbbbbb"],
]);

// Reference columns per call: Sequence range, time range, country, ids, host, source.
const refRows = idRows.map((r, i) => Object.assign({}, r, { host: "pod-host-" + (i % 2), source: "/var/th/log/pods/demo-" + (i % 2) + ".log" }));
const rr = T.parseEvents(refRows).calls;
assert.deepStrictEqual(rr[0].lineSeq, [1, 3, 5]);
assert.deepStrictEqual([rr[0].ref.seqFirst, rr[0].ref.seqLast], [1, 5]);
assert.deepStrictEqual(rr[0].ref.countries, ["TH"]);
assert.deepStrictEqual(rr[0].ref.sessionIds, [T1]);
assert.deepStrictEqual(rr[0].ref.spanIds, ["aaaaaaaaaaaaaaaa"]);
assert.deepStrictEqual(rr[0].ref.hosts, ["pod-host-0"]);
assert.deepStrictEqual(rr[0].ref.sources, ["/var/th/log/pods/demo-0.log"]);
assert.strictEqual(rr[0].ref.timeFirst, "2026-03-10T10:00:01.000+08:00");
// Prefixed raw lines without id columns: ids come from the log prefix.
const sgRef = T.parseEvents(seqRows).calls[0].ref;
assert.deepStrictEqual([sgRef.sessionIds, sgRef.spanIds, sgRef.countries], [["trace-sg"], ["span-sg"], ["SG"]]);

// ERROR / WARN lines: tied to the call with the same SessionId + SpanId (inside its
// Sequence range), else the same SessionId (nearest call), else none.
const S2 = "fedcba9876543210fedcba9876543210";
const issueRows = idRows.concat([
  { Sequence: "4", Level: "ERROR", Message: "java.lang.IllegalStateException: boom" , SessionId: T1, SpanId: "aaaaaaaaaaaaaaaa" },
  { Sequence: "20", Level: "warn", Message: "slow downstream", SessionId: T1, SpanId: "cccccccccccccccc" },
  { Sequence: "21", Level: "ERROR", Message: "other session failed", SessionId: S2, SpanId: "dddddddddddddddd" },
  { Sequence: "22", Level: "INFO", Message: "all good", SessionId: T1, SpanId: "aaaaaaaaaaaaaaaa" },
  { Sequence: "23", Message: "FATAL out of memory", SessionId: T1 },
]).map((r) => Object.assign({ _time: "2026-03-10T10:00:01.000+08:00", Country: "TH" }, r));
const isr = T.parseEvents(issueRows);
assert.strictEqual(isr.calls.length, 2);
assert.deepStrictEqual(isr.issues.map((x) => [x.level, x.call, x.match, x.where]), [
  ["ERROR", 0, "span", "inside"],
  ["WARN", 1, "session", "after"],
  ["ERROR", -1, "", ""],
  ["FATAL", 1, "session", "after"],
]);
assert.deepStrictEqual(isr.calls[0].issues.map((x) => x.text), ["java.lang.IllegalStateException: boom"]);
assert.strictEqual(isr.calls[1].issues.length, 2);
// Prefixed raw line: the level comes from the prefix; lower-case "error" in the text alone is ignored.
const rawIssue = T.parseEvents([
  { _raw: "10/03/26.900 [Default] WARN [DemoApp] [trace-sg] [span-sg] c.e.Pool - pool nearly full" },
  { _raw: "10/03/26.901 [Default] info [DemoApp] [trace-sg] [span-sg] c.e.Svc - no error here" },
]).issues;
assert.deepStrictEqual(rawIssue.map((x) => [x.level, x.sessionId, x.call]), [["WARN", "trace-sg", -1]]);
assert.strictEqual(T.normLevel("warning"), "WARN");
assert.strictEqual(T.normLevel("Severe"), "ERROR");
assert.strictEqual(T.normLevel("debug"), "");

// First URI not in the extract: mapped to the Request body logged before the first
// "request begin" (the log started mid-call, so its URI line is missing).
const MP = (ms) => "10/03/26." + ms + " [Default] info [DemoApp] [trace-mid] [span-mid] c.e.RequestLogging - ";
const MP2 = (ms) => "10/03/26." + ms + " [Default] info [DemoApp] [trace-mid] [span-two] c.e.RequestLogging - ";
const midRows = [
  MP(101) + 'Requst body:{"step":1}',
  MP(102) + "==========request end==========",
  MP(103) + "==========response begin==========",
  MP(104) + "Status code : 200 OK",
  MP(105) + "==========response end==========",
  MP2(201) + "==========request begin==========",
  MP2(202) + "URI : https://api.example.test/second",
  MP2(203) + "==========request end==========",
].map((m, i) => ({ Sequence: String(i + 1), _time: "2026-03-10T10:00:00." + (101 + i) + "+08:00", Message: m }));
const mid = T.parseEvents(midRows).calls;
assert.strictEqual(mid.length, 2);
assert.deepStrictEqual([mid[0].begun, mid[0].uri, mid[0].request.body, mid[0].status], [false, "", '{"step":1}', "200 OK"]);
assert.strictEqual(mid[1].begun, true);
const midMap = T.mapUris([
  { time: Date.parse("2026-03-10T10:00:00.106+08:00"), uri: "https://api.example.test/second" },
  { time: Date.parse("2026-03-10T10:00:00.100+08:00"), uri: "https://api.example.test/first" },
], mid);
assert.deepStrictEqual(midMap.map((m) => [m.uri, m.call, m.inferred]), [
  ["https://api.example.test/first", 0, "request"],
  ["https://api.example.test/second", 1, ""],
]);
// Only the first URI is inferred, and only onto a call with a Request body before the first begin.
const noBody = mid.map((c, i) => (i === 0 ? Object.assign({}, c, { request: { headers: "", body: "" } }) : c));
assert.strictEqual(T.mapUris([{ time: 1, uri: "https://api.example.test/first" }], noBody)[0].call, -1);

// Newest URI not in the extract: mapped to the Response logged after the last
// "response end" (the log ends mid-call, so that call has no URI line).
const EP = (ms, span) => "10/03/26." + ms + " [Default] info [DemoApp] [trace-end] [" + span + "] c.e.RequestLogging - ";
const endLines = [
  [EP(301, "s1") + "==========request begin=========="],
  [EP(302, "s1") + "URI : https://api.example.test/one"],
  [EP(303, "s1") + "==========request end=========="],
  [EP(304, "s1") + "==========response begin=========="],
  [EP(305, "s1") + "Status code : 200 OK"],
  [EP(306, "s1") + "==========response end=========="],
  [EP(307, "s2") + "==========response begin=========="],
  [EP(308, "s2") + "Status code : 502 Bad Gateway"],
  [EP(309, "s2") + 'Response body:{"error":"upstream"}'],
];
const endRows = endLines.map(([m], i) => ({ Sequence: String(i + 1), _time: "2026-03-10T10:00:00." + (301 + i) + "+08:00", Message: m }));
const endCalls = T.parseEvents(endRows).calls;
assert.strictEqual(endCalls.length, 2);
assert.deepStrictEqual([endCalls[1].uri, endCalls[1].status, endCalls[1].complete.response], ["", "502 Bad Gateway", false]);
const t = (ms) => Date.parse("2026-03-10T10:00:00." + ms + "+08:00");
assert.deepStrictEqual(T.mapUris([
  { time: t(308), uri: "https://api.example.test/two" },
  { time: t(301), uri: "https://api.example.test/one" },
], endCalls).map((m) => [m.uri, m.call, m.inferred]), [
  ["https://api.example.test/one", 0, ""],
  ["https://api.example.test/two", 1, "response"],
]);
// Only one URI in the list and it is not in the extract: tried at the end too.
assert.deepStrictEqual(T.mapUris([{ time: t(308), uri: "https://api.example.test/two" }], [endCalls[1]])
  .map((m) => [m.call, m.inferred]), [[0, "response"]]);
// Both edges at once: oldest -> leading Request body, newest -> trailing Response.
const both = mid.slice(0, 1).concat(endCalls);
assert.deepStrictEqual(T.mapUris([
  { time: t(309), uri: "https://api.example.test/two" },
  { time: t(301), uri: "https://api.example.test/one" },
  { time: t(100), uri: "https://api.example.test/first" },
], both).map((m) => [m.uri, m.call, m.inferred]), [
  ["https://api.example.test/first", 0, "request"],
  ["https://api.example.test/one", 1, ""],
  ["https://api.example.test/two", 2, "response"],
]);
// A call that has no Response at all is not used at the end.
const noResp = [endCalls[0], Object.assign({}, endCalls[1], { status: "", response: { headers: "", body: "" } })];
assert.strictEqual(T.mapUris([{ time: t(301), uri: "https://api.example.test/one" }, { time: t(308), uri: "https://api.example.test/x" }], noResp)[1].call, -1);

// Tags before the message ("[AUDIT ...] Request body: ...") are skipped, in raw lines and bare messages.
const TAG = "[AUDIT ok guest] ";
const tagRows = [
  ["", SP + TAG + "Request body: {\"id\":\"one\"}"],
  ["", SP + "==========request end=========="],
  ["TH", TAG + "==========request begin=========="],
  ["TH", TAG + "URI : https://api.example.test/two"],
  ["TH", TAG + "Request body: {\"id\":\"two\"}"],
  ["TH", "[AUDIT] [x] Response body: {\"ok\":true}"],
].map(([c, m], i) => ({ Sequence: String(i + 1), _time: "2026-03-10T10:00:01.000+08:00", Country: c || "SG", Message: m }));
const tr = T.parseEvents(tagRows);
assert.strictEqual(tr.unmatched, 0);
assert.strictEqual(tr.calls.length, 2);
assert.strictEqual(tr.calls[0].request.body, "{\"id\":\"one\"}");
assert.strictEqual(tr.calls[0].begun, false);
assert.strictEqual(tr.calls[1].uri, "https://api.example.test/two");
assert.strictEqual(tr.calls[1].request.body, "{\"id\":\"two\"}");
assert.strictEqual(tr.calls[1].response.body, "{\"ok\":true}");
// The tagged Request body before the first "request begin" is mapped to the first URI.
const tm = T.mapUris([{ time: Date.parse("2026-03-10T10:00:01.000+08:00"), uri: "https://api.example.test/one" }, { time: Date.parse("2026-03-10T10:00:01.000+08:00"), uri: "https://api.example.test/two" }].reverse(), tr.calls);
assert.deepStrictEqual(tm.map((x) => [x.call, x.inferred]), [[0, "request"], [1, ""]]);

// Free-text body lines with JSON ("notify client Response: {...}") count as bodies.
const nameRows = [
  "==========request begin==========",
  "URI : https://api.example.test/one",
  "Request body: {\"id\":\"one\"}",
  "==========response begin==========",
  "Status code : 200 OK",
  "Response body: {\"ok\":true}",
  TAG + "notify client Response: {\"late\":true}", // the call has a body: not replaced
  "==========response end==========",
  TAG + "check Response: OK",                        // not JSON: not a body
  TAG + "notify client Response: {\"clientRef\":\"demo\"}",
].map((m, i) => ({ Sequence: String(i + 1), _time: "2026-03-10T10:00:01.000+08:00", Country: "TH", Message: m }));
const nr = T.parseEvents(nameRows);
assert.strictEqual(nr.unmatched, 1);
assert.strictEqual(nr.calls.length, 2);
assert.strictEqual(nr.calls[0].response.body, "{\"ok\":true}");
assert.strictEqual(nr.calls[0].lines.length, 8);
assert.strictEqual(nr.calls[1].response.body, "{\"clientRef\":\"demo\"}");
assert.strictEqual(nr.calls[1].begun, false);
// That last Response (after the last "response end") is mapped to the URI that is not in the extract.
const nt = Date.parse("2026-03-10T10:00:01.000+08:00");
const nm = T.mapUris([{ time: nt, uri: "https://api.example.test/two" }, { time: nt, uri: "https://api.example.test/one" }], nr.calls);
assert.deepStrictEqual(nm.map((x) => [x.uri, x.call, x.inferred]),
  [["https://api.example.test/one", 0, ""], ["https://api.example.test/two", 1, "response"]]);
assert.strictEqual(T.parseEvents([{ _raw: SP + "update Request: [1,2]" }]).calls[0].request.body, "[1,2]");

// Only the first URI is missing: its Request body is at the start and its Response at the end.
// The two are joined into one call instead of an extra "(no URI)" entry.
const joinRows = [
  TAG + "Request body: {\"id\":\"first\"}",
  "==========request end==========",
  "WARN line for the first call",
  "==========request begin==========",
  "URI : https://api.example.test/two",
  "Request body: {\"id\":\"two\"}",
  "==========response begin==========",
  "Status code : 200 OK",
  "==========response end==========",
  TAG + "notify client Response: {\"clientRef\":\"first\"}",
].map((m, i) => ({ Sequence: String(i + 1), _time: "2026-03-10T10:00:0" + i + ".000+08:00", Country: "TH", Message: m }));
const jr = T.parseEvents(joinRows);
assert.strictEqual(jr.calls.length, 3);
const jt = (s) => Date.parse("2026-03-10T10:00:0" + s + ".000+08:00");
const jItems = [{ time: jt(4), uri: "https://api.example.test/two" }, { time: jt(0), uri: "https://api.example.test/first" }];
const jm = T.mapUris(jItems, jr.calls);
assert.deepStrictEqual(jm.map((x) => [x.call, x.inferred, x.join]), [[0, "request", 2], [1, "", undefined]]);
const jj = T.joinCalls(jr.calls, jm, jr.issues);
assert.strictEqual(jj.calls.length, 2);
assert.deepStrictEqual(jj.mapped.map((x) => [x.call, x.inferred]), [[0, "request+response"], [1, ""]]);
const first = jj.calls[0];
assert.strictEqual(first.joined, true);
assert.strictEqual(first.request.body, "{\"id\":\"first\"}");
assert.strictEqual(first.response.body, "{\"clientRef\":\"first\"}");
assert.strictEqual(first.lines.length, 3);
assert.strictEqual(first.ref.seqFirst, 1);
assert.strictEqual(first.ref.seqLast, 10);
assert.strictEqual(first.durationMs, 9000);
assert.strictEqual(jj.calls[1].uri, "https://api.example.test/two");
// No URI List entry joins anything; joinCalls then changes nothing.
const none = T.joinCalls(jr.calls, T.mapUris([], jr.calls), jr.issues);
assert.strictEqual(none.calls.length, 3);
// When the newest URI is missing too, it gets the Response (no join).
const jm2 = T.mapUris([{ time: jt(9), uri: "https://api.example.test/late" }].concat(jItems), jr.calls);
assert.deepStrictEqual(jm2.map((x) => [x.call, x.inferred, x.join]), [[0, "request", undefined], [1, "", undefined], [2, "response", undefined]]);
assert.strictEqual(T.joinCalls(jr.calls, jm2, jr.issues).calls.length, 3);
// Joined even when the later call has a Request of its own: the first URI's Request is kept.
const withReq = jr.calls.map((c, i) => (i === 2 ? Object.assign({}, c, { method: "POST", request: { headers: "", body: "{\"down\":1}" } }) : c));
const wm = T.mapUris(jItems, withReq);
assert.strictEqual(wm[0].join, 2);
const wj = T.joinCalls(withReq, wm, []);
assert.strictEqual(wj.calls.length, 2);
assert.strictEqual(wj.calls[0].request.body, "{\"id\":\"first\"}");
assert.strictEqual(wj.calls[0].method, "POST");
assert.strictEqual(wj.calls[0].response.body, "{\"clientRef\":\"first\"}");

// The first call's Response arrives as a full response block on another span, before a later
// call finishes (overlapping spans), plus a free-text Request line of its own.
const SPX = SP.replace("[span-sg]", "[span-x]"), SPY = SP.replace("[span-sg]", "[span-y]");
const overlapRows = [
  SP + "Request body: {\"id\":\"first\"}",
  SP + "==========request end==========",
  SPY + "==========request begin==========",
  SPY + "URI : https://api.example.test/two",
  SPX + TAG + "notify client Request: {\"down\":1}",
  SPX + "==========response begin==========",
  SPX + "Status code : 201 Created",
  SPX + "Response body: {\"done\":true}",
  SPX + "==========response end==========",
  SPY + "==========response begin==========",
  SPY + "Status code : 200 OK",
  SPY + "==========response end==========",
].map((m, i) => ({ Sequence: String(i + 1), _time: "2026-03-10T10:00:01.000+08:00", Country: "SG", Message: m }));
const orr = T.parseEvents(overlapRows);
assert.strictEqual(orr.calls.length, 3);
const ot = Date.parse("2026-03-10T10:00:01.000+08:00");
const om = T.mapUris([{ time: ot, uri: "https://api.example.test/two" }, { time: ot, uri: "https://api.example.test/first" }], orr.calls);
const oj = T.joinCalls(orr.calls, om, orr.issues);
assert.strictEqual(oj.calls.length, 2);
assert.deepStrictEqual(oj.mapped.map((x) => [x.uri, x.call, x.inferred]),
  [["https://api.example.test/first", 0, "request+response"], ["https://api.example.test/two", 1, ""]]);
assert.strictEqual(oj.calls[0].request.body, "{\"id\":\"first\"}");
assert.strictEqual(oj.calls[0].status, "201 Created");
assert.strictEqual(oj.calls[0].response.body, "{\"done\":true}");
assert.deepStrictEqual(oj.calls[0].lineSeq, [1, 2, 5, 6, 7, 8, 9]);
assert.strictEqual(oj.calls[0].ref.seqLast, 9);
assert.strictEqual(oj.calls[1].status, "200 OK");

// "<URL> -New Response body : {...}_": text before, "body" before the colon, junk after the JSON.
const nb = T.parseEvents([{ Sequence: "1", Country: "TH", Message: TAG + "https://api.example.test/get -New Response body : {\"traceId\":\"t1\",\"spanId\":\"s1\"}_" }]);
assert.strictEqual(nb.unmatched, 0);
assert.strictEqual(nb.calls[0].response.body, "{\"traceId\":\"t1\",\"spanId\":\"s1\"}");
assert.strictEqual(nb.calls[0].uri, "");
// A plain "Response body:" line keeps its text as logged.
assert.strictEqual(T.parseEvents([{ Message: "Response body: {\"a\":1}_" }]).calls[0].response.body, "{\"a\":1}_");

// Sequence diagram from the API list rows: participants from Direction, sessions kept together.
const seq = T.apiSequence([
  { Sequence: "1", SessionId: "s1", Direction: "WEB -> BE", API: "/aa/bb/api/apply" },
  { Sequence: "2", SessionId: "s2", Direction: ["WEB -> BE"], API: "/aa/bb/api/status" },
  { Sequence: "3", SessionId: "s1", Direction: "BE -> CARDSVC", API: "/cardsvc/v1/check" },
  { Sequence: "4", SessionId: "s1", Direction: "CARDSVC", API: "" },
  { Sequence: "5", SessionId: "s1", Direction: 'say "hi" -> BE', API: "/x\ny" },
]);
assert.strictEqual(seq.uml, [
  "@startuml",
  "autonumber",
  "skinparam maxMessageSize 60",
  'participant "WEB" as P1',
  'participant "BE" as P2',
  'participant "CARDSVC" as P3',
  'participant "Caller" as P4',
  "participant \"say 'hi'\" as P5",
  "",
  "== Session 1 · apply ==",
  "P1 -> P2 : /aa/bb/api/apply",
  "P2 -> P3 : /cardsvc/v1/check",
  "P3 --> P2 : /cardsvc/v1/check",
  "P2 --> P1 : /aa/bb/api/apply",
  "P4 -> P3 : (no API)",
  "P3 --> P4 : (no API)",
  "P5 -> P2 : /x y",
  "P2 --> P5 : /x y",
  "== Session 2 · status ==",
  "P1 -> P2 : /aa/bb/api/status",
  "P2 --> P1 : /aa/bb/api/status",
  "@enduml",
].join("\n"));
assert.deepStrictEqual(seq.participants, ["WEB", "BE", "CARDSVC", "Caller", 'say "hi"']);
assert.deepStrictEqual(seq.steps[0], { divider: "Session 1 · apply" });
assert.deepStrictEqual(seq.steps[1], { from: "WEB", to: "BE", label: "/aa/bb/api/apply" });
assert.deepStrictEqual(seq.steps[3], { from: "CARDSVC", to: "BE", label: "/cardsvc/v1/check", response: true });
assert.strictEqual(seq.steps.length, 12);
// Nested calls: BE calls two services while WEB -> BE is open; WEB's next call closes it.
const nest = T.apiSequence(["WEB -> BE:/a", "BE -> CARD:/c", "BE -> LIMIT:/l", "WEB -> BE:/b"]
  .map((x) => ({ SessionId: "s", Direction: x.split(":")[0], API: x.split(":")[1] })));
assert.deepStrictEqual(nest.uml.split("\n").slice(9), [
  "P1 -> P2 : /a", "P2 -> P3 : /c", "P3 --> P2 : /c", "P2 -> P4 : /l", "P4 --> P2 : /l",
  "P2 --> P1 : /a", "P1 -> P2 : /b", "P2 --> P1 : /b", "@enduml",
]);
assert.strictEqual(T.apiSequence([]).uml, "@startuml\nautonumber\nskinparam maxMessageSize 60\n@enduml");

// Session dividers: number + the first API's last part that is not an id; no Session Ids shown.
const names = T.apiSequence([
  { SessionId: "a", Direction: "WEB -> BE", API: "/api/v1/customers/12345?x=1" },
  { SessionId: "b", Direction: "WEB -> BE", API: "/api/orders/0123456789abcdef/" },
  { SessionId: "c", Direction: "WEB -> BE", API: "/123/456" },
  { SessionId: "d", Direction: "WEB -> BE", API: "/api/items/123e4567-e89b-12d3-a456-426614174000" },
]);
assert.deepStrictEqual(names.steps.filter((x) => x.divider).map((x) => x.divider),
  ["Session 1 · customers", "Session 2 · orders", "Session 3", "Session 4 · items"]);
assert.ok(!names.uml.includes("== Session a") && !seq.uml.includes("s1"));

// messageBody: the JSON body of a Compare API message (tags, raw line prefix, trailing text dropped).
assert.deepStrictEqual(T.messageBody('[AUDIT ok guest] Request body: {"a":1}_'), { text: "Request body", body: '{"a":1}' });
assert.deepStrictEqual(T.messageBody('notify client Request: {"a":[1]}'), { text: "notify client Request", body: '{"a":[1]}' });
assert.deepStrictEqual(T.messageBody("10/03/26.305 " + P + 'Request body:{"x":true}'), { text: "Request body", body: '{"x":true}' });
assert.deepStrictEqual(T.messageBody("plain text"), { text: "plain text", body: "" });
assert.deepStrictEqual(T.messageBody(null), { text: "", body: "" });
// parseJson: plain, repaired, not JSON.
assert.deepStrictEqual(T.parseJson('{"h":"{"code":"AAA"}}'), { h: { code: "AAA" } });
assert.strictEqual(T.parseJson("nope"), null);
// compareBodies: paths in first-seen order; missing field = different; non-JSON bodies ignored.
const cmp = T.compareBodies(['{"a":1,"b":{"c":"x"},"l":[{"k":"v"}],"e":[]}', '{"a":2,"b":{"c":"x"},"l":[{"k":"v"}],"n":null}', "not json"]);
assert.deepStrictEqual(cmp.json, [true, true, false]);
assert.deepStrictEqual(cmp.rows.map((r) => [r.path, r.values, r.same]), [
  ["a", ["1", "2", undefined], false],
  ["b.c", ["x", "x", undefined], true],
  ["l[0].k", ["v", "v", undefined], true],
  ["e", ["[]", undefined, undefined], false],
  ["n", [undefined, "null", undefined], false],
]);
assert.deepStrictEqual(T.compareBodies(["5"]), { json: [false], rows: [] }); // only objects and arrays count as bodies

// compareColumns: Request and Response paired by Session Id, k-th with k-th; ids give the order.
const cc = T.compareColumns(["S2", "S1", "S3"], {
  request: [{ SessionId: "S1", Message: 'Request body: {"a":1}' }, { SessionId: ["S2"], Message: 'Request body: {"a":2}' },
    { SessionId: "S2", Message: 'Request body: {"a":3}' }],
  response: [{ SessionId: "S1", Message: 'Response body: {"ok":true}' }, { SessionId: "S2", Message: "no body here" }],
});
assert.deepStrictEqual(cc.map((c) => [c.sid, c.k, c.count]), [["S2", 0, 2], ["S2", 1, 2], ["S1", 0, 1]]);
assert.deepStrictEqual(cc[0].parts.request, { message: 'Request body: {"a":2}', text: "Request body", body: '{"a":2}' });
assert.deepStrictEqual(cc[0].parts.response, { message: "no body here", text: "no body here", body: "" });
assert.strictEqual(cc[1].parts.response, null); // S2 has one response for two requests
assert.strictEqual(cc[2].parts.response.body, '{"ok":true}');
// One side only: the other is not there at all.
assert.deepStrictEqual(Object.keys(T.compareColumns(["S1"], { response: [{ SessionId: "S1", Message: "x" }] })[0].parts), ["response"]);

// mapUris: a path row (URL=, Pattern= lines) matches the call with that path after the host.
const pc = (uri, t) => ({ uri, startTime: t, begun: true, complete: { request: true, response: true }, request: {}, response: {} });
const pathCalls = [pc("https://api.example.test/aa/create", 100), pc("https://api.example.test/aa/status?x=1", 200)];
const pm = T.mapUris([{ time: 200, uri: "/aa/status?x=1" }, { time: 100, uri: "https://api.example.test/aa/create" }, { time: 300, uri: "/aa/other" }], pathCalls);
assert.deepStrictEqual(pm.map((r) => [r.uri, r.call]), [["https://api.example.test/aa/create", 0], ["/aa/status?x=1", 1], ["/aa/other", -1]]);

console.log("trace.test.js: all passed");
