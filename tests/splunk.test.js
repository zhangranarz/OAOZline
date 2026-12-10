// Run: node tests/splunk.test.js
const assert = require("assert");
const S = require("../public/splunk.js");

// Default: SG selected, MY not.
const d = S.clone(S.DEFAULT_CONFIG);
assert.strictEqual(S.buildQuery(d), 'source="/var/sg/log/pods/spl-banking-*log" earliest=-24h');

// Both countries selected -> OR group; disabled and blank rows are skipped.
d.sources[1].enabled = true;
d.sources.push({ enabled: false, country: "TH", source: "/ignored" });
d.sources.push({ enabled: true, country: "XX", source: "   " });
d.index = "main";
d.terms = ["ERROR"];
assert.strictEqual(S.buildQuery(d),
  'index="main" (source="/var/sg/log/pods/spl-banking-*log" OR source="/var/my/log/pods/spl-banking-*log") earliest=-24h "ERROR"');

// Multiple terms: each quoted, blanks skipped, user-typed outer quotes not doubled,
// inner quotes escaped.
assert.deepStrictEqual(S.activeTerms({ terms: ["", "  "] }), []);
assert.strictEqual(
  S.buildQuery({ earliest: "", sources: [{ source: "/x" }], terms: ["ERROR", "", '"REF123"', " timeout ", 'say "hi"'] }),
  'source="/x" "ERROR" "REF123" "timeout" "say \\"hi\\""');
assert.strictEqual(S.buildQuery({ earliest: "", sources: [] }), ""); // terms missing

// Escaping and empty config.
assert.strictEqual(S.quote('a"b\\c'), '"a\\"b\\\\c"');
assert.strictEqual(S.buildQuery({ sources: [], earliest: "" }), "");

// clone() must not share arrays with the default.
assert.notStrictEqual(d.sources, S.DEFAULT_CONFIG.sources);
assert.strictEqual(S.DEFAULT_CONFIG.sources.length, 2);

// Splunk URL check.
assert.ok(S.checkUrl("https://h:8089"));
assert.strictEqual(S.checkUrl("h:8089"), null);
assert.strictEqual(S.checkUrl("ftp://h"), null);
assert.strictEqual(S.checkUrl(""), null);

console.log("splunk.test.js: all passed");
