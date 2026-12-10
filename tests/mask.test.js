// Run: node tests/mask.test.js
const assert = require("assert");
const M = require("../public/mask.js");

// SHA-256 known vectors.
assert.strictEqual(M.sha256Hex(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
assert.strictEqual(M.sha256Hex("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
assert.strictEqual(M.sha256Hex("a".repeat(1000)).length, 64);

// Modes.
const mv = (v, m) => M.maskValue(v, m, "salt");
assert.strictEqual(mv("S3cret!", "fixed"), "********");
assert.strictEqual(mv("123456", "full"), "******");
assert.strictEqual(mv("0123456789", "last4"), "******6789");
assert.strictEqual(mv("123", "last4"), "***");
assert.strictEqual(mv("4111111111111111", "first6last4"), "411111******1111");
assert.strictEqual(mv("12345678", "first6last4"), "****5678");
assert.strictEqual(mv("Jane Doe", "firstlast"), "J******e");
assert.strictEqual(mv("Jo", "firstlast"), "**");
assert.strictEqual(mv("jane.doe@example.com", "email"), "j***@example.com");
assert.strictEqual(mv("not-an-email", "email"), "************");
assert.match(mv("SESSION-0042", "hash"), /^#[0-9a-f]{12}$/);
assert.strictEqual(mv("SESSION-0042", "hash"), mv("SESSION-0042", "hash")); // stable
assert.notStrictEqual(M.maskValue("X", "hash", "a"), M.maskValue("X", "hash", "b")); // salted
assert.strictEqual(mv("x", "redact"), "[REDACTED]");
assert.strictEqual(mv("x", "remove"), "");
assert.strictEqual(mv("x", "unknown-mode"), "********"); // falls back to fixed
for (const m of M.MODES) assert.strictEqual(typeof M.maskValue(m.example, m.id, "s"), "string");

const R = (type, pattern, mode, enabled = true) => ({ enabled, type, pattern, mode });

// JSON: strings, numbers, spacing, key case-insensitive, other keys untouched.
assert.strictEqual(
  M.applyRules('{"cardNumber": "4111111111111111", "amount": 10.5, "AccountNo":123456789}',
    [R("json", "cardnumber", "first6last4"), R("json", "accountNo", "last4")], "s"),
  '{"cardNumber": "411111******1111", "amount": 10.5, "AccountNo":"*****6789"}');
// JSON string with escaped quote inside the value.
assert.strictEqual(M.applyRules('{"name":"Jane \\"JD\\" Doe"}', [R("json", "name", "fixed")]), '{"name":"********"}');
// Escaped JSON inside a log line.
assert.strictEqual(
  M.applyRules('payload={\\"pin\\":\\"1234\\",\\"accountNo\\":\\"0123456789\\",\\"otp\\":987654}',
    [R("json", "pin", "fixed"), R("json", "accountNo", "last4"), R("json", "otp", "fixed")]),
  'payload={\\"pin\\":\\"********\\",\\"accountNo\\":\\"******6789\\",\\"otp\\":\\"********\\"}');
// Key must match exactly, not as a substring.
assert.strictEqual(M.applyRules('{"pinned":"yes"}', [R("json", "pin", "fixed")]), '{"pinned":"yes"}');

// XML: plain, namespace, attributes, case-insensitive, escaped.
assert.strictEqual(
  M.applyRules('<a><CardNo>4111111111111111</CardNo><ns:AccountNo type="SA">0123456789</ns:AccountNo></a>',
    [R("xml", "cardno", "first6last4"), R("xml", "AccountNo", "last4")]),
  '<a><CardNo>411111******1111</CardNo><ns:AccountNo type="SA">******6789</ns:AccountNo></a>');
assert.strictEqual(
  M.applyRules("&lt;Password&gt;S3cret&lt;/Password&gt;", [R("xml", "Password", "fixed")]),
  "&lt;Password&gt;********&lt;/Password&gt;");
assert.strictEqual(M.applyRules("<PasswordHint>x</PasswordHint>", [R("xml", "Password", "fixed")]),
  "<PasswordHint>x</PasswordHint>");

// Exact text: case-sensitive, every occurrence, regex characters are literal.
assert.strictEqual(M.applyRules("id A.B1 and A.B1 but a.b1, AxB1", [R("text", "A.B1", "fixed")]),
  "id ******** and ******** but a.b1, AxB1");

// Disabled and blank rules do nothing.
assert.strictEqual(M.applyRules('{"pin":"1"}', [R("json", "pin", "fixed", false), R("json", "  ", "fixed")]), '{"pin":"1"}');

// Replace with text: typed text, blank -> [MASKED], escaped for JSON / XML.
const RR = (type, pattern, replacement) => ({ enabled: true, type, pattern, mode: "replace", replacement });
assert.strictEqual(M.maskValue("x", "replace", "s", "<hidden>"), "<hidden>");
assert.strictEqual(M.maskValue("x", "replace", "s", ""), "[MASKED]");
assert.strictEqual(M.maskValue("x", "replace", "s"), "[MASKED]");
assert.strictEqual(M.applyRules('{"pin":"1234","n":5}', [RR("json", "pin", "PIN-HIDDEN")]), '{"pin":"PIN-HIDDEN","n":5}');
assert.strictEqual(M.applyRules('{"otp":987654}', [RR("json", "otp", "")]), '{"otp":"[MASKED]"}');
// Quotes and backslashes in the typed text keep the JSON valid.
const outJson = M.applyRules('{"pin":"1234"}', [RR("json", "pin", 'say "no" \\ ok')]);
assert.deepStrictEqual(JSON.parse(outJson), { pin: 'say "no" \\ ok' });
// Escaped JSON inside a log line: still parses after unescaping once.
const outEsc = M.applyRules('payload={\\"pin\\":\\"1234\\"}', [RR("json", "pin", 'a"b')]);
assert.deepStrictEqual(JSON.parse(JSON.parse('"' + outEsc.slice("payload=".length) + '"')), { pin: 'a"b' });
// XML: < > & are escaped; escaped XML gets double escaping.
assert.strictEqual(M.applyRules("<Password>x</Password>", [RR("xml", "Password", "<none> & gone")]),
  "<Password>&lt;none&gt; &amp; gone</Password>");
assert.strictEqual(M.applyRules("&lt;Password&gt;x&lt;/Password&gt;", [RR("xml", "Password", "<n>")]),
  "&lt;Password&gt;&amp;lt;n&amp;gt;&lt;/Password&gt;");
// Exact text: inserted as typed.
assert.strictEqual(M.applyRules("id SECRET-1 here", [RR("text", "SECRET-1", "<ID>")]), "id <ID> here");
// Other modes are not escaped (unchanged behaviour).
assert.strictEqual(M.applyRules('{"name":"Jane \\"JD\\" Doe"}', [R("json", "name", "firstlast")]),
  '{"name":"J*************e"}');

// Presets are well-formed.
const typeIds = M.TYPES.map((t) => t.id);
const modeIds = M.MODES.map((m) => m.id);
for (const r of M.PRESET_RULES) {
  assert.ok(typeIds.includes(r.type), r.type);
  assert.ok(modeIds.includes(r.mode), r.mode);
  assert.ok(r.pattern || (r.type === "text" && r.enabled === false), "blank preset must be an unticked text row");
}

console.log("mask.test.js: all passed");
