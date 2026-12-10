"use strict";
/*
 * Data masking engine. Pure functions, usable in the browser (window.OAOZMask)
 * and in Node tests (module.exports).
 *
 * A rule is { enabled, type, pattern, mode }:
 *   type "json" - mask the value of a JSON key: "key": "value" / "key": 123,
 *                 also escaped JSON inside log lines: \"key\":\"value\"
 *   type "xml"  - mask the text of an XML element: <Tag>value</Tag>, <ns:Tag a="1">value</ns:Tag>,
 *                 also escaped XML: &lt;Tag&gt;value&lt;/Tag&gt;
 *   type "text" - mask every exact (case-sensitive) occurrence of the text itself
 * Key and tag names match case-insensitively.
 */
(function (root) {
  /* ---------- SHA-256 (for the "hash" mode; synchronous, no dependencies) ---------- */
  const ror = (x, n) => (x >>> n) | (x << (32 - n));
  const PRIMES = [];
  for (let n = 2; PRIMES.length < 64; n++) if (PRIMES.every((p) => n % p)) PRIMES.push(n);
  const frac32 = (x) => Math.floor((x - Math.floor(x)) * 4294967296) >>> 0;
  const K = PRIMES.map((p) => frac32(Math.cbrt(p)));
  const H0 = PRIMES.slice(0, 8).map((p) => frac32(Math.sqrt(p)));

  function sha256Hex(str) {
    const bytes = new TextEncoder().encode(String(str));
    const total = Math.ceil((bytes.length + 9) / 64) * 64;
    const m = new Uint8Array(total);
    m.set(bytes);
    m[bytes.length] = 0x80;
    const dv = new DataView(m.buffer);
    const bits = bytes.length * 8;
    dv.setUint32(total - 8, Math.floor(bits / 4294967296));
    dv.setUint32(total - 4, bits >>> 0);
    const H = H0.slice();
    const w = new Uint32Array(64);
    for (let i = 0; i < total; i += 64) {
      for (let t = 0; t < 16; t++) w[t] = dv.getUint32(i + t * 4);
      for (let t = 16; t < 64; t++) {
        const s0 = ror(w[t - 15], 7) ^ ror(w[t - 15], 18) ^ (w[t - 15] >>> 3);
        const s1 = ror(w[t - 2], 17) ^ ror(w[t - 2], 19) ^ (w[t - 2] >>> 10);
        w[t] = (w[t - 16] + s0 + w[t - 7] + s1) >>> 0;
      }
      let [a, b, c, d, e, f, g, h] = H;
      for (let t = 0; t < 64; t++) {
        const t1 = (h + (ror(e, 6) ^ ror(e, 11) ^ ror(e, 25)) + ((e & f) ^ (~e & g)) + K[t] + w[t]) >>> 0;
        const t2 = ((ror(a, 2) ^ ror(a, 13) ^ ror(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
      H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
    }
    return H.map((x) => x.toString(16).padStart(8, "0")).join("");
  }

  /* ---------- Masking modes ---------- */
  const stars = (n) => "*".repeat(Math.max(n, 0));

  // Keep `start` leading and `end` trailing characters, star the rest.
  // Values too short to hide anything are fully starred.
  function keep(value, start, end) {
    const ch = Array.from(value);
    if (ch.length <= start + end) return stars(ch.length);
    return ch.slice(0, start).join("") + stars(ch.length - start - end) + (end ? ch.slice(-end).join("") : "");
  }

  const MODES = [
    { id: "fixed", label: "Fixed mask", example: "S3cret!Pass",
      use: "Passwords, PIN, CVV, OTP: hides the value and its length",
      fn: () => "********" },
    { id: "full", label: "Mask every character", example: "123456",
      use: "Short codes where the length is useful to see",
      fn: (v) => stars(Array.from(v).length) },
    { id: "last4", label: "Show last 4", example: "0123456789",
      use: "Account and phone numbers, ID numbers",
      fn: (v) => keep(v, 0, 4) },
    { id: "first6last4", label: "Show first 6 + last 4", example: "4111111111111111",
      use: "Card numbers (PCI style); short values fall back to last 4",
      fn: (v) => (Array.from(v).length >= 12 ? keep(v, 6, 4) : keep(v, 0, 4)) },
    { id: "firstlast", label: "Show first and last character", example: "Jane Doe",
      use: "Names, usernames",
      fn: (v) => keep(v, 1, 1) },
    { id: "email", label: "Email", example: "jane.doe@example.com",
      use: "Email addresses: keeps the first letter and the domain",
      fn: (v) => {
        const m = /^([^@\s]+)@([^@\s]+)$/.exec(v);
        return m ? Array.from(m[1])[0] + "***@" + m[2] : stars(Array.from(v).length);
      } },
    { id: "hash", label: "Hash token", example: "SESSION-0042",
      use: "Session IDs, customer IDs, tokens: the same value always gives the same token on this page, so you can follow it across lines",
      fn: (v, salt) => "#" + sha256Hex((salt || "") + v).slice(0, 12) },
    { id: "redact", label: "[REDACTED]", example: "Bearer abc.def.ghi",
      use: "Authorization headers, free text",
      fn: () => "[REDACTED]" },
    { id: "remove", label: "Remove value", example: "anything",
      use: "Values you never want to see; leaves the key or tag empty",
      fn: () => "" },
    { id: "replace", label: "Replace with text", example: "S3cret!Pass",
      use: "Your own text, typed next to the mode (blank gives [MASKED])",
      fn: (v, salt, text) => (text == null || String(text) === "" ? "[MASKED]" : String(text)) },
  ];
  const MODE_BY_ID = {};
  MODES.forEach((m) => { MODE_BY_ID[m.id] = m; });

  // replacement: the text for the "replace" mode (ignored by the other modes).
  function maskValue(value, mode, salt, replacement) {
    const m = MODE_BY_ID[mode] || MODE_BY_ID.fixed;
    return m.fn(String(value), salt, replacement);
  }

  // Escaping for typed replacement text, so it can't break the JSON / XML around it.
  const jsonEsc = (s) => s.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
  const xmlEsc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const same = (s) => s;

  /* ---------- Rules ---------- */
  const TYPES = [
    { id: "json", label: "JSON key" },
    { id: "xml", label: "XML tag" },
    { id: "text", label: "Exact text" },
  ];

  // Starting list for banking API logs; edit to match your field names.
  const PRESET_RULES = [
    { enabled: true, type: "json", pattern: "password", mode: "fixed" },
    { enabled: true, type: "json", pattern: "pin", mode: "fixed" },
    { enabled: true, type: "json", pattern: "otp", mode: "fixed" },
    { enabled: true, type: "json", pattern: "cvv", mode: "fixed" },
    { enabled: true, type: "json", pattern: "cardNumber", mode: "first6last4" },
    { enabled: true, type: "json", pattern: "accountNumber", mode: "last4" },
    { enabled: true, type: "json", pattern: "accountNo", mode: "last4" },
    { enabled: true, type: "json", pattern: "idNumber", mode: "last4" },
    { enabled: true, type: "json", pattern: "mobileNumber", mode: "last4" },
    { enabled: true, type: "json", pattern: "phoneNumber", mode: "last4" },
    { enabled: true, type: "json", pattern: "email", mode: "email" },
    { enabled: true, type: "json", pattern: "customerName", mode: "firstlast" },
    { enabled: true, type: "json", pattern: "dateOfBirth", mode: "full" },
    { enabled: true, type: "json", pattern: "accessToken", mode: "hash" },
    { enabled: true, type: "json", pattern: "sessionId", mode: "hash" },
    { enabled: true, type: "json", pattern: "authorization", mode: "redact" },
    { enabled: true, type: "xml", pattern: "Password", mode: "fixed" },
    { enabled: true, type: "xml", pattern: "CardNo", mode: "first6last4" },
    { enabled: true, type: "xml", pattern: "AccountNo", mode: "last4" },
    { enabled: true, type: "xml", pattern: "CustName", mode: "firstlast" },
    { enabled: true, type: "xml", pattern: "Email", mode: "email" },
    // Exact text hides a known literal value wherever it appears (fill in, then tick).
    { enabled: false, type: "text", pattern: "", mode: "hash" },
  ];

  const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const NUM = "-?\\d+(?:\\.\\d+)?(?:[eE][+-]?\\d+)?";

  function applyRule(text, rule, salt) {
    const pattern = String(rule.pattern || "").trim();
    if (!pattern || rule.enabled === false) return text;
    // Only typed replacement text needs escaping; the other modes keep or star the
    // value's own characters, which are already valid where they stand.
    const typed = rule.mode === "replace";
    const mask = (v, esc) => (typed ? esc || same : same)(maskValue(v, rule.mode, salt, rule.replacement));
    const k = escapeRe(pattern);

    if (rule.type === "json") {
      const escJson2 = (s) => jsonEsc(jsonEsc(s)); // a string inside an escaped JSON string
      // Escaped JSON inside a log line:  \"key\":\"value\"  and  \"key\":123
      text = text.replace(new RegExp('(\\\\"' + "(" + k + ')\\\\"\\s*:\\s*)\\\\"(.*?)\\\\"', "gi"),
        (all, pre, key, v) => pre + '\\"' + mask(v, escJson2) + '\\"');
      text = text.replace(new RegExp('(\\\\"' + "(" + k + ')\\\\"\\s*:\\s*)(' + NUM + ")", "gi"),
        (all, pre, key, v) => pre + '\\"' + mask(v, escJson2) + '\\"');
      // Plain JSON:  "key": "value"  and  "key": 123  (numbers become masked strings)
      text = text.replace(new RegExp('("(' + k + ')"\\s*:\\s*)"((?:[^"\\\\]|\\\\.)*)"', "gi"),
        (all, pre, key, v) => pre + '"' + mask(v, jsonEsc) + '"');
      text = text.replace(new RegExp('("(' + k + ')"\\s*:\\s*)(' + NUM + ")", "gi"),
        (all, pre, key, v) => pre + '"' + mask(v, jsonEsc) + '"');
      return text;
    }

    if (rule.type === "xml") {
      const tag = "((?:[\\w.-]+:)?" + k + ")";
      // <Tag attr="x">value</Tag>
      text = text.replace(new RegExp("<" + tag + "(\\s[^<>]*)?>([^<]*)</((?:[\\w.-]+:)?" + k + ")\\s*>", "gi"),
        (all, open, attrs, v, close) => "<" + open + (attrs || "") + ">" + mask(v, xmlEsc) + "</" + close + ">");
      // Escaped: &lt;Tag&gt;value&lt;/Tag&gt;
      text = text.replace(new RegExp("&lt;" + tag + "((?:\\s(?:(?!&gt;)[^<])*)?)&gt;((?:(?!&lt;)[^<])*)&lt;/((?:[\\w.-]+:)?" + k + ")\\s*&gt;", "gi"),
        (all, open, attrs, v, close) => "&lt;" + open + (attrs || "") + "&gt;" + mask(v, (s) => xmlEsc(xmlEsc(s))) + "&lt;/" + close + "&gt;");
      return text;
    }

    if (rule.type === "text") {
      return text.replace(new RegExp(escapeRe(String(rule.pattern)), "g"), (m) => mask(m));
    }
    return text;
  }

  function applyRules(text, rules, salt) {
    let out = String(text == null ? "" : text);
    for (const r of rules || []) out = applyRule(out, r, salt);
    return out;
  }

  function clone(obj) {
    return JSON.parse(JSON.stringify(obj));
  }

  const api = { MODES, TYPES, PRESET_RULES, maskValue, applyRule, applyRules, sha256Hex, clone };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.OAOZMask = api;
})(typeof window !== "undefined" ? window : this);
