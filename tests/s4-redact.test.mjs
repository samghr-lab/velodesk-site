import test from "node:test";
import assert from "node:assert/strict";
import { redact } from "../lib/business/redact.mjs";
test("S4-R1 diagnostic facts survive (build numbers, error codes, versions); identifiers go", () => {
  const r = redact("Windows 10.0.19045.1234 error 0x80070005 event 7023 Teams 1.6.00.4472 mail a.b@corp.example from 10.1.2.3 and fe80:0:0:0:1:2:3:4 host srv01.corp.local"); assert.equal(r.ok, true);
  for (const keep of ["10.0.19045.1234", "0x80070005", "7023", "1.6.00.4472"]) assert.ok(r.text.includes(keep), keep); for (const gone of ["a.b@corp", "10.1.2.3", "fe80", "srv01.corp.local"]) assert.ok(!r.text.includes(gone), gone);
});
test("S4-R2 known terms: longest first, whole word only, case-insensitive; an email's domain never leaks through a name rule", () => {
  const r = redact("Ahmed (ahmed@acme.com) on PC-AHMED-01; the Ahmedabad office is fine", { knownTerms: ["Ahmed", "PC-AHMED-01", "ab"] }); assert.equal(r.ok, true); assert.ok(!/acme\.com|PC-AHMED/i.test(r.text)); assert.ok(r.text.includes("Ahmedabad"), "whole words only"); assert.ok(r.text.includes("[NAME]"));
});
test("S4-R3 fail closed: non-text and oversize input are refused, never passed on", () => { for (const bad of [undefined, null, 5, {}, "x".repeat(8001)]) assert.equal(redact(bad).ok, false); });
test("S4-R4 idempotent and homoglyph-normalised: redacting twice changes nothing more; full-width digits do not slip an IP past it", () => { const once = redact("ip 192.168.0.1 secret=abc").text; assert.equal(redact(once).text, once); assert.ok(!redact("ip １９２.１６８.０.１").text.match(/192|１９２/)); });
