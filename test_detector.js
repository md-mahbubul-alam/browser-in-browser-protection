/**
 * Tests for detector.js detection logic.
 * Run: node test_detector.js
 */
"use strict";
const assert = require("assert");
const d = require("./detector.js");

let passed = 0;
function test(name, fn) {
  fn();
  passed += 1;
  console.log("PASS: " + name);
}

// hostnameMatchesDomain
test("exact hostname matches domain", () => {
  assert.strictEqual(d.hostnameMatchesDomain("google.com", "google.com"), true);
});
test("subdomain matches parent domain", () => {
  assert.strictEqual(
    d.hostnameMatchesDomain("accounts.google.com", "google.com"), true);
});
test("lookalike domain does not match", () => {
  assert.strictEqual(
    d.hostnameMatchesDomain("google.com.evil-site.com", "google.com"), false);
  assert.strictEqual(
    d.hostnameMatchesDomain("evilgoogle.com", "google.com"), false);
});

// extractHostnamesFromText
test("extracts hostnames from fake URL bar text", () => {
  const hosts = d.extractHostnamesFromText("🔒 https://accounts.google.com/signin");
  assert.ok(hosts.includes("accounts.google.com"));
});
test("no hostnames in plain text", () => {
  assert.deepStrictEqual(d.extractHostnamesFromText("Sign in to continue"), []);
});

// findBrandMismatches — the core BiTB signal
test("fake google.com bar on attacker site is flagged", () => {
  const result = d.findBrandMismatches(
    "https://accounts.google.com", "brand-deal-login.xyz");
  assert.ok(result.length > 0);
});
test("real google.com page is not flagged", () => {
  const result = d.findBrandMismatches(
    "https://accounts.google.com", "accounts.google.com");
  assert.deepStrictEqual(result, []);
});
test("fake microsoft bar on attacker site is flagged", () => {
  const result = d.findBrandMismatches(
    "login.microsoftonline.com", "secure-verify-now.online");
  assert.ok(result.length > 0);
});
test("unrelated text is not flagged", () => {
  assert.deepStrictEqual(
    d.findBrandMismatches("Welcome back", "example.com"), []);
});

// formActionIsCrossOrigin
test("cross-origin form action detected", () => {
  assert.strictEqual(
    d.formActionIsCrossOrigin("https://evil.com/collect", "https://example.com"),
    true);
});
test("same-origin form action is fine", () => {
  assert.strictEqual(
    d.formActionIsCrossOrigin("/login", "https://example.com"), false);
});

// isInsecureUrl
test("http is insecure, https is not", () => {
  assert.strictEqual(d.isInsecureUrl("http://example.com/login"), true);
  assert.strictEqual(d.isInsecureUrl("https://example.com/login"), false);
});

console.log("\nAll " + passed + " tests passed.");
