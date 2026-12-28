import assert from "node:assert/strict";
import { test } from "node:test";
import { analyze, grade, privateIp, score, tlsTarget, withScheme } from "./_rules.js";

const en = (_pt, text) => text;
const check = (headers, cookies = [], tls = null) => analyze(true, new Headers(headers), cookies, tls, en);
const titles = (r) => r.f.map((x) => x.title);

test("internal addresses are refused and public ones are not", () => {
  for (const ip of ["127.0.0.1", "10.0.0.5", "172.16.3.4", "192.168.1.1", "169.254.169.254", "100.64.0.1", "::1", "fd00::1", "::ffff:7f00:1"])
    assert.equal(privateIp(ip), true, ip);
  for (const ip of ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"]) assert.equal(privateIp(ip), false, ip);
});

test("a well configured site has no findings", () => {
  const r = check({
    "strict-transport-security": "max-age=31536000", "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff", "referrer-policy": "strict-origin-when-cross-origin", "permissions-policy": "camera=()",
  });
  assert.deepEqual(titles(r), []);
  assert.equal(grade(score(r.f)), "A");
});

test("a bare site misses the main headers and cookies lose points", () => {
  const found = titles(check({}, ["session=1; Path=/"]));
  for (const t of ["Missing HSTS", "Missing Content-Security-Policy", "No clickjacking protection", "Cookies without the Secure flag"])
    assert.ok(found.includes(t), t);
});

test("IPv4 addresses hidden inside IPv6 transition ranges are refused", () => {
  for (const ip of ["64:ff9b::a9fe:a9fe", "2002:7f00:1::", "2001:0:1::1", "::7f00:1", "192.0.0.8"]) assert.equal(privateIp(ip), true, ip);
});

test("a frame policy that lets everyone in is not clickjacking protection", () => {
  const open = (h) => titles(check(h)).includes("No clickjacking protection");
  assert.equal(open({ "x-frame-options": "ALLOWALL" }), true);
  assert.equal(open({ "content-security-policy": "frame-ancestors *", "x-frame-options": "DENY" }), true);
  assert.equal(open({ "x-frame-options": "sameorigin" }), false);
  assert.equal(open({ "content-security-policy": "frame-ancestors 'self' https://a.example" }), false);
});

test("only unsafe script rules are reported in a CSP", () => {
  const weak = (csp) => titles(check({ "content-security-policy": csp })).includes("CSP allows 'unsafe-inline' or 'unsafe-eval'");
  assert.equal(weak("script-src 'self' 'unsafe-inline'"), true);
  assert.equal(weak("default-src 'self' 'unsafe-eval'"), true);
  assert.equal(weak("default-src 'self'; style-src 'self' 'unsafe-inline'"), false);
  assert.equal(weak("script-src 'nonce-abc' 'unsafe-inline'"), false);
});

test("a referrer policy that leaks full URLs is reported", () => {
  assert.ok(titles(check({ "referrer-policy": "unsafe-url" })).includes("Permissive Referrer-Policy"));
  assert.ok(!titles(check({ "referrer-policy": "unsafe-url, no-referrer" })).some((t) => t.includes("Referrer-Policy")));
});

test("a referrer policy that browsers do not know is skipped", () => {
  assert.ok(titles(check({ "referrer-policy": "strict-origin-cross-origin" })).includes("Missing Referrer-Policy"));
  assert.ok(titles(check({ "referrer-policy": "unsafe-url, typo" })).includes("Permissive Referrer-Policy"));
});

test("the certificate check accepts names and IP addresses", () => {
  assert.deepEqual(tlsTarget("example.com"), { host: "example.com", servername: "example.com" });
  assert.deepEqual(tlsTarget("[2606:4700:4700::1111]"), { host: "2606:4700:4700::1111", servername: "" });
  assert.deepEqual(tlsTarget("1.1.1.1"), { host: "1.1.1.1", servername: "" });
});

test("an address typed without https:// is accepted", () => {
  assert.equal(withScheme(" example.com "), "https://example.com");
  assert.equal(withScheme("example.com/login?a=1"), "https://example.com/login?a=1");
  assert.equal(withScheme("http://example.com"), "http://example.com");
  assert.equal(withScheme("ftp://example.com"), "ftp://example.com"); // refused later, by its protocol
  assert.equal(withScheme(undefined), "");
  assert.throws(() => new URL(withScheme("javascript:alert(1)")));
});

test("a CSP that lets any script in does not count as XSS protection", () => {
  const open = (csp) => titles(check({ "content-security-policy": csp })).includes("CSP does not limit scripts");
  assert.equal(open("frame-ancestors 'none'"), true);
  assert.equal(open("upgrade-insecure-requests"), true);
  assert.equal(open("script-src * 'unsafe-inline'"), true);
  assert.equal(open("default-src https: data:"), true);
  assert.equal(open("default-src 'self'; img-src * data:"), false);
  assert.equal(open("script-src 'none'"), false);
  assert.equal(open("script-src 'nonce-abc' 'strict-dynamic' https:"), false);
});

test("several CSP headers are read as separate policies", () => {
  const r = check([["content-security-policy", "default-src 'self'"], ["content-security-policy", "frame-ancestors 'none'"]]);
  assert.ok(!titles(r).includes("No clickjacking protection"));
  assert.ok(!titles(r).some((t) => t.includes("CSP") || t.includes("Content-Security-Policy")));
  assert.ok(titles(check([["content-security-policy", "script-src *"], ["content-security-policy", "img-src 'self'"]])).includes("CSP does not limit scripts"));
});

test("SameSite=None is not CSRF protection", () => {
  const missing = (cookie) => titles(check({}, [cookie])).includes("Cookies without SameSite protection");
  assert.equal(missing("s=1; Secure; HttpOnly; SameSite=None"), true);
  assert.equal(missing("s=1; Secure; HttpOnly"), true);
  assert.equal(missing("s=1; Secure; HttpOnly; SameSite=Lax"), false);
  assert.equal(missing("s=1; Secure; HttpOnly; samesite=strict"), false);
});

test("a wildcard host with a scheme or a port still means any site", () => {
  const csp = (v) => titles(check({ "content-security-policy": v }));
  for (const any of ["https://*", "http://*", "*:443", "https://*:*"]) {
    assert.ok(csp(`script-src ${any}`).includes("CSP does not limit scripts"), any);
    assert.ok(csp(`frame-ancestors ${any}`).includes("No clickjacking protection"), any);
  }
  assert.ok(!csp("script-src https://*.example.com").includes("CSP does not limit scripts"));
  assert.ok(!csp("frame-ancestors https://*.example.com").includes("No clickjacking protection"));
});

test("script-src-elem and script-src-attr replace script-src", () => {
  const csp = (v) => titles(check({ "content-security-policy": v }));
  assert.ok(csp("script-src 'self'; script-src-elem *").includes("CSP does not limit scripts"));
  assert.ok(csp("default-src 'self'; script-src-attr 'unsafe-inline'").includes("CSP allows 'unsafe-inline' or 'unsafe-eval'"));
  assert.ok(!csp("script-src 'self'; script-src-elem 'self' https://cdn.example").some((t) => t.startsWith("CSP")));
  assert.ok(!csp("script-src *; script-src-elem 'self'; script-src-attr 'none'").includes("CSP does not limit scripts"));
});

test("a nosniff header repeated by a proxy is still nosniff", () => {
  const missing = (h) => titles(check(h)).includes("Missing X-Content-Type-Options");
  assert.equal(missing([["x-content-type-options", "nosniff"], ["x-content-type-options", "nosniff"]]), false);
  assert.equal(missing({ "x-content-type-options": "none, nosniff" }), true);
});
