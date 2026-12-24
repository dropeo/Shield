import assert from "node:assert/strict";
import { test } from "node:test";
import { analyze, grade, privateIp, score } from "./_rules.js";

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
