import assert from "node:assert/strict";
import { test } from "node:test";
import { analyze, MAX_LINES } from "./logs.ts";

const line = (path, { ip = "203.0.113.9", method = "GET", status = 200, ua = "Mozilla/5.0" } = {}) =>
  `${ip} - - [05/Dec/2026:10:01:02 +0000] "${method} ${path} HTTP/1.1" ${status} 512 "-" "${ua}"`;
const kinds = (...paths) => analyze(paths.map((p) => line(p)).join("\n")).list.map((f) => f.kind);

test("each attack is recognised, and ordinary requests are not", () => {
  assert.deepEqual(kinds("/", "/produtos?id=7", "/assets/app.js"), []);
  assert.deepEqual(kinds("/p?id=7'+OR+'1'='1"), ["Injeção de SQL"]);
  assert.deepEqual(kinds("/p?id=7+UNION+SELECT+user+FROM+users"), ["Injeção de SQL"]);
  assert.deepEqual(kinds("/busca?q=%3Cscript%3Ealert(1)%3C/script%3E"), ["XSS"]);
  assert.deepEqual(kinds("/download?file=../../etc/passwd"), ["Path traversal"]);
  assert.deepEqual(kinds("/.env"), ["Arquivo sensível"]);
  assert.equal(analyze(line("/", { ua: "sqlmap/1.8" })).list[0].kind, "Scanner automático");
});

test("five refused logins from one address are brute force, four are not", () => {
  const logins = (n) => analyze(Array(n).fill(line("/login", { method: "POST", status: 401 })).join("\n")).list;
  assert.deepEqual(logins(4), []);
  assert.deepEqual(logins(5).map((f) => [f.kind, f.severity, f.count]), [["Força bruta", "CRITICAL", 5]]);
});

test("lines in another format are counted apart", () => {
  const r = analyze(`${line("/")}\nnot a log line\n\n`);
  assert.deepEqual([r.parsed, r.skipped], [1, 1]);
});

test("a name with an apostrophe is not SQL injection", () => {
  assert.deepEqual(kinds("/busca?q=O%27Reilly", "/busca?q=O'Reilly", "/busca?q=C%C3%B4te+d%27Or", "/busca?q=rock+%27n%27+roll"), []);
  for (const p of ["/p?id=1%27--", "/p?id=1%27%20or%20%272%27=%272", "/p?id=1%27;drop+table+x", "/p?id=1'+and+1>0", "/p?id=1%27||sleep(5)"])
    assert.deepEqual(kinds(p), ["Injeção de SQL"], p);
});

test("an invalid escape in the path does not hide the attack", () => {
  assert.deepEqual(kinds("/p?x=%zz&id=1%27%20or%20%271%27=%271"), ["Injeção de SQL"]);
  assert.deepEqual(kinds("/p?x=%ff&q=%3Cimg%20src=x%20%6Fnerror=alert(1)%3E"), ["XSS"]);
});

test("an attack encoded twice is still recognised", () => {
  assert.deepEqual(kinds("/download?file=%252e%252e%252f%252e%252e%252fsecret"), ["Path traversal"]);
  assert.deepEqual(kinds("/busca?q=%253Cscript%253Ealert(1)"), ["XSS"]);
  assert.deepEqual(kinds("/desconto?valor=100%2525"), []);
});

test("a log longer than the limit says how much was left unread", () => {
  const long = Array(MAX_LINES + 3).fill(line("/")).join("\n");
  assert.deepEqual([analyze(long).parsed, analyze(long).unread], [MAX_LINES, 3]);
  assert.equal(analyze(line("/")).unread, 0);
});

test("XSS without a script tag is recognised, and words that begin with 'on' are not", () => {
  for (const q of ["<svg/onload=alert(1)>", "%253Csvg%2520onload=alert(1)%253E", "%3Cbody%20onload%3Dalert(1)%3E", "%22%20onfocus=alert(1)%20autofocus", "%3Ciframe%20src=//x.test%3E"])
    assert.deepEqual(kinds(`/busca?q=${q}`), ["XSS"], q);
  assert.deepEqual(kinds("/lojas?online=1", "/busca?q=promo+online=sim", "/p?onload=1"), []);
});

test("a backup is a sensitive file also when compressed or followed by a query", () => {
  for (const p of ["/db.sql", "/backup/db-2026-12.sql.gz", "/dump.sql?v=2", "/config.bak.zip"]) assert.deepEqual(kinds(p), ["Arquivo sensível"], p);
  assert.deepEqual(kinds("/artigos/backup.sql.html", "/fotos.zip"), []);
});
