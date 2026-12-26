import assert from "node:assert/strict";
import { test } from "node:test";
import handler from "./scan.js";

// None of these requests gets as far as opening a connection.
async function call(req) {
  const out = {};
  const res = { status: (s) => { out.status = s; return res; }, json: (b) => { out.body = b; } };
  await handler({ method: "POST", headers: {}, ...req }, res);
  return out;
}

test("a request whose JSON is broken gets a 400, not a crash", async () => {
  const broken = { get body() { throw new Error("Invalid JSON"); } };
  const req = Object.defineProperty({ method: "POST", headers: {} }, "body", Object.getOwnPropertyDescriptor(broken, "body"));
  const out = {};
  const res = { status: (s) => { out.status = s; return res; }, json: (b) => { out.body = b; } };
  await handler(req, res);
  assert.equal(out.status, 400);
  assert.ok(out.body.error);
  assert.equal((await call({ body: "text" })).status, 400);
  assert.equal((await call({})).status, 400);
});

test("the scan needs POST, the confirmation and a public target", async () => {
  assert.equal((await call({ method: "GET" })).status, 405);
  assert.match((await call({ body: { url: "https://example.com", lang: "en" } })).body.error, /authorised/);
  const internal = await call({ body: { url: "http://127.0.0.1/", authorized: true, lang: "en" } });
  assert.equal(internal.status, 400);
  assert.match(internal.body.error, /Internal/);
});
