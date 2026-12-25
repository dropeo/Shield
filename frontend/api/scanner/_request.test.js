import assert from "node:assert/strict";
import { once } from "node:events";
import net from "node:net";
import { test } from "node:test";
import { request } from "./_request.js";

// A raw server on this machine: each test decides, byte by byte, what the "site" answers.
async function site(t, onRequest) {
  const sockets = new Set();
  const server = net.createServer((s) => {
    sockets.add(s);
    s.on("error", () => {});
    s.once("data", () => onRequest(s));
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => { sockets.forEach((s) => s.destroy()); server.close(); });
  return new URL(`http://127.0.0.1:${server.address().port}/`);
}

test("a site that drips its headers cannot hold the scan open", async (t) => {
  const url = await site(t, (s) => {
    s.write("HTTP/1.1 200 OK\r\nX-Slow: ");
    const id = setInterval(() => s.write("a"), 20);
    s.on("close", () => clearInterval(id));
  });
  await assert.rejects(request(url, undefined, 200), { code: "ETIMEDOUT" });
});

test("the deadline of the whole scan also ends a request", async (t) => {
  const url = await site(t, () => {});
  await assert.rejects(request(url, AbortSignal.timeout(100)), { code: "ETIMEDOUT" });
});

test("status and headers come back, repeated cookies apart", async (t) => {
  const url = await site(t, (s) => s.end("HTTP/1.1 301 Moved\r\nLocation: /x\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\nContent-Length: 0\r\n\r\n"));
  const r = await request(url);
  assert.equal(r.status, 301);
  assert.equal(r.headers.get("location"), "/x");
  assert.deepEqual(r.headers.getSetCookie(), ["a=1", "b=2"]);
});

test("the page itself is never downloaded", async (t) => {
  let closed;
  const done = new Promise((r) => (closed = r));
  const url = await site(t, (s) => {
    s.write("HTTP/1.1 200 OK\r\nContent-Length: 1000000000\r\n\r\n");
    const chunk = Buffer.alloc(64 * 1024);
    let sent = 0;
    const id = setInterval(() => { sent += chunk.length; s.write(chunk); }, 1);
    s.on("close", () => { clearInterval(id); closed(sent); });
  });
  assert.equal((await request(url)).status, 200);
  const sent = await Promise.race([done, new Promise((r) => setTimeout(r, 1000, Infinity).unref())]);
  assert.ok(sent < 5_000_000, `the site could send ${sent} bytes`);
});
