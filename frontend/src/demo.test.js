import assert from "node:assert/strict";
import { test } from "node:test";
import { demoFetch } from "./demo.ts";

// Node has no localStorage here, so the demo keeps its data in memory, as in a browser that blocks storage.
const call = async (user, path, method = "GET") =>
  (await demoFetch(path, { method, headers: { Authorization: `Bearer demo.${user}` } })).json();

test("resolving an alert again keeps who closed it first", async () => {
  await call("analyst", "/api/simulator/suspicious-access", "POST");
  const { id } = (await call("analyst", "/api/alerts")).find((a) => a.status === "OPEN");
  const first = await call("analyst", `/api/alerts/${id}/resolve`, "POST");
  assert.equal(first.resolvedBy, "analyst");
  assert.deepEqual(await call("admin", `/api/alerts/${id}/resolve`, "POST"), first);
});

test("the 24 hours of the chart add up to the events of the last day", async () => {
  const { hourly } = await call("admin", "/api/dashboard/summary");
  assert.equal(hourly.length, 24);
  const events = await call("admin", "/api/events");
  const recent = events.filter((e) => Date.parse(e.occurredAt) >= Date.parse(hourly[0].hour));
  assert.ok(events.length < 200); // the list is not cut, so both sides count the same events
  assert.equal(hourly.reduce((s, h) => s + h.count, 0), recent.length);
  const last = hourly[23].count;
  await call("admin", "/api/simulator/failed-login", "POST");
  assert.equal((await call("admin", "/api/dashboard/summary")).hourly[23].count, last + 1);
});
