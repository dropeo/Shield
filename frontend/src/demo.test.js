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
