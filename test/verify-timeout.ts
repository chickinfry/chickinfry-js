import { strict as assert } from "node:assert";
import { defaultRequestTimeoutMillis, HttpTransport } from "../src/http.js";

// Fixed copies of the generated server's time limit table (active database budget and cleanup
// grace). Update these together with the generator table; platform verifies the SDK default
// directly against the generated table when updating the SDK pin.
const serverRequestBudgetMillis = 20_000;
const serverCleanupGraceMillis = 5_000;
assert.ok(defaultRequestTimeoutMillis > serverRequestBudgetMillis + serverCleanupGraceMillis,
  "default request timeout " + defaultRequestTimeoutMillis + " ms does not end after the server budget");

// A transport built without a timeout option waits for the default.
let requested: number | undefined;
const timeout = AbortSignal.timeout;
AbortSignal.timeout = (milliseconds: number) => {
  requested = milliseconds;
  throw new Error("stop before the request is sent");
};
try {
  await assert.rejects(new HttpTransport("https://example.test").invokePublic("service.operation", {}));
} finally {
  AbortSignal.timeout = timeout;
}
assert.equal(requested, defaultRequestTimeoutMillis);
console.log("default request timeout ends after the server budget");
