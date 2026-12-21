import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {existsSync, readFileSync} from "node:fs";
import {dirname, normalize, join} from "node:path";
import {test} from "node:test";
import {Driver, RecoveryFailure, DecodeFailure} from "./main.mjs";
import {fileURLToPath} from "node:url";
import {instrument, install} from "./hooks.mjs";

test("base SDK cases remain explicitly unimplemented in this skeleton", async () => {
  const driver = new Driver({}, {});
  const result = await driver.command("handshake", {protocolVersions: [2], requiredCapabilities: ["client.create", "client.call"]});
  assert.deepEqual(result.capabilities, ["realtime-v1"]);
  await assert.rejects(driver.command("client.create", {caseId: "C-01"}), /unimplemented/);
});

test("private instrumentation rejects runtime drift and leaves source bytes alone", () => {
  const path = new URL("../../src/realtime/client.ts", import.meta.url);
  const source = readFileSync(path, "utf8");
  const result = instrument(source);
  assert.match(result, /queue.length >= 512/);
  assert.throws(() => instrument(source.replace("queue.length >= 256", "queue.length >= 128")));
  assert.equal(readFileSync(path, "utf8"), source);
});

test("isolated Node loader imports the pinned runtime without installed dependencies", async () => {
  const hooks = install(fileURLToPath(new URL("../../", import.meta.url)), {});
  try {
    const runtime = await import("@chickinfry/chickinfry");
    assert.equal(typeof runtime.HttpTransport, "function");
    assert.equal(typeof runtime.BrowserHttpTransport, "function");
  } finally { hooks.deregister(); }
});

test("observation waits allow the customer gap callback to be released", async () => {
  let recover;
  let finish;
  let calls = 0;
  const events = {async *[Symbol.asyncIterator]() { await recover(); await new Promise(resolve => { finish = resolve; }); }};
  const subscription = {events, async unsubscribe() { finish?.(); }};
  const sdk = {createClient: () => ({probe: {
    list: async () => {calls++; return {rows: []};},
    subscribe: async (input, options) => {
      assert.deepEqual(input, {});
      recover = options.onGap;
      return subscription;
    },
  }})};
  const runtime = {HttpTransport: class {}, BrowserHttpTransport: class {}, OperationError: class extends Error {}};
  const driver = new Driver(sdk, runtime);
  await driver.command("client.create", {clientRef: "client", origin: "http://127.0.0.1:1234", transport: "plain"});
  const args = {clientRef: "client", channel: "orders", transport: "plain", onGap: "hold", eventHandler: "normal"};
  await assert.rejects(driver.command("realtime.start", {...args, channel: "invoices"}), /invalid_args/);
  await driver.command("realtime.start", args);
  const observed = await driver.command("realtime.observe", {point: "gap-entered", timeoutMs: 1000});
  assert.equal(observed.facts.dbReads, 1);
  assert.equal(calls, 1);
  await driver.command("realtime.release", {point: "gap"});
  await driver.command("realtime.unsubscribe", {});
  assert.equal(driver.snapshot().state, "ended");
  assert.equal(driver.snapshot().callbackCompletions, 1);
});

test("customer failure reports concrete error and cause identities", async () => {
  const sdk = {createClient: () => ({probe: {
    list: async () => ({rows: []}),
    subscribe: async (input, options) => {
      assert.deepEqual(input, {});
      await options.onGap();
    },
  }})};
  const runtime = {HttpTransport: class {}, OperationError: class extends Error {}};
  const driver = new Driver(sdk, runtime);
  await driver.command("client.create", {clientRef: "client", origin: "http://127.0.0.1:1234", transport: "plain"});
  await driver.command("realtime.start", {clientRef: "client", channel: "orders", transport: "plain", onGap: "cause", eventHandler: "normal"});
  await driver.command("realtime.observe", {point: "ended", timeoutMs: 1000});
  assert.ok(driver.customerError instanceof RecoveryFailure);
  assert.ok(driver.customerError.cause instanceof DecodeFailure);
  assert.equal(driver.snapshot().causePreserved, true);
  assert.equal(driver.snapshot().errorType, "RecoveryFailure");
  assert.equal(driver.snapshot().errorPhase, "subscribe");
});

test("driver manifest hashes match disk and cover transitive local imports", () => {
  const root = fileURLToPath(new URL("../../", import.meta.url));
  const manifest = JSON.parse(readFileSync(join(root, "driver.json"), "utf8"));
  const listed = new Set(manifest.files.map(entry => entry.path));
  assert.equal(listed.size, manifest.files.length, "driver.json must not list duplicate paths");
  const sorted = manifest.files.map(entry => entry.path).sort();
  assert.deepEqual(manifest.files.map(entry => entry.path), sorted, "driver.json files must be sorted by path");
  for (const entry of manifest.files) {
    const digest = createHash("sha256").update(readFileSync(join(root, entry.path))).digest("hex");
    assert.equal(entry.sha256, digest, `stale sha256 in driver.json for ${entry.path}; run: shasum -a 256 <path> and update that entry in driver.json`);
  }
  const seen = new Set();
  const stack = [...listed].filter(path => /^(?:src|conformance)\/.*\.(?:ts|mjs|js)$/.test(path));
  while (stack.length > 0) {
    const current = stack.pop();
    if (seen.has(current)) continue;
    seen.add(current);
    const source = readFileSync(join(root, current), "utf8");
    for (const match of source.matchAll(/(?:from|import\s*\()\s*["'](\.[^"']+)["']/g)) {
      let target = normalize(join(dirname(current), match[1])).replaceAll("\\", "/");
      if (target.endsWith(".js") && !existsSync(join(root, target))) {
        const tsTarget = target.slice(0, -3) + ".ts";
        if (existsSync(join(root, tsTarget))) target = tsTarget;
      }
      if (existsSync(join(root, target))) {
        assert.ok(listed.has(target), `driver.json is missing ${target} imported by ${current}`);
        stack.push(target);
      }
    }
  }
});
