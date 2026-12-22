import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {existsSync, readFileSync} from "node:fs";
import {dirname, normalize, join} from "node:path";
import {test} from "node:test";
import {Driver, RecoveryFailure, DecodeFailure} from "./main.mjs";
import {fileURLToPath} from "node:url";
import {instrument, install} from "./hooks.mjs";
import {AlphaFlow, alphaFlowSteps, alphaFlowVersion} from "./alpha-flow.mjs";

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

// alphaFlowClient is a state machine shaped like the generated browser client.
function alphaFlowClient() {
  const state = {signedIn: false, verified: false, code: "", calls: []};
  const unauthenticated = () => Object.assign(new Error("Operation failed (invalid_token, HTTP 401)."), {code: "invalid_token", status: 401});
  const call = (name) => state.calls.push(name);
  const session = async () => {
    call("session");
    if (!state.signedIn) throw unauthenticated();
    return {email: "runner@example.test", emailVerified: true, sessionId: "session"};
  };
  return {state, client: {
    auth: {
      async signup(input) { call("signup"); state.email = input.email; state.password = input.password; return {accepted: true, attempt: "attempt"}; },
      async verifyEmail(input) {
        call("verifyEmail");
        if (input.attempt !== "attempt") throw Object.assign(new Error(), {code: "invalid_code", status: 400});
        if (input.code !== "123456") throw Object.assign(new Error(), {code: "invalid_code", status: 400});
        state.verified = true;
        state.signedIn = true;
        return {emailVerified: true};
      },
      session,
      async logout() { call("logout"); if (state.logoutKeepsSession) return {status: "ok"}; if (!state.signedIn) throw unauthenticated(); state.signedIn = false; return {status: "ok"}; },
      async signin(input) { call("signin"); if (input.password !== state.password) throw Object.assign(new Error(), {code: "invalid_credentials", status: 401}); state.signedIn = true; return {email: state.email, emailVerified: state.verified}; },
    },
    notes: {
      async create(input) { call("create"); if (!state.signedIn) throw unauthenticated(); state.body = input.body; return {id: "note", body: input.body, email: state.email, sessionId: "session"}; },
      async get(input) { call("get"); if (!state.signedIn) throw unauthenticated(); if (input.id !== "note" && !state.fetchMissingWorks) throw Object.assign(new Error(), {code: "note_not_found", status: 404}); return {id: "note", body: state.body}; },
    },
  }};
}

// bootstrap parses fd 3 the way conformance/driver/main.mjs does.
function bootstrap(lines) {
  const credentials = new Map();
  for (const line of lines.filter(Boolean)) {
    const record = JSON.parse(line);
    if (typeof record.ref !== "string" || typeof record.value !== "string") throw new Error("invalid_reference");
    credentials.set(record.ref, record.value);
  }
  return credentials;
}

// send is the real path: one JSON line on stdin.
const send = (flow, command, args) => flow.command(command, JSON.parse(JSON.stringify(args)));
const credentials = () => bootstrap([JSON.stringify({ref: "pw", value: "runner-password"})]);

test("alpha flow reports every step in a fixed order without responses or credentials", async () => {
  const {client, state} = alphaFlowClient();
  const flow = new AlphaFlow(client, credentials());
  const handshake = await send(flow, "handshake", {protocolVersions: [2], requiredCapabilities: ["alpha-flow"]});
  assert.equal(handshake.driverVersion, alphaFlowVersion);
  assert.ok(handshake.capabilities.includes("alpha-flow"));
  assert.deepEqual(await send(flow, "alpha-flow.signup", {email: "runner@example.test", passwordRef: "pw"}), {status: "ok", accepted: true, attempt: true});
  assert.equal(state.password, "runner-password");
  assert.deepEqual(await send(flow, "alpha-flow.verify", {code: "123 456"}), {status: "ok", codeShape: "spaced", acceptedAsMailed: false, emailVerified: true});
  assert.deepEqual(await send(flow, "alpha-flow.session", {as: "sessionAfterVerify", after: "verify"}), {status: "ok", emailMatches: true, emailVerified: true, sessionPresent: true});
  assert.deepEqual(await send(flow, "alpha-flow.logout", {}), {status: "ok"});
  assert.deepEqual(await send(flow, "alpha-flow.session-after-logout", {}), {status: "sdk-error", httpStatus: 401, code: "invalid_token"});
  assert.deepEqual(await send(flow, "alpha-flow.signin", {}), {status: "ok", emailMatches: true, emailVerified: true});
  assert.deepEqual(await send(flow, "alpha-flow.session", {as: "sessionAfterSignin", after: "signin"}), {status: "ok", emailMatches: true, emailVerified: true, sessionPresent: true});
  assert.deepEqual(await send(flow, "alpha-flow.save", {body: "hello"}), {status: "ok", id: true, bodyMatches: true});
  assert.deepEqual(await send(flow, "alpha-flow.fetch", {}), {status: "ok", idMatches: true, bodyMatches: true});
  assert.deepEqual(await send(flow, "alpha-flow.fetch-missing", {id: "missing"}), {status: "sdk-error", httpStatus: 404, code: "note_not_found"});
  assert.deepEqual(await send(flow, "alpha-flow.queue-observe", {rows: [{operation: "notes.process", attempts: 0, state: "pending"}]}), {status: "ok", accepted: 1, rows: [{operation: "notes.process", attempts: 0, state: "pending"}]});
  const report = await send(flow, "alpha-flow.report", {});
  assert.equal(report.caseId, "AF-01");
  assert.deepEqual(Object.keys(report.observations), [...alphaFlowSteps, "queue"]);
  assert.deepEqual(Object.keys(report.observations.sessionAfterSignin), ["status", "emailMatches", "emailVerified", "sessionPresent"]);
  assert.doesNotMatch(JSON.stringify(report), /runner-password|runner@example|"session"|sessionId/);
  assert.deepEqual(state.calls, ["signup", "verifyEmail", "verifyEmail", "session", "logout", "session", "signin", "session", "create", "get", "get"]);
});

test("alpha flow reads the password only from the fd 3 credentials", async () => {
  const {client, state} = alphaFlowClient();
  const flow = new AlphaFlow(client, credentials());
  await assert.rejects(send(flow, "alpha-flow.signup", {email: "runner@example.test"}), /invalid_args/);
  await assert.rejects(send(flow, "alpha-flow.signup", {email: "runner@example.test", password: "runner-password"}), /invalid_args/);
  await assert.rejects(send(flow, "alpha-flow.signup", {email: "runner@example.test", password: {ref: "pw"}}), /invalid_args/);
  await assert.rejects(send(flow, "alpha-flow.signup", {email: "runner@example.test", passwordRef: "unknown"}), /invalid_reference/);
  const empty = new AlphaFlow(alphaFlowClient().client, bootstrap([JSON.stringify({ref: "empty", value: ""})]));
  await assert.rejects(send(empty, "alpha-flow.signup", {email: "runner@example.test", passwordRef: "empty"}), /invalid_reference/);
  assert.equal(state.calls.length, 0);
  await send(flow, "alpha-flow.signup", {email: "runner@example.test", passwordRef: "pw"});
  await assert.rejects(send(flow, "alpha-flow.signup", {email: "again@example.test", passwordRef: "pw"}), /invalid_args/);
  await send(flow, "alpha-flow.verify", {code: "123456"});
  await send(flow, "alpha-flow.session", {as: "sessionAfterVerify", after: "verify"});
  await send(flow, "alpha-flow.logout", {});
  const wrong = new AlphaFlow(client, bootstrap([JSON.stringify({ref: "other", value: "wrong"})]));
  wrong.steps = new Map(flow.steps); wrong.steps.delete("signin");
  wrong.email = flow.email;
  assert.deepEqual(await send(wrong, "alpha-flow.signin", {passwordRef: "other"}), {status: "sdk-error", httpStatus: 401, code: "invalid_credentials"});
  await assert.rejects(send(flow, "alpha-flow.save", {body: "hello"}), /invalid_args/);
});

test("alpha flow refuses steps out of order and malformed observations", async () => {
  const {client} = alphaFlowClient();
  const flow = new AlphaFlow(client, credentials());
  await assert.rejects(send(flow, "handshake", {protocolVersions: [1]}), /protocol_mismatch/);
  await assert.rejects(send(flow, "alpha-flow.verify", {code: "123 456"}), /invalid_args/);
  await assert.rejects(send(flow, "alpha-flow.verify", {code: "12345"}), /invalid_args/);
  assert.throws(() => new AlphaFlow({}), /invalid_args/);
  assert.equal((await send(flow, "alpha-flow.report", {})).observations.signup.status, "not-run");
  await send(flow, "alpha-flow.signup", {email: "runner@example.test", passwordRef: "pw"});
  await assert.rejects(send(flow, "alpha-flow.fetch", {}), /invalid_args/);
  await assert.rejects(send(flow, "alpha-flow.fetch-missing", {id: ""}), /invalid_args/);
  await assert.rejects(send(flow, "alpha-flow.queue-observe", {rows: [{operation: "notes.process", attempts: 0, state: "done"}]}), /invalid_args/);
  await assert.rejects(send(flow, "alpha-flow.session-after-logout", {}), /invalid_args/);
  await assert.rejects(send(flow, "client.call", {}), /unimplemented/);
});

test("alpha flow reports a fixed value when a step that must fail succeeds", async () => {
  const {client, state} = alphaFlowClient();
  const flow = new AlphaFlow(client, credentials());
  await send(flow, "alpha-flow.signup", {email: "runner@example.test", passwordRef: "pw"});
  await send(flow, "alpha-flow.verify", {code: "123456"});
  await send(flow, "alpha-flow.session", {as: "sessionAfterVerify", after: "verify"});
  state.logoutKeepsSession = true;
  assert.deepEqual(await send(flow, "alpha-flow.logout", {}), {status: "ok"});
  assert.deepEqual(await send(flow, "alpha-flow.session-after-logout", {}), {status: "unexpected-ok"});
  await send(flow, "alpha-flow.signin", {});
  await send(flow, "alpha-flow.save", {body: "hello"});
  state.fetchMissingWorks = true;
  assert.deepEqual(await send(flow, "alpha-flow.fetch-missing", {id: "missing"}), {status: "unexpected-ok"});
  const report = JSON.stringify(await send(flow, "alpha-flow.report", {}));
  assert.doesNotMatch(report, /"session"|sessionId|runner@example/);
});

test("alpha flow stops on errors that are not SDK errors", async () => {
  const {client} = alphaFlowClient();
  const flow = new AlphaFlow(client, credentials());
  const refused = Object.assign(new Error("connect ECONNREFUSED"), {code: "ECONNREFUSED"});
  client.auth.signup = async () => { throw refused; };
  await assert.rejects(send(flow, "alpha-flow.signup", {email: "runner@example.test", passwordRef: "pw"}), refused);
  assert.deepEqual((await send(flow, "alpha-flow.report", {})).observations.signup, {status: "not-run"});
});

test("AF-01 runs through the shared driver with the fd 3 credentials", async () => {
  const plain = new Driver({}, {});
  await assert.rejects(plain.command("handshake", {caseId: "AF-01", protocolVersions: [2]}), /unimplemented/);
  const created = [];
  const {client} = alphaFlowClient();
  const driver = new Driver({}, {}, undefined, credentials(), async () => ({createBrowserClient(origin) {
    created.push(origin);
    return client;
  }}));
  const wire = (command, args) => driver.command(command, JSON.parse(JSON.stringify(args)));
  const handshake = await wire("handshake", {caseId: "AF-01", protocolVersions: [2], requiredCapabilities: ["alpha-flow"]});
  assert.ok(handshake.capabilities.includes("alpha-flow"));
  await assert.rejects(wire("client.create", {caseId: "AF-01", clientRef: "web", origin: "http://localhost:4173"}), /invalid_args/);
  await assert.rejects(wire("alpha-flow.signup", {caseId: "AF-01", email: "runner@example.test", passwordRef: "pw"}), /invalid_reference/);
  await wire("client.create", {caseId: "AF-01", clientRef: "web", origin: "http://127.0.0.1:4173"});
  assert.deepEqual(created, ["http://127.0.0.1:4173"]);
  const signup = await wire("alpha-flow.signup", {caseId: "AF-01", email: "runner@example.test", passwordRef: "pw"});
  assert.equal(signup.status, "ok");
  assert.equal((await wire("alpha-flow.report", {caseId: "AF-01"})).observations.verify.status, "not-run");
});
