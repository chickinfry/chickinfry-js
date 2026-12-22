import {closeSync, readFileSync} from "node:fs";
import {mkdtemp, realpath, rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {createInterface} from "node:readline";
import {fileURLToPath} from "node:url";
import {join, resolve} from "node:path";
import {hookKey, install} from "./hooks.mjs";
import {AlphaFlow, alphaFlowCapabilities, alphaFlowCase} from "./alpha-flow.mjs";

export const driverVersion = "typescript-realtime-v1";
const capabilities = ["client.create", "client.call", "realtime-v1"];
const terminal = state => ["ended", "error", "canceled"].includes(state);

export class DecodeFailure extends Error {}
export class RecoveryFailure extends Error {}

export class Driver {
  clients = new Map();
  stores = new Map();
  points = new Set();
  waiters = new Set();
  held = new Map();
  frames = [];
  holdDispatch = false;
  facts = {state: "ready", eventIds: [], callbackStarts: 0, callbackCompletions: 0,
    callbackOverlapAtMost: 0, dbReads: 0, deliveredAfterEnd: 0, publicWireOperations: 0,
    terminalErrors: 0, staleFramesHeld: 0, staleFramesDiscarded: 0};
  gaps = 0;
  callbacks = 0;
  connections = 0;
  lossBudgets = 0;
  httpRequests = 0;
  httpStatus = null;

  constructor(sdk, runtime, sessionSDK, credentials = new Map(), browserSDK) {
    this.sdk = sdk;
    this.runtime = runtime;
    this.sessionSDK = sessionSDK;
    this.credentials = credentials;
    this.browserSDK = browserSDK;
    this.hook = {
      gap: () => { this.mark(++this.gaps === 1 ? "gap-received" : "gap-received-again"); },
      overflow: () => this.mark("overflow-received"),
      recovered: () => this.mark("recovered"),
      discarded: () => { this.facts.staleFramesDiscarded++; },
      budget: (afterReady, ms) => {
        if (!afterReady) return;
        this.facts.reprepareBudgetMs = ms;
        this.facts.budgetResets = this.lossBudgets++;
      },
      endpoint: value => {
        const expected = this.origin.replace(/^http/, "ws") + "/realtime";
        if (value !== expected) throw new Error("Invalid peer endpoint.");
        return value;
      },
    };
  }

  mark(point) { this.points.add(point); for (const wake of this.waiters) wake(); }

  async wait(point, timeoutMs) {
    if (point === "snapshot") return;
    if (this.points.has(point)) return;
    await new Promise((resolve, reject) => {
      const finish = error => { clearTimeout(timer); this.waiters.delete(wake); error ? reject(error) : resolve(); };
      const wake = () => { if (this.points.has(point)) finish(); };
      const timer = setTimeout(() => finish(new Error("deadline_exceeded")), timeoutMs);
      this.waiters.add(wake);
    });
  }

  hold(point) {
    if (this.held.has(point)) throw new Error("invalid_args");
    return new Promise(resolve => this.held.set(point, resolve));
  }

  release(point) {
    const release = this.held.get(point);
    if (!release) throw new Error("invalid_args");
    this.held.delete(point);
    release();
  }

  snapshot() {
    return structuredClone({...this.facts, ...(this.hook.inspect?.() ?? {})});
  }

  async start(args) {
    const entry = this.clients.get(args.clientRef);
    if (!entry || entry.transport !== args.transport || args.channel !== "orders" || this.running ||
        !["hold", "absent", "fail", "cause"].includes(args.onGap) ||
        !["normal", "hold-a"].includes(args.eventHandler)) throw new Error("invalid_args");
    const options = args.onGap === "absent" ? undefined : {onGap: async () => {
      this.facts.callbackStarts++;
      this.facts.callbackOverlapAtMost = Math.max(this.facts.callbackOverlapAtMost, ++this.callbacks);
      try {
        await entry.client.probe.list({});
        this.facts.dbReads++;
        if (args.onGap === "fail" || args.onGap === "cause") {
          this.customerCause = new DecodeFailure("Customer decode failed.");
          this.customerError = new RecoveryFailure("Customer recovery failed.", {cause: this.customerCause});
          throw this.customerError;
        }
        const held = this.hold("gap");
        this.mark(this.facts.callbackStarts === 1 ? "gap-entered" : "gap-entered-again");
        await held;
        this.facts.callbackCompletions++;
      } finally { this.callbacks--; }
    }};
    this.running = (async () => {
      let phase = "subscribe";
      try {
        this.subscription = await entry.client.probe.subscribe({}, options);
        this.iterator = this.subscription.events[Symbol.asyncIterator]();
        this.mark("subscribed");
        phase = "events";
        while (true) {
          const item = await this.iterator.next();
          if (item.done) break;
          if (terminal(this.facts.state)) this.facts.deliveredAfterEnd++;
          const id = item.value.payload?.id;
          if (!["A", "B", "C", "overflow"].includes(id)) throw new Error("Invalid observed payload.");
          this.facts.eventIds.push(id);
          if (id === "A" && args.eventHandler === "hold-a") {
            const held = this.hold("event-a");
            this.mark("event-a-entered");
            await held;
          }
          this.mark(`event-${id.toLowerCase()}-complete`);
        }
        if (!terminal(this.facts.state)) this.facts.state = "ended";
      } catch (error) {
        this.facts.state = "error";
        this.facts.errorCode = error.code ?? "unknown";
        this.facts.httpStatus = error instanceof this.runtime.OperationError ? error.status : null;
        this.facts.errorPhase = phase;
        this.facts.terminalErrors++;
        if (this.customerError) {
          const original = error === this.customerError ? error : error.cause;
          if (original instanceof RecoveryFailure) this.facts.errorType = "RecoveryFailure";
          if (original?.cause instanceof DecodeFailure) this.facts.causeType = "DecodeFailure";
          this.facts.causePreserved = original === this.customerError && original.cause === this.customerCause;
        }
      } finally { this.mark("ended"); }
    })();
  }

  async command(command, args) {
    if (args.caseId === alphaFlowCase) return this.alphaFlowCommand(command, args);
    if (command === "handshake" && args.requiredCapabilities?.includes("signup.device") && this.sessionSDK) {
      if (!args.protocolVersions?.includes(2)) throw new Error("protocol_mismatch");
      return {protocolVersion: 2, driverVersion, capabilities: ["client.create", "client.call", "signup.device"]};
    }
    if (args.caseId === "C-11" && this.sessionSDK) return this.signupDeviceCommand(command, args);
    if (command === "handshake" && args.requiredCapabilities?.includes("session.store") && this.sessionSDK) {
      if (!args.protocolVersions?.includes(2)) throw new Error("protocol_mismatch");
      return {protocolVersion: 2, driverVersion, capabilities: ["client.create", "client.call", "session.store"]};
    }
    if (args.caseId === "C-12" && this.sessionSDK) return this.sessionCommand(command, args);
    if (args.caseId !== undefined && args.caseId !== "RT-DX-01") throw new Error("unimplemented");
    switch (command) {
      case "handshake":
        if (!args.protocolVersions?.includes(2)) throw new Error("protocol_mismatch");
        return {protocolVersion: 2, driverVersion, capabilities: args.requiredCapabilities?.includes("realtime-v1") ? capabilities : ["realtime-v1"]};
      case "client.create": {
        if (this.clients.has(args.clientRef) || !["plain", "browser"].includes(args.transport)) throw new Error("invalid_args");
        const url = new URL(args.origin);
        if (url.protocol !== "http:" || url.hostname !== "127.0.0.1" || url.pathname !== "/" || url.search || url.hash || url.username || url.password) throw new Error("invalid_args");
        this.origin = url.origin;
        const before = this.httpRequests;
        const transport = args.transport === "browser" ? new this.runtime.BrowserHttpTransport(args.origin, {persist: false}) : new this.runtime.HttpTransport(args.origin, {persist: false});
        // The auth-free fixture uses the existing browser transport with createClient.
        const client = this.sdk.createClient(transport);
        this.clients.set(args.clientRef, {client, transport: args.transport});
        return {clientRef: args.clientRef, constructorNetworkRequests: this.httpRequests - before};
      }
      case "client.call": {
        const entry = this.clients.get(args.clientRef);
        if (!entry || args.operation !== "probe.list") throw new Error("invalid_reference");
        const output = await entry.client.probe.list(args.input);
        return {output, credentialRefs: {}, httpStatus: this.httpStatus};
      }
      case "realtime.start": await this.start(args); break;
      case "realtime.observe":
        await this.wait(args.point, args.timeoutMs);
        return {facts: this.snapshot()};
      case "realtime.release":
        this.release(args.point);
        await new Promise(resolve => setImmediate(resolve));
        break;
      case "realtime.unsubscribe":
        await this.subscription.unsubscribe();
        await this.subscription.unsubscribe();
        await this.running;
        break;
      case "realtime.cancel":
        this.facts.state = "canceled";
        await this.iterator.return();
        await this.running;
        break;
      case "realtime.second-consumer": {
        const before = this.connections;
        try { this.subscription.events[Symbol.asyncIterator](); }
        catch (error) { this.facts.exclusiveConsumption = error instanceof this.runtime.ClientError && error.code === "failed_precondition"; this.facts.consumptionRejection = "runtime"; }
        this.facts.newConnections = this.connections - before;
        break;
      }
      case "realtime.hold-dispatch": this.holdDispatch = true; break;
      case "realtime.release-dispatch":
        this.holdDispatch = false;
        for (const dispatch of this.frames.splice(0)) dispatch();
        await new Promise(resolve => setImmediate(resolve));
        break;
      default: throw new Error("unimplemented");
    }
    return {accepted: true};
  }

  // alphaFlowCommand serves AF-01 with the generated browser client. The runner
  // reads the mailed code and the queue table and passes both back as commands.
  async alphaFlowCommand(command, args) {
    if (command === "handshake") {
      if (!args.protocolVersions?.includes(2)) throw new Error("protocol_mismatch");
      if (!this.browserSDK) throw new Error("unimplemented");
      this.alphaFlow ??= new AlphaFlow({auth: {}, notes: {}}, this.credentials);
      return await this.alphaFlow.command(command, args);
    }
    if (command === "client.create") {
      if (this.alphaFlowActive || this.clients.has(args.clientRef) || !this.browserSDK) throw new Error("invalid_args");
      const origin = new URL(args.origin);
      if (origin.protocol !== "http:" || origin.hostname !== "127.0.0.1" || origin.origin !== args.origin) throw new Error("invalid_args");
      const {createBrowserClient} = await this.browserSDK();
      this.alphaFlow = new AlphaFlow(createBrowserClient(origin.origin), this.credentials);
      this.alphaFlowActive = true;
      this.clients.set(args.clientRef, {client: this.alphaFlow.client, transport: "browser", origin: origin.origin});
      return {clientRef: args.clientRef, constructorNetworkRequests: 0};
    }
    if (!this.alphaFlowActive) throw new Error("invalid_reference");
    return await this.alphaFlow.command(command, args);
  }

  async signupDeviceCommand(command, args) {
    if (command === "client.create") {
      if (this.clients.has(args.clientRef) ||
          (args.deviceDir !== undefined && args.deviceDir !== join(process.cwd(), "signup-device")))
        throw new Error("invalid_args");
      const origin = new URL(args.origin);
      if (origin.protocol !== "http:" || origin.hostname !== "127.0.0.1" ||
          origin.origin !== args.origin) throw new Error("invalid_args");
      const {createClient} = await (this.signupSDK ?? this.sessionSDK)();
      const before = this.httpRequests;
      const options = args.deviceDir === undefined ? {timeout: args.requestTimeoutMs} : {
        persist: {dir: args.deviceDir}, timeout: args.requestTimeoutMs,
        [Symbol.for("chickinfry.store.scope.v1")]: {appId: "conformance", projectId: "conformance", origin: origin.origin, screen: "default"},
      };
      const transport = new this.runtime.HttpTransport(origin.origin, options);
      this.clients.set(args.clientRef, {client: createClient(transport), origin: origin.origin, dir: args.deviceDir});
      return {clientRef: args.clientRef, constructorNetworkRequests: this.httpRequests - before};
    }
    const entry = this.clients.get(args.clientRef);
    if (!entry) throw new Error("invalid_reference");
    if (command === "client.call") {
      this.httpStatus = null;
      let output;
      switch (args.operation) {
        case "auth.signup": output = await entry.client.auth.signup(args.input); break;
        case "auth.send_verification_email": output = await entry.client.auth.sendVerificationEmail(args.input); break;
        case "auth.verify_email": {
          const {emailVerified} = await entry.client.auth.verifyEmail(args.input);
          output = {email_verified: emailVerified};
          break;
        }
        case "auth.logout": output = await entry.client.auth.logout(args.input); break;
        default: throw new Error("unimplemented");
      }
      return {output, credentialRefs: {}, httpStatus: this.httpStatus};
    }
    if (command !== "signup.store.read" && command !== "signup.store.expire") throw new Error("unimplemented");
    if (entry.dir === undefined) throw new Error("invalid_reference");
    const {openStore} = await import("../../src/device-node.ts");
    const disk = await openStore(["conformance", "conformance", entry.origin], entry.dir, entry.dir);
    const raw = await disk.read();
    if (raw === null) return {attempts: 0};
    const state = JSON.parse(raw);
    if (command === "signup.store.expire") {
      if (state.attempts.length !== 1) throw new Error("invalid_args");
      state.attempts[0].startedAt -= 86_400_000;
      if (!await disk.swap(raw, JSON.stringify(state))) throw new Error("driver_failed");
    }
    return {attempts: state.attempts.length};
  }

  async sessionCommand(command, args) {
    const store = this.stores.get(args.storeRef);
    switch (command) {
      case "session.store.create": {
        if (store || args.accessRef !== undefined || args.refreshRef !== undefined || args.recordRef !== undefined) throw new Error("invalid_args");
        const origin = new URL(args.origin);
        if (origin.protocol !== "http:" || origin.hostname !== "127.0.0.1" || origin.origin !== args.origin) throw new Error("invalid_args");
        const dir = await mkdtemp(join(await realpath(tmpdir()), "chik-c12-"));
        this.stores.set(args.storeRef, {dir, origin: origin.origin});
        return {storeRef: args.storeRef, revision: 0};
      }
      case "client.create": {
        if (!store || this.clients.has(args.clientRef) || store.origin !== args.origin) throw new Error("invalid_args");
        const {createClient} = await this.sessionSDK();
        const before = this.httpRequests;
        const transport = new this.runtime.HttpTransport(store.origin, {
          persist: {dir: store.dir},
          timeout: args.requestTimeoutMs,
          [Symbol.for("chickinfry.store.scope.v1")]: {
            appId: "conformance", projectId: "conformance", origin: store.origin, screen: "default",
          },
        });
        this.clients.set(args.clientRef, {client: createClient(transport)});
        return {clientRef: args.clientRef, constructorNetworkRequests: this.httpRequests - before};
      }
      case "client.call": {
        const client = this.clients.get(args.clientRef)?.client;
        if (!client) throw new Error("invalid_reference");
        this.httpStatus = null;
        const input = {...args.input};
        for (const [field, ref] of Object.entries(args.inputRefs ?? {})) {
          if (field !== "password" || !this.credentials.has(ref)) throw new Error("invalid_reference");
          input[field] = this.credentials.get(ref);
        }
        let output;
        switch (args.operation) {
          case "auth.signin": {
            const {sessionId} = await client.auth.signin(input);
            output = {sessionId};
            break;
          }
          case "auth.logout": output = await client.auth.logout(input); break;
          case "probe.echo": output = await client.probe.echo({wireValue: input.wire_value}); break;
          case "probe.list": output = await client.probe.list(input); break;
          default: throw new Error("unimplemented");
        }
        return {output, credentialRefs: {}, httpStatus: this.httpStatus};
      }
      case "session.store.read": {
        if (!store || args.includeTrace === true) throw new Error("invalid_args");
        const {openStore} = await import("../../src/device-node.ts");
        const disk = await openStore(["conformance", "conformance", store.origin], store.dir, store.dir);
        const raw = await disk.read();
        if (raw === null) return {present: false, revision: 0, accessRef: null, refreshRef: null};
        const {session, revision} = JSON.parse(raw);
        return {present: session !== undefined, revision: Number(revision), accessRef: null, refreshRef: null};
      }
      default: throw new Error("unimplemented");
    }
  }
}

export function observeSockets(driver) {
  const NativeWebSocket = globalThis.WebSocket;
  const nativeFetch = globalThis.fetch;
  globalThis.fetch = async (...args) => {
    driver.httpRequests++;
    const response = await nativeFetch(...args);
    driver.httpStatus = response.status;
    return response;
  };
  globalThis.WebSocket = class extends NativeWebSocket {
    constructor(...args) { super(...args); driver.connections++; }
    set onmessage(handler) {
      super.onmessage = event => {
        const type = JSON.parse(event.data).type;
        if (driver.holdDispatch && ["ready", "event"].includes(type)) {
          driver.frames.push(() => handler.call(this, event));
          driver.facts.staleFramesHeld++;
          if (driver.facts.staleFramesHeld >= 2) driver.mark("stale-frames-held");
        } else handler.call(this, event);
      };
    }
  };
  return () => { globalThis.WebSocket = NativeWebSocket; globalThis.fetch = nativeFetch; };
}

async function main() {
  const options = new Map();
  for (let index = 2; index < process.argv.length; index += 2) options.set(process.argv[index], process.argv[index + 1]);
  const browserSdkOption = "--browser-sdk";
  if (!options.has("--plain-sdk") || !options.has("--auth-sdk") ||
      [...options.keys()].some(key => !["--plain-sdk", "--auth-sdk", "--required-auth-sdk", browserSdkOption].includes(key)))
    throw new Error("invalid_args");
  // Credentials arrive only on fd 3; RT-DX-01 uses its anonymous fixture.
  const bootstrap = readFileSync(3, "utf8");
  closeSync(3);
  const credentials = new Map();
  for (const line of bootstrap.split("\n").filter(Boolean)) {
    const record = JSON.parse(line);
    if (typeof record.ref !== "string" || typeof record.value !== "string") throw new Error("invalid_reference");
    credentials.set(record.ref, record.value);
  }
  install(fileURLToPath(new URL("../../", import.meta.url)), {
    "chickinfry-client-plain": options.get("--plain-sdk"),
    "chickinfry-client-auth": options.get("--auth-sdk"),
    ...(options.has("--required-auth-sdk") ? {
      "chickinfry-client-required-auth": options.get("--required-auth-sdk"),
    } : {}),
    ...(options.has(browserSdkOption) ? {"chickinfry-client-browser": options.get(browserSdkOption)} : {}),
  });
  const sdk = await import("chickinfry-client-plain");
  const runtime = await import("@chickinfry/chickinfry");
  const driver = new Driver(sdk, runtime, () => import("chickinfry-client-auth"), credentials,
    options.has(browserSdkOption) ? () => import("chickinfry-client-browser") : undefined);
  if (options.has("--required-auth-sdk")) driver.signupSDK = () => import("chickinfry-client-required-auth");
  globalThis[hookKey] = driver.hook;
  observeSockets(driver);
  const seen = new Set();
  const pending = new Set();
  const input = createInterface({input: process.stdin, crlfDelay: Infinity});
  for await (const line of input) {
    let request;
    try {
      if (Buffer.byteLength(line) > 1024 * 1024) throw new Error();
      request = JSON.parse(line);
      if (typeof request.id !== "string" || seen.has(request.id) || typeof request.command !== "string" || !request.args || !Number.isFinite(request.args.timeoutMs) && request.command !== "handshake") throw new Error();
      seen.add(request.id);
    } catch { process.exitCode = 1; break; }
    // Observation waits must not block release or cancellation commands.
    const work = driver.command(request.command, request.args).then(result => {
      process.stdout.write(JSON.stringify({id: request.id, result, error: null}) + "\n");
    }, error => {
      if (["C-11", "C-12", alphaFlowCase].includes(request.args.caseId) &&
          (error instanceof runtime.ClientError || error instanceof runtime.OperationError ||
            (error instanceof Error && error.code === "invalid_argument"))) {
        const failure = {kind: "sdk", code: error.code, httpStatus: error.status ?? null, outcomeUnknown: error.outcomeUnknown ?? false, rawTransportDetails: false};
        process.stdout.write(JSON.stringify({id: request.id, result: null, error: failure}) + "\n");
        return;
      }
      const unimplemented = error.message === "unimplemented";
      process.stdout.write(JSON.stringify({id: request.id, result: null, error: {kind: unimplemented ? "unimplemented" : "driver", code: unimplemented ? "unimplemented" : "driver_failed", httpStatus: null, outcomeUnknown: null}}) + "\n");
    });
    pending.add(work);
    void work.finally(() => pending.delete(work));
  }
  await driver.subscription?.unsubscribe();
  await Promise.all(pending);
  await Promise.all([...driver.stores.values()].map(store => rm(store.dir, {recursive: true, force: true})));
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch(() => { process.stderr.write("Realtime driver failed.\n"); process.exitCode = 1; });
}
