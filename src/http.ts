import {createDevice, failure, readResult} from "./device.js";
import type {Device, ReadFields} from "./device.js";

export interface Transport {
  invoke(operation: string, input: Readonly<Record<string, unknown>>): Promise<unknown>;
  invokePublic?(operation: string, input: Readonly<Record<string, unknown>>): Promise<unknown>;
}

const sessionRefreshes = new WeakMap<object, Map<string, Promise<string>>>();
// A successful cleanup does not resolve an unknown refresh result.
const uncertainClears = new WeakMap<SessionStore, string>();
const offlineRead = Symbol.for("chickinfry.offline.read.v1");
const signupDevice = Symbol.for("chickinfry.store.signup.v1");
const signupProjects = new WeakMap<object, string>();
const connectionLosses = new WeakSet<ClientError>();
type OfflineDefinition = Readonly<{revision: string; disabled: boolean; publicOperation: boolean; fields?: ReadFields}>;

function knownOffline(): boolean {
  return globalThis.navigator?.onLine === false;
}

function offlineDisabled(previous?: ClientError): ClientError {
  return Object.assign(new ClientError("offline_unavailable", previous?.status, previous?.outcomeUnknown), {
    message: "This operation is unavailable offline.",
  });
}

export class OperationError extends Error {
  constructor(readonly code: string, readonly status: number) {
    super(`Operation failed (${code}, HTTP ${status}).`);
    this.name = "OperationError";
  }
}

/** Authentication and device persistence settings for an operation transport. */
export interface TransportOptions {
  readonly token?: string;
  readonly persist?: false | {readonly dir: string};
  readonly timeout?: number;
}

function prepareDevice(transport: object, origin: string, configuration: ReturnType<typeof createDevice>, browser: boolean, token?: string) {
  try {
    const options = {persist: configuration.persist};
    let attached = false;
    for (const key of [Symbol.for("chickinfry.store.scope.v1"), Symbol.for("chickinfry.store.public.v1")]) {
      const descriptor = Object.getOwnPropertyDescriptor(transport, key);
      if (!descriptor) {if (Reflect.has(transport, key)) throw failure(); continue;}
      if (!("value" in descriptor) || descriptor.value === undefined) throw failure();
      Reflect.set(options, key, descriptor.value); attached = true;
    }
    if (!attached) return configuration;
    return createDevice(origin, options, browser, token, configuration);
  } catch {throw failure();}
}

function prepareSignupDevice(
  transport: object, origin: string, configuration: ReturnType<typeof createDevice>, project: string, browser: boolean,
): ReturnType<typeof createDevice> {
  const previous = signupProjects.get(transport);
  if (previous !== undefined && previous !== project) throw failure();
  const prepared = prepareDevice(transport, origin, configuration, browser);
  if (!project) return prepared;
  const scope = Symbol.for("chickinfry.store.scope.v1");
  const entry = !browser && typeof process !== "undefined" ? process.argv?.[1] : undefined;
  const app = entry && entry.length <= 256 ? entry : project;
  const result = prepared.binding !== undefined ? prepared : createDevice(origin, {
    persist: prepared.persist,
    [scope]: {appId: app, projectId: project, origin, screen: "default"},
  }, browser, undefined, prepared);
  signupProjects.set(transport, project);
  return result;
}

function canInvokeWithoutSession(store: SessionStore, operation: string, publicOperation: boolean): boolean {
  return !uncertainClears.has(store) && publicOperation && operation !== "auth.refresh";
}

export type ClientErrorCode = "invalid_argument" | "failed_precondition" | "resource_exhausted" |
  "deadline_exceeded" | "canceled" | "unavailable" | "data_loss" | "unimplemented" |
  "internal" | "unknown" | "unauthenticated" | "permission_denied" |
  "offline_cache_miss" | "offline_unavailable" | "offline_storage_error";

export class ClientError extends Error {
  declare readonly reason?: "capacity" | "corrupt" | "permission" | "unavailable";

  constructor(readonly code: ClientErrorCode, readonly status?: number, readonly outcomeUnknown = false,
    reason?: ClientError["reason"]) {
    super(`Client failed (${code}${status === undefined ? "" : `, HTTP ${status}`}).`);
    this.name = "ClientError";
    if (reason !== undefined) this.reason = reason;
  }
}

export class HttpTransport implements Transport {
  private readonly origin: string;
  private readonly base: string;
  private sessionStore: SessionStore | undefined;
  private refreshes = new Map<string, Promise<string>>();
  private readonly token: string | undefined;
  private readonly timeout: number;
  private device: Device | undefined;
  private configuration: ReturnType<typeof createDevice>;

  constructor(origin: string, token?: string, options?: Pick<TransportOptions, "timeout">);
  constructor(origin: string, options?: TransportOptions);
  constructor(origin: string, tokenOrOptions?: string | TransportOptions, timeoutOptions: Pick<TransportOptions, "timeout"> = {}) {
    if (tokenOrOptions !== undefined && typeof tokenOrOptions !== "string" &&
        (typeof tokenOrOptions !== "object" || tokenOrOptions === null || Array.isArray(tokenOrOptions))) throw new ClientError("invalid_argument");
    const options = typeof tokenOrOptions === "object" && tokenOrOptions !== null ? tokenOrOptions : {};
    const token = typeof tokenOrOptions === "string" ? tokenOrOptions : options.token;
    if (token !== undefined && !validToken(token)) throw new ClientError("invalid_argument");
    this.token = token;
    this.timeout = timeoutMilliseconds(timeoutOptions.timeout ?? options.timeout);
    ({origin: this.origin, base: this.base} = operationAddress(origin));
    this.configuration = createDevice(this.origin, options, false, token);
    this.device = this.configuration.device;
  }

  withBearer(token: string): HttpTransport {
    const copy = new HttpTransport(this.base, token, {timeout:this.timeout});
    copy.sessionStore = undefined;
    return copy;
  }

  withSession(store: SessionStore): HttpTransport {
    const credentials = attachedCredentials(store);
    if (credentials) assertSession(credentials, credentials);
    const copy = new HttpTransport(this.base, {timeout:this.timeout});
    copy.refreshes = sessionRefreshes.get(store) ?? new Map();
    sessionRefreshes.set(store, copy.refreshes);
    copy.sessionStore = store;
    return copy;
  }

  /** @internal */
  [signupDevice](project: string): boolean {
    if (this.token !== undefined || this.sessionStore) return false;
    this.configuration = prepareSignupDevice(this, this.origin, this.configuration, project, false);
    this.device = this.configuration.device;
    return this.device !== undefined;
  }

  invoke(operation: string, input: Readonly<Record<string, unknown>>): Promise<unknown> {
    return this.#invoke(operation, input, false);
  }

  invokePublic(operation: string, input: Readonly<Record<string, unknown>>): Promise<unknown> {
    return this.#invoke(operation, input, true);
  }

  /** @internal */
  async [offlineRead]<T extends Record<string, unknown>>(operation: string, input: Readonly<Record<string, unknown>>,
    definition: OfflineDefinition, decode: (value: unknown) => T): Promise<unknown> {
    const body = operationBody(operation, input);
    const send = async () => this.#invoke(operation, JSON.parse(body), definition.publicOperation);
    const isOffline = (error: unknown): error is ClientError => error instanceof ClientError && connectionLosses.has(error);
    if (definition.disabled) {
      if (knownOffline()) throw offlineDisabled();
      try { return decode(await send()); }
      catch (error) { if (isOffline(error)) throw offlineDisabled(error); throw error; }
    }
    this.configuration = prepareDevice(this, this.origin, this.configuration, false, this.token);
    this.device = this.configuration.device;
    if (!this.device || this.sessionStore || !definition.fields) return readResult(decode(await send()), false);
    return this.device.cachedRead(this.base, operation, body, definition.revision, definition.fields, decode, send, isOffline,
      definition.publicOperation || this.configuration.publicOperations?.includes(operation) === true);
  }

  async #invoke(operation: string, input: Readonly<Record<string, unknown>>, publicOperation: boolean): Promise<unknown> {
    this.configuration = prepareDevice(this, this.origin, this.configuration, false, this.token);
    this.device = this.configuration.device;
    if (this.device && !this.sessionStore) return withResponseStatus(received => this.device!.invoke(operation, input,
      (operation, input, token, _anonymous, responseStatus) => this.invokeOnce(operation, input, token, status => { received(status); responseStatus?.(status); }),
      publicOperation || this.configuration.publicOperations?.includes(operation)));
    const store = this.sessionStore;
    if (!store) return this.invokeOnce(operation, input, this.token);
    const current = attachedCredentials(store);
    if (!current) {
      if (canInvokeWithoutSession(store, operation, publicOperation)) {
        return this.invokeOnce(operation, input, undefined);
      }
      throw new ClientError("unauthenticated");
    }
    let credentials = {...current};
    if (operation === "auth.refresh") {
      const refreshToken = input.refresh_token;
      try { return await this.invokeOnce(operation, input, undefined); }
      catch (error) { return this.#refreshFailed(store, credentials, refreshToken, error, true); }
    }
    const expected = credentials;
    assertSession(expected, credentials);
    const flight = this.refreshes.get(credentials.refreshToken);
    if (flight) {
      await flight;
      credentials = {...sessionCredentials(store)};
      assertSession(expected, credentials);
    }
    const uncertainRefreshToken = uncertainClears.get(store);
    if (uncertainRefreshToken !== undefined && uncertainRefreshToken !== credentials.refreshToken) uncertainClears.delete(store);
    try {
      return await this.invokeOnce(operation, input, credentials.accessToken);
    } catch (error) {
      if (!(error instanceof OperationError) || error.status !== 401 || error.code !== "invalid_token") throw error;
      await this.refreshSession(store, credentials);
      credentials = sessionCredentials(store);
      assertSession(expected, credentials);
      return this.invokeOnce(operation, input, credentials.accessToken);
    }
  }

  private async refreshSession(store: SessionStore, failed: SessionCredentials): Promise<SessionCredentials> {
    let current = {...sessionCredentials(store)};
    assertSession(failed, current);
    if (current.accessToken !== failed.accessToken) return current;
    const refreshToken = current.refreshToken;
    let expected = current;
    let flight = this.refreshes.get(refreshToken);
    if (!flight) {
      let responseError: unknown;
      let refreshSent = false;
      flight = Promise.resolve().then(async () => {
        try {
          const refreshed = await store.refresh(async latest => {
            assertSession(failed, latest);
            expected = {...latest};
            if (latest.accessToken !== failed.accessToken) return latest;
            const shared = this.refreshes.get(latest.refreshToken);
            if (shared && shared !== flight) throw new ClientError("unauthenticated");
            refreshSent = true;
            return withResponseStatus(async received => {
              const value = await this.invokeOnce("auth.refresh", {refresh_token: latest.refreshToken}, undefined, received)
                .catch(error => { responseError = error; throw error; });
              return readCredentials(value);
            });
          });
          return refreshed.accessToken;
        } catch (error) {
          const shared = this.refreshes.get(expected.refreshToken);
          if (shared && shared !== flight && !refreshSent) return await shared;
          return await this.#refreshFailed(store, expected, expected.refreshToken, error instanceof ClientError || error === responseError ? error : new ClientError("failed_precondition", undefined, true), error === responseError);
        } finally {
          // Credentials with unknown consumption state are not sent again until a fresh sign-in or explicit recovery.
          if (this.refreshes.get(refreshToken) === flight) this.refreshes.delete(refreshToken);
        }
      });
      this.refreshes.set(refreshToken, flight);
    }
    await flight;
    current = sessionCredentials(store);
    assertSession(failed, current);
    return current;
  }

  async #refreshFailed(store: SessionStore, expected: SessionCredentials, refreshToken: unknown,
    error: unknown, fromResponse: boolean): Promise<never> {
    if (!fromResponse || !(error instanceof OperationError) || error.status !== 401) {
      const failure = error instanceof ClientError ? error : new ClientError("unauthenticated", error instanceof OperationError ? error.status : undefined, true);
      if (typeof refreshToken === "string") {
        const blocked = Promise.reject<string>(new ClientError("unauthenticated"));
        void blocked.catch(() => {});
        this.refreshes.set(refreshToken, blocked);
      }
      try {
        if (typeof refreshToken === "string" && refreshToken === expected.refreshToken) {
          uncertainClears.set(store, refreshToken);
          await store.clear(expected);
        }
      }
      finally { throw failure; }
    }
    if (error.status === 401 && refreshToken === expected.refreshToken) {
      try { await store.clear(expected); }
      catch { throw new ClientError("failed_precondition", error.status); }
    }
    throw error;
  }

  private async invokeOnce(operation: string, input: Readonly<Record<string, unknown>>, token: string | undefined, received?: (status: number) => void): Promise<unknown> {
    const headers = new Headers({"content-type": "application/json"});
    if (token !== undefined) headers.set("authorization", "Bearer " + token);
    return invokeHTTP(this.base, operation, input, headers, "omit", this.timeout, received);
  }
}

export interface SessionCredentials {
  readonly accessToken: string;
  readonly refreshToken: string;
  readonly expiresAt: string;
  readonly refreshExpiresAt: string;
  readonly userId: string;
  readonly sessionId: string;
}

export interface SessionStore {
  /** Read the credentials, or throw an unauthenticated ClientError for an empty store. */
  credentials(): SessionCredentials;
  refresh(operation: (credentials: SessionCredentials) => Promise<SessionCredentials>): Promise<SessionCredentials>;
  clear(expected: SessionCredentials): Promise<void>;
}

/** Keeps session credentials in memory and ignores stale refresh and cleanup results. */
export class MemoryStore implements SessionStore {
  private current: SessionCredentials | undefined;
  constructor(credentials?: SessionCredentials) {
    if (credentials !== undefined) {
      if (!validToken(credentials.accessToken) || !validToken(credentials.refreshToken)) throw new ClientError("invalid_argument");
      this.current = {...credentials};
    }
  }
  credentials(): SessionCredentials {
    if (!this.current) throw new ClientError("unauthenticated");
    return {...this.current};
  }
  async refresh(operation: (credentials: SessionCredentials) => Promise<SessionCredentials>): Promise<SessionCredentials> {
    const expected = this.current;
    const refreshed = await operation(this.credentials());
    if (this.current !== expected) throw new ClientError("failed_precondition");
    assertSession(expected!, refreshed);
    this.current = {...refreshed};
    return this.credentials();
  }
  async clear(expected: SessionCredentials): Promise<void> {
    const current = this.current;
    if (current && current.userId === expected.userId && current.sessionId === expected.sessionId &&
        current.accessToken === expected.accessToken && current.refreshToken === expected.refreshToken) this.current = undefined;
  }
}

function sessionCredentials(store: SessionStore): SessionCredentials {
  try { return store.credentials(); }
  catch (error) { throw error instanceof ClientError ? error : new ClientError("failed_precondition"); }
}

function attachedCredentials(store: SessionStore): SessionCredentials | undefined {
  try {
    return {...sessionCredentials(store)};
  } catch (error) {
    if (error instanceof ClientError && error.code === "unauthenticated") return undefined;
    throw error;
  }
}

async function withResponseStatus<T>(work: (received: (status: number) => void) => Promise<T>): Promise<T> {
  let status: number | undefined;
  try { return await work(value => { status = value; }); }
  catch (error) {
    if (error instanceof ClientError && error.code === "internal" && error.status === undefined && status !== undefined) {
      throw new ClientError(error.code, status, error.outcomeUnknown);
    }
    throw error;
  }
}

function timeoutMilliseconds(timeout = 30_000): number {
  if (!Number.isSafeInteger(timeout) || timeout <= 0 || timeout > 2_147_483_647) throw new ClientError("invalid_argument");
  return timeout;
}

function transportFailure(error: unknown, status?: number): ClientError {
  const code = error instanceof DOMException && error.name === "TimeoutError" ? "deadline_exceeded" :
    error instanceof DOMException && error.name === "AbortError" ? "canceled" : error instanceof TypeError ? "unavailable" : "unknown";
  const failure = new ClientError(code, status, true);
  if (status === undefined && code === "unavailable" && error instanceof TypeError && error.cause instanceof Error &&
      ["EAI_AGAIN", "ENOTFOUND", "ENETDOWN", "ENETUNREACH", "EHOSTUNREACH", "ECONNREFUSED", "ECONNRESET", "ETIMEDOUT"].includes(String(Reflect.get(error.cause, "code")))) {
    connectionLosses.add(failure);
  }
  return failure;
}

function validToken(value: unknown): boolean {
  return typeof value === "string" && /^[A-Za-z0-9_-]{43}$/.test(value);
}

function assertSession(expected: SessionCredentials, current: SessionCredentials): void {
  if (current.userId !== expected.userId || current.sessionId !== expected.sessionId ||
      !validToken(current.accessToken) || !validToken(current.refreshToken)) {
    throw new ClientError("unauthenticated");
  }
}

function readCredentials(value: unknown): SessionCredentials {
  if (typeof value !== "object" || value === null) throw new ClientError("internal", undefined, true);
  const record = value as Record<string,unknown>;
  const accessToken = record.access_token;
  const refreshToken = record.refresh_token;
  const expiresAt = record.expires_at;
  const refreshExpiresAt = record.refresh_expires_at;
  const userId = record.user_id;
  const sessionId = record.session_id;
  if (typeof accessToken !== "string" || typeof refreshToken !== "string" || !validToken(accessToken) || !validToken(refreshToken) ||
      typeof expiresAt !== "string" || typeof refreshExpiresAt !== "string" || typeof userId !== "string" || typeof sessionId !== "string" ||
      expiresAt === "" || refreshExpiresAt === "" || userId === "" || sessionId === "") {
    throw new ClientError("internal", undefined, true);
  }
  return {accessToken,refreshToken,expiresAt,refreshExpiresAt,userId,sessionId};
}

/** Cookie-only transport with no token storage, refresh, or operation replay. */
export class BrowserHttpTransport implements Transport {
  private readonly origin: string;
  private readonly base: string;
  private device: Device | undefined;
  private configuration: ReturnType<typeof createDevice>;
  constructor(origin: string);
  constructor(origin: string, options?: Omit<TransportOptions, "token">);
  constructor(origin: string, private readonly options: Omit<TransportOptions, "token"> = {}) {
    timeoutMilliseconds(options.timeout);
    ({origin: this.origin, base: this.base} = operationAddress(origin));
    this.configuration = createDevice(this.origin, options, true, Reflect.get(options, "token"));
    this.device = this.configuration.device;
  }
  /** @internal */
  [signupDevice](project: string): boolean {
    this.configuration = prepareSignupDevice(this, this.origin, this.configuration, project, true);
    this.device = this.configuration.device;
    return this.device !== undefined;
  }

  invoke(operation: string, input: Readonly<Record<string, unknown>>): Promise<unknown> {
    return this.#invoke(operation, input, false);
  }
  invokePublic(operation: string, input: Readonly<Record<string, unknown>>): Promise<unknown> {
    return this.#invoke(operation, input, true);
  }

  /** @internal */
  async [offlineRead]<T extends object>(operation: string, input: Readonly<Record<string, unknown>>,
    definition: OfflineDefinition, decode: (value: unknown) => T): Promise<unknown> {
    operationBody(operation, input);
    if (knownOffline()) throw definition.disabled ? offlineDisabled() : new ClientError("unavailable");
    const output = decode(await this.#invoke(operation, input, definition.publicOperation));
    return definition.disabled ? output : readResult(output, false);
  }
  async #invoke(operation: string, input: Readonly<Record<string, unknown>>, publicOperation: boolean): Promise<unknown> {
    this.configuration = prepareDevice(this, this.origin, this.configuration, true);
    this.device = this.configuration.device;
    if (this.device) return withResponseStatus(received => this.device!.invoke(operation, input,
      (operation, input, _token, anonymous, responseStatus) => this.invokeOnce(operation, input, anonymous, status => { received(status); responseStatus?.(status); }),
      publicOperation || this.configuration.publicOperations?.includes(operation)));
    return this.invokeOnce(operation, input);
  }
  private invokeOnce(operation: string, input: Readonly<Record<string, unknown>>, anonymous = false, received?: (status: number) => void): Promise<unknown> {
    return invokeHTTP(this.base, operation, input,
      new Headers({"content-type": "application/json", "x-chik-browser": "1"}), anonymous ? "omit" : "include", this.options.timeout, received);
  }
}

// A web app reaches its server through the same origin under /api. Only this
// reserved prefix is accepted, so a typo cannot send credentials to another path.
const operationPrefixes = ["/api"];

/** operationAddress splits a server address into its origin and the base that operation paths are appended to. */
function operationAddress(origin: string): {origin: string; base: string} {
    // Check the raw host before the URL parser normalizes non-canonical IPv4.
    const host = /^[a-z][a-z\d+.-]*:\/\/(\[[^\]]+\]|[^:/\\?#@]+)(?::\d+)?(?:\/|$)/i.exec(origin)?.[1];
    const octets = host?.split(".");
    const loopback = host === "[::1]" || (octets?.length === 4 && octets[0] === "127" &&
      octets.every(octet => /^(0|[1-9]\d{0,2})$/.test(octet) && Number(octet) <= 255));
    let url: URL;
    try { url = new URL(origin); }
    catch { throw new ClientError("invalid_argument"); }
    const secure = url.protocol === "https:" || (url.protocol === "http:" && loopback);
    const prefix = url.pathname === "/" ? "" : operationPrefixes.find(value => value === url.pathname);
    if (!secure || url.username || url.password || prefix === undefined || url.search || url.hash) {
      throw new ClientError("invalid_argument");
    }
    return {origin: url.origin, base: url.origin + prefix};
}

function operationBody(operation: string, input: Readonly<Record<string, unknown>>): string {
    if (!/^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$/.test(operation)) {
      throw new ClientError("invalid_argument");
    }
    let body: string;
    try { body = JSON.stringify(input); }
    catch { throw new ClientError("invalid_argument"); }
    if (typeof body !== "string") throw new ClientError("invalid_argument");
    if (new TextEncoder().encode(body).byteLength > 4 << 20) throw new ClientError("resource_exhausted");
  return body;
}

async function invokeHTTP(origin: string, operation: string, input: Readonly<Record<string, unknown>>,
  headers: Headers, credentials: RequestCredentials, timeout?: number, received?: (status: number) => void): Promise<unknown> {
    const body = operationBody(operation, input);
    if (typeof fetch !== "function" || typeof globalThis.AbortSignal?.timeout !== "function") throw new ClientError("unimplemented");
    let response: Response;
    try { response = await fetch(`${origin}/${operation}`, {
      method: "POST", headers, body, credentials, cache: "no-store",
      redirect: "manual", signal: AbortSignal.timeout(timeoutMilliseconds(timeout)),
    }); } catch (error) { throw transportFailure(error); }
    if (response.status > 0) received?.(response.status);
    if (response.type === "opaqueredirect" || (response.status >= 300 && response.status < 400)) {
      await response.body?.cancel().catch(() => {});
      throw new ClientError("internal", response.status || undefined, true);
    }
    const reader = response.body?.getReader();
    const chunks: Uint8Array[] = [];
    let size = 0;
    if (reader) {
      for (;;) {
        const { done, value } = await reader.read().catch(error => { throw transportFailure(error, response.status); });
        if (done) break;
        size += value.byteLength;
        if (size > 1 << 20) {
          await reader.cancel().catch(() => {});
          throw new ClientError("resource_exhausted", response.status, true);
        }
        chunks.push(value);
      }
    }
    const bytes = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
    let value: unknown;
    try { value = JSON.parse(new TextDecoder().decode(bytes)); }
    catch { throw new ClientError("internal", response.status, true); }
    if (!response.ok) {
      const code = typeof value === "object" && value !== null && "error" in value ? value.error : undefined;
      if (typeof code !== "string" || /^[a-z_]+$/.exec(code)?.[0] !== code) throw new ClientError("internal", response.status, true);
      throw new OperationError(code, response.status);
    }
    return value;
}
