import { Auth, AuthError } from "./runtime.js";
import { bearer, invokeAuth, type BrowserRequest } from "./router.js";
import type { DatabasePort } from "./store.js";
import { assertHostTransaction, withTransactionState } from "./transaction.js";

export * from "./index.js";
export { insertIfAbsent } from "../orm-internal.js";
export { createClerkSessionVerifier } from "./clerk.js";
export { registeredMfaUsers, type AuthMfaVerification } from "./private/mfa.js";

/** An existing host transaction; results preserve the generated ORM's database value types. */
export interface HostLease {
  exec(sql: string, parameters: readonly unknown[]): Promise<readonly Record<string, unknown>[]>;
}

/** The host serializes execution, confirms commit, and resets session state or disposes of the connection before reuse. */
export interface AuthHost extends HostLease {
  transaction<T>(work: (lease: HostLease) => Promise<T>): Promise<T>;
}

/** Adapts an already open lease without acquiring, committing, or rolling it back. */
export function createLeasePort(lease: HostLease): DatabasePort {
  return {
    async query(sql, parameters) {
      assertHostTransaction(sql, parameters);
      return lease.exec(sql, parameters);
    },
    transaction() { throw new Error("Nested transactions are not supported."); },
  };
}

/** Keeps every Auth transaction and its creating hook on the lease supplied by the host. */
export function createHostPort(host: AuthHost): DatabasePort {
  return {
    query: createLeasePort(host).query,
    transaction: work => host.transaction(async lease => {
      let active = true;
      const port = createLeasePort({exec(sql, parameters) {
        if (!active) return Promise.reject(new Error("The transaction is no longer active."));
        return lease.exec(sql, parameters);
      }});
      try { return await withTransactionState(port, () => work(port)); }
      finally { active = false; }
    }),
  };
}

export type RuntimeSession = Awaited<ReturnType<Auth["session"]>>;

export interface RuntimeInvocation {
  readonly protected: boolean;
  invoke(session: RuntimeSession | null): Promise<unknown>;
  readonly browser?: BrowserRequest & {headers: Headers};
  /** Supplied by the trusted connection, never by client forwarding headers. */
  readonly callerIp?: string;
}

/** The generated host owns operation exposure, browser validation, and HTTP error serialization. */
export async function invokeRuntime(auth: Auth, operation: string, input: unknown, request: Request,
  invocation: RuntimeInvocation): Promise<unknown> {
  if (operation.startsWith("auth.")) {
    return invokeAuth(auth, operation, input, request, invocation.browser, invocation.callerIp);
  }
  let session: RuntimeSession | null = null;
  if (invocation.browser) {
    if (invocation.browser.credential) session = await auth.session(invocation.browser.credential, "browser");
  } else if (request.headers.has("authorization")) {
    session = await auth.session(bearer(request));
  }
  if (invocation.protected !== false && !session) throw new AuthError("unauthenticated", 401);
  return invocation.invoke(session);
}
