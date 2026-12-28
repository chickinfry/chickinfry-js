import { Buffer } from "node:buffer";
import { randomUUID, timingSafeEqual } from "node:crypto";
import { createStore, encodeTimestampValue, cleanupBudgetMillis, type DatabasePort, type RuntimeStore } from "./store.js";
import type { Store } from "./core/store.js";
import { Flows } from "./core/flows.js";
import { AuthError } from "./core/errors.js";
import { normalizeEmail, validateToken, cleanupCandidates, cleanupPage, emailPolicy, signupPolicy, devicePolicy, emailLinkBase, renderAuthMail, pastedValue, type SessionPolicy } from "./core/rules.js";
import { coreVersion } from "./core/version.js";
import { resolveSignupRateLimit } from "./signup-rate-limit.js";
import { resolveAbuseLimits } from "./abuse-limits.js";
import {assertHostTransaction, transactionOpeningSql, transactionState, transactionStateSql} from "./transaction.js";
import { deliverAuthMail, type AuthMailIssuance } from "./private/mail-issuance.js";
import { OAuthCallbackError, cancelOAuthFlow, completeOAuthWithStore, exchangeOAuthCode, handleOAuthCallback, oauthProviderConfig, pkceChallenge, requireOAuthMigration, startOAuth, type OAuthCallbackResult, type OAuthLinkOrigin, type OAuthProvider, type OAuthStart, type SignupConsent } from "./oauth.js";
import { hashCode, hashToken as oauthHashToken, randomCode, verifyCode } from "./core/crypto.js";
import { enrollTotpFactor, requireMfaMigration, verifyMfaFactor, type AuthMfaVerification } from "./private/mfa.js";
import type { Tokens, BrowserSession, IdentityProvider, AuthUser, AuthActor, AuthOptions, SignupRateLimitOptions, SessionTransport, InviteSummary,
  AuthMailer, AuthMail, AuthMailTemplateInput, ActionTokenKind, Accepted, SignupAttempt, SignupHookResult, PendingAuthMail } from "./core/types.js";

export { AuthError, normalizeEmail };
export type { SignupConsent } from "./oauth.js";
export type { SessionPolicy, Tokens, BrowserSession, IdentityProvider, AuthUser, AuthActor, AuthOptions, SignupRateLimitOptions, SessionTransport, InviteSummary,
  AuthMailer, AuthMail, AuthMailTemplateInput, ActionTokenKind, Accepted, SignupAttempt, SignupHookResult };

export interface UserCreationHooks {
  checkSignup?(input: Readonly<{email: string}>): SignupHookResult | Promise<SignupHookResult>;
  creating?(transaction: DatabasePort, user: AuthUser, info?: {signupConsent?: SignupConsent}): Promise<SignupHookResult>;
  /**
   * Runs in the transaction that saves an email-verified signup request, before its mail is queued.
   * The attempt id is the one returned to the client. A thrown error or a rejection rolls the request back.
   * Addresses that already have an account or three active requests get no request row; the hook still runs for them.
   */
  signupAttempting?(transaction: DatabasePort, attempt: string): Promise<SignupHookResult>;
  committed?(user: AuthUser): Promise<void>;
  /**
   * Decides whether this account may sign a device in. Runs in the transaction that approves a device request and
   * again in the one that issues its session, with the signup hooks' handle and time budget. A rejection, a thrown
   * error or a timeout rolls that transaction back. A rejection at issuance also ends the request as denied,
   * without passing its reason to the polling device; a failure leaves it approved for a later poll.
   * Denying a request never runs it.
   */
  deviceAuthorizing?(transaction: DatabasePort, user: AuthUser): Promise<SignupHookResult>;
  inviteManaging?(transaction: DatabasePort, actor: AuthActor, projectId: string): Promise<void>;
}

/** The generated server's runtime context owns cleanup completion and dedicated port shutdown. */
export interface AuthCleanupContext {
  waitUntil(work: Promise<void>): void;
  createPort(signal: AbortSignal): DatabasePort & { close(): Promise<void> };
}

/** A verified external identity, produced by a vendor adapter from the request's credential. */
export interface VerifiedVendorSession {
  readonly provider: string;
  readonly subject: string;
  readonly sessionId: string;
  readonly email: string;
  readonly expiresAt: string;
}

/** Verifies a request's vendor credential; null lets another authentication path handle the request. */
export type VendorSessionVerifier = (request: Request) => Promise<VerifiedVendorSession | null>;

const day = 24 * 60 * 60_000;
const cleanupLimit = 2;
const signupHookBudgetMillis = 5_000;
/** How a leased hook's failures and rejections reach the caller and the log. */
interface LeasedHookOutcome {
  readonly failedCode: string;
  readonly failedCause: string;
  readonly timeoutCause: string;
  readonly rejectedCode: string;
  readonly rejectedStatus: number;
  /** Keeps the application's wording out of the error, for callers that have not signed in. */
  readonly withholdReason?: boolean;
  readonly rejected?: () => void;
}
const signupHookOutcome: LeasedHookOutcome = {failedCode: "user_creation_failed", failedCause: "user_creation_failed",
  timeoutCause: "signup_hook_timeout", rejectedCode: signupPolicy.creationRejectedCode, rejectedStatus: 422};
const deviceHookOutcome: LeasedHookOutcome = {failedCode: devicePolicy.checkFailedCode, failedCause: devicePolicy.checkFailedCode,
  timeoutCause: "device_hook_timeout", rejectedCode: devicePolicy.rejectedCode, rejectedStatus: 403};
// Polling clients stop on the standard device grant code, which is what a refused exchange has to return.
const deviceExchangeHookOutcome: LeasedHookOutcome = {...deviceHookOutcome, rejectedCode: "access_denied", rejectedStatus: 400,
  withholdReason: true};
interface HookBatchStatement {
  readonly sql: string;
  readonly parameters?: readonly unknown[];
}
type Rows = readonly Record<string, unknown>[];
type HookBatch = (statements: readonly HookBatchStatement[]) => Promise<readonly Rows[]>;
/** The handle a signup hook receives: single statements and batches on the open transaction. */
interface HookLease extends DatabasePort {
  batch(statements: readonly HookBatchStatement[]): Promise<readonly Rows[]>;
}
/** Sets the time limits of the open transaction. One statement, because some hosts answer only one per query. */
const hookLimitsSql = "select pg_catalog.set_config('lock_timeout', $1, true), pg_catalog.set_config('statement_timeout', $2, true)";
/**
 * A refused batch frame arrives as database_failed, the code for a failure without a SQLSTATE. Other such
 * failures share it, so only the opening batch, which only reads, is sent again on it.
 */
const refusedBatch = (error: unknown) => typeof error === "object" && error !== null && "code" in error && error.code === "database_failed";

export class Auth {
  private readonly db: RuntimeStore;
  private readonly flows: Flows;
  private readonly policy: Required<SessionPolicy>;
  private readonly coreVersion = coreVersion;
  private readonly mailEnabled: boolean;

  constructor(
    private readonly port: DatabasePort,
    providers: readonly IdentityProvider[] = [],
    private readonly now = Date.now,
    private readonly hooks: UserCreationHooks = {},
    private readonly options: AuthOptions = {},
    private readonly cleanupContext?: AuthCleanupContext,
    private readonly loadMfaVerification?: () => Promise<AuthMfaVerification>,
  ) {
    if (options.email !== undefined && (options.email === null || typeof options.email !== "object" ||
      (options.email.verification !== "required" && options.email.verification !== "off"))) {
      throw new Error("auth.email.verification must be required or off.");
    }
    if (options.sendMailTemplate !== undefined && typeof options.sendMailTemplate !== "function") {
      throw new Error("sendMailTemplate must be a function.");
    }
    if (options.sendMailTemplate &&
      (typeof cleanupContext?.waitUntil !== "function" || typeof cleanupContext.createPort !== "function")) {
      throw new Error("sendMailTemplate requires an AuthCleanupContext with waitUntil and createPort.");
    }
    this.mailEnabled = Boolean(options.mailer || options.sendMailTemplate);
    if (options.email?.verification === "required" && !this.mailEnabled) {
      throw new Error("Verified email requires an AuthMailer or sendMailTemplate.");
    }
    if (options.mailer) {
      if (typeof options.mailer.send !== "function") throw new Error("AuthMailer must implement send.");
      emailLinkBase(options.emailLinkBase);
    }
    if (options.projectName !== undefined && (typeof options.projectName !== "string" ||
      !options.projectName.trim() || options.projectName.length > 200 || /[\r\n\0]/.test(options.projectName))) {
      throw new Error("Auth project name must be a nonempty single line.");
    }
    const lookupEnv = options.lookupEnv ?? (name => typeof process === "undefined" ? undefined : process.env[name]);
    const signupRateLimit = resolveSignupRateLimit(options.signupRateLimit, lookupEnv);
    const abuseLimits = resolveAbuseLimits(options.abuseLimits, lookupEnv);
    this.db = createStore(port);
    this.flows = new Flows(this.db, providers, () => this.now(), options, signupRateLimit, abuseLimits);
    this.policy = this.flows.policy;
  }

  async signup(email: string, password: string, inviteCode?: string, transport?: "native", previousCredential?: string, callerIp?: string): Promise<Tokens | SignupAttempt>;
  async signup(email: string, password: string, inviteCode: string, transport: "browser", previousCredential?: string, callerIp?: string): Promise<BrowserSession | SignupAttempt>;
  async signup(email: string, password: string, inviteCode = "", transport: SessionTransport = "native", previousCredential = "", callerIp?: string): Promise<Tokens | BrowserSession | SignupAttempt> {
    const started = performance.now();
    if (this.options.email?.verification === "required") {
      email = normalizeEmail(email);
      await this.checkSignup(email);
    }
    const prepared = await this.flows.prepareSignup(email, password, inviteCode);
    if (this.options.email?.verification === "required") {
      const result = await this.signupWithEmail(prepared, callerIp);
      await this.acceptedAfter(started);
      return result;
    }
    let created: AuthUser | undefined;
    let tokens: Tokens | BrowserSession;
    try {
      tokens = await this.port.transaction(async port => {
        return this.flows.commitSignup(createStore(port), prepared, inviteCode, transport, previousCredential, async user => {
          created = user;
          await this.creating(port, user);
        });
      });
    } catch (error) {
      if (uniqueViolation(error)) throw new AuthError("account_exists", 409);
      throw error;
    }
    await this.created(created!);
    this.scheduleCleanup();
    return tokens;
  }

  private async signupWithEmail(prepared: Awaited<ReturnType<Flows["prepareSignup"]>>, callerIp?: string): Promise<SignupAttempt> {
    const attempt = randomUUID();
    const mail = await this.port.transaction(async port => {
      const tx = createStore(port);
      const pending = await this.flows.commitEmailSignup(tx, {...prepared, attempt});
      await this.signupAttempting(port, attempt);
      return await this.flows.allowMail(prepared.email, callerIp, tx) ? pending : undefined;
    });
    if (!this.sendMail(mail)) this.scheduleCleanup();
    return {accepted: true, attempt};
  }

  async sendVerificationEmail(target: string | {readonly attempt: string}, callerIp?: string): Promise<Accepted> {
    if (typeof target === "string") return this.requestMail(target, "email_verification", callerIp);
    const started = performance.now();
    if (!this.mailEnabled) throw new AuthError("not_found", 404);
    const attempt = target?.attempt;
    const row = this.options.email?.verification === "required" && typeof attempt === "string" && uuidPattern.test(attempt) &&
      Object.keys(target).every(key => key === "attempt") ? await this.db.signup(attempt) : undefined;
    if (!row) return this.acceptedAfter(started);
    return this.requestMail(row.email, "email_verification", callerIp, row.id, started);
  }

  async requestPasswordReset(email: string, callerIp?: string): Promise<Accepted> {
    return this.requestMail(email, "password_reset", callerIp);
  }

  private async requestMail(email: string, kind: ActionTokenKind, callerIp?: string, attempt?: string, started = performance.now()): Promise<Accepted> {
    if (!this.mailEnabled) throw new AuthError("not_found", 404);
    const prepared = await this.flows.prepareMail(email, kind, callerIp, attempt);
    const mail = await this.port.transaction(port => this.flows.commitMail(createStore(port), prepared, kind));
    if (!this.sendMail(mail)) this.scheduleCleanup();
    return this.acceptedAfter(started);
  }

  async verifyEmail(target: string | {readonly attempt: string}, code: string, transport?: "native", previousCredential?: string): Promise<Tokens>;
  async verifyEmail(target: string | {readonly attempt: string}, code: string, transport: "browser", previousCredential?: string): Promise<BrowserSession>;
  async verifyEmail(target: string | {readonly attempt: string}, code: string, transport: SessionTransport = "native", previousCredential = ""): Promise<Tokens | BrowserSession> {
    if (!this.mailEnabled) throw new AuthError("not_found", 404);
    let email = "";
    const attempt = typeof target === "object" && target !== null ? target.attempt : undefined;
    if (typeof target === "string") {
      try { email = normalizeEmail(target); }
      catch { throw new AuthError(emailPolicy.invalidCode, 400); }
    } else if (typeof attempt !== "string" || !uuidPattern.test(attempt) || Object.keys(target).some(key => key !== "attempt")) {
      throw new AuthError(emailPolicy.invalidCode, 400);
    }
    if (!/^[0-9]{6}$/.test(code = pastedValue(code))) throw new AuthError(emailPolicy.invalidCode, 400);
    const signup = attempt !== undefined && this.options.email?.verification === "required" ? await this.db.signup(attempt) : undefined;
    if (attempt !== undefined && !signup) throw new AuthError(emailPolicy.invalidCode, 400);
    let created: AuthUser | undefined;
    let result;
    try {
      result = await this.port.transaction(async port => {
        const tx = createStore(port);
        if (!signup) return this.flows.commitVerifyEmail(tx, email, code, transport, previousCredential);
        return this.flows.commitSignupVerification(tx, signup, code, transport, previousCredential, async user => {
          await this.creating(port, user);
          created = user;
        });
      });
    } catch (error) {
      if (uniqueViolation(error)) throw new AuthError(emailPolicy.invalidCode, 400);
      throw error;
    }
    // An invalid code must commit its failed attempt before returning an error.
    if (!result) throw new AuthError(emailPolicy.invalidCode, 400);
    if (created) await this.created(created);
    this.scheduleCleanup();
    return result;
  }

  private async acceptedAfter(started: number): Promise<Accepted> {
    const remaining = 1000 - (performance.now() - started);
    if (remaining > 0) await new Promise(resolve => setTimeout(resolve, Math.ceil(remaining)));
    return emailPolicy.accepted;
  }

  private async checkSignup(email: string): Promise<void> {
    const hook = this.hooks.checkSignup;
    if (!hook) return;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let message;
    const started = performance.now();
    try {
      const result = await Promise.race([
        Promise.resolve().then(() => hook.call(this.hooks, Object.freeze({email}))),
        new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error()), signupHookBudgetMillis); }),
      ]);
      if (performance.now() - started >= signupHookBudgetMillis) throw new Error();
      message = signupRejection(result);
    } catch {
      try { console.error(JSON.stringify({cause: "signup_check_failed"})); } catch {}
      throw new AuthError(signupPolicy.checkFailedCode, 500);
    }
    finally { clearTimeout(timer); }
    if (message !== undefined) throw publicRejection(signupPolicy.rejectedCode, 400, message);
  }

  async resetPassword(token: string, password: string): Promise<Accepted> {
    if (!this.mailEnabled) throw new AuthError("not_found", 404);
    const prepared = await this.flows.preparePasswordReset(token, password);
    await this.port.transaction(port => this.flows.commitPasswordReset(createStore(port), prepared));
    this.scheduleCleanup();
    return emailPolicy.accepted;
  }

  /**
   * Ends every browser and native session of a user, with their refresh tokens, and cancels the device sign-ins
   * the user approved that have not been exchanged. It is for the application server, which decides who may ask,
   * and no request operation reaches it. Pass the handle of an open transaction to save or roll back the
   * revocation together with the application's own change, such as a suspension. An unknown user is `not_found`.
   */
  async revokeUserSessions(userId: string, transaction?: DatabasePort): Promise<void> {
    if (typeof userId !== "string" || !uuidPattern.test(userId)) throw new AuthError("invalid_input", 400);
    const revoke = (port: DatabasePort) => this.flows.commitSessionRevocation(createStore(port), userId);
    if (transaction === undefined) return this.port.transaction(revoke);
    // Outside a transaction each statement commits alone, and an exchange could run between ending the sessions
    // and cancelling the approvals. Only there do two statements report different transactions.
    // The reports differ by the server clock, so a stepped clock or a port that repeats one answer would pass.
    const state = async () => transactionState((await transaction.query(transactionStateSql, []))[0]);
    if (await state() !== await state()) throw new Error("revokeUserSessions needs the handle of an open transaction.");
    await revoke(transaction);
  }

  private sendMail(pending: PendingAuthMail | undefined): boolean {
    if (!pending) return false;
    const {mailer, sendMailTemplate} = this.options;
    const cleanup = this.cleanupContext;
    const issuance = cleanup && pending.issuance && this.mailIssuance(cleanup, pending.issuance);
    const work = Promise.resolve().then(() => {
      const {to, kind, token} = pending;
      if (sendMailTemplate) return this.sendTemplateMail(pending, sendMailTemplate, cleanup!);
      return deliverAuthMail(mailer!, {to, kind,
        ...renderAuthMail(kind, this.options.projectName ?? "Application", emailLinkBase(this.options.emailLinkBase), token, pending.signup),
      }, issuance);
    }).catch(() => {
      try {
        console.error(JSON.stringify({cause: "auth_mail_failed", kind: pending.kind}));
      } catch {}
    });
    try { cleanup?.waitUntil(work); } catch {}
    return Boolean(sendMailTemplate && pending.issuance);
  }

  private async sendTemplateMail(pending: PendingAuthMail, send: NonNullable<AuthOptions["sendMailTemplate"]>, cleanup: AuthCleanupContext) {
    const {to, kind, token, issuance} = pending;
    const input: AuthMailTemplateInput = kind === "email_verification" ? {to, template: kind, variables: {code: token}}
      : kind === "password_reset" ? {to, template: kind, variables: {token}} : {to, template: kind, variables: {}};
    const expiresAt = issuance ? Date.parse(issuance.expiresAt) : Infinity;
    const lastStart = Math.min(expiresAt, this.now() + 10_000);
    const controller = new AbortController();
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(20_000 + cleanupBudgetMillis)]);
    let port: ReturnType<AuthCleanupContext["createPort"]> | undefined;
    let db: RuntimeStore | undefined;
    try {
      if (issuance) {
        port = cleanup.createPort(signal);
        db = createStore(port);
      }
      for (let attempt = 0; attempt < 5; attempt++) {
        if (signal.aborted || !(this.now() < lastStart)) return;
        if (issuance && (!await issuance.isCurrent(db!, this.now()) || signal.aborted || !(this.now() < lastStart))) return;
        const retryAfter = await send(input);
        if (retryAfter === undefined) return;
        const delay = Math.max(1, retryAfter, Math.floor(Math.random() * 1_000 * 2 ** attempt));
        if (attempt === 4 || !Number.isFinite(delay) || this.now() + delay >= lastStart) break;
        await new Promise<void>(resolve => setTimeout(resolve, delay));
      }
      throw new Error("Authentication mail delivery was throttled.");
    } finally {
      // A deployed request grants one background database lease. Reuse it for cleanup after the last issuance check.
      try {
        if (db && !signal.aborted) await this.cleanup(db, AbortSignal.any([signal, AbortSignal.timeout(cleanupBudgetMillis)]));
      } finally {
        controller.abort();
        await port?.close();
      }
    }
  }

  private mailIssuance(cleanup: AuthCleanupContext, issuance: NonNullable<PendingAuthMail["issuance"]>): AuthMailIssuance {
    const {id, expiresAt, signupAttemptId} = issuance;
    const deadline = Date.parse(expiresAt);
    return Object.freeze({id, expiresAt, signupAttemptId, isCurrent: async (signal: AbortSignal) => {
      const now = this.now();
      if (signal.aborted || !(now < deadline)) return false;
      const controller = new AbortController();
      const port = cleanup.createPort(AbortSignal.any([signal, controller.signal]));
      let current: boolean;
      try {
        current = await issuance.isCurrent(createStore(port), now);
      } finally {
        // Close this read-only lease without running background cleanup.
        controller.abort();
        await port.close();
      }
      return current && !signal.aborted && this.now() < deadline;
    }});
  }

  async signin(email: string, password: string, transport?: "native", previousCredential?: string, callerIp?: string): Promise<Tokens>;
  async signin(email: string, password: string, transport: "browser", previousCredential?: string, callerIp?: string): Promise<BrowserSession>;
  async signin(email: string, password: string, transport: SessionTransport = "native", previousCredential = "", callerIp?: string): Promise<Tokens | BrowserSession> {
    const started = performance.now();
    const prepared = await this.flows.prepareSignin(email, password, callerIp);
    const {tokens, mail} = await this.port.transaction(port => this.flows.commitSignin(createStore(port), prepared, transport, previousCredential));
    if (!this.sendMail(mail)) this.scheduleCleanup();
    if (!tokens) {
      await this.acceptedAfter(started);
      throw new AuthError(emailPolicy.unverifiedCode, emailPolicy.unverifiedStatus);
    }
    return tokens;
  }

  async signinIdentity(providerID: string, credential: unknown, inviteCode?: string, transport?: "native"): Promise<Tokens>;
  async signinIdentity(providerID: string, credential: unknown, inviteCode: string, transport: "browser", previousCredential?: string): Promise<BrowserSession>;
  async signinIdentity(providerID: string, credential: unknown, inviteCode = "", transport: SessionTransport = "native", previousCredential = ""): Promise<Tokens | BrowserSession> {
    const prepared = await this.flows.prepareIdentity(providerID, credential, inviteCode);
    let created: AuthUser | undefined;
    let tokens: Tokens | BrowserSession;
    try {
      tokens = await this.port.transaction(async port => {
        return this.flows.commitIdentity(createStore(port), prepared, inviteCode, transport, previousCredential, async user => {
          created = user;
          await this.creating(port, user);
        });
      });
    } catch (error) {
      if (uniqueViolation(error)) throw new AuthError("identity_conflict", 409);
      throw error;
    }
    if (created) await this.created(created);
    this.scheduleCleanup();
    return tokens;
  }

  private oauthOptions(): import("./oauth.js").OAuthOptions { return {projectId: this.options.projectId, lookupEnv: this.options.lookupEnv, ...(this.options.oauth ?? {})} as import("./oauth.js").OAuthOptions; }
  /** The project id and allowed origins the OAuth policy resolves to; the route helper reads them without reaching into private options. */
  oauthRouteInfo(): {projectId: string; origins: readonly string[]} {
    const o = this.oauthOptions();
    return {projectId: o.projectId ?? "", origins: o.origins ?? []};
  }
  async startOAuth(provider: OAuthProvider, input: {redirectTo?: string; requestUrl: string; intent?: string; codeChallenge?: string; inviteCode?: string; transport: SessionTransport; linkSessionId?: string; signupConsent?: SignupConsent}, callerIp?: string): Promise<OAuthStart> {
    const opts = this.oauthOptions();
    if (!input.redirectTo && !(opts.origins?.length)) throw new AuthError("origin_denied", 403);
    await requireOAuthMigration(this.port);
    await this.flows.rateLimitStart("oauth_start", callerIp);
    let link: OAuthLinkOrigin | undefined;
    if (input.intent === "link") {
      // The session row keeps the version it was issued at, so a link never picks up the version a merge has just raised.
      const session = input.linkSessionId ? await this.db.session(input.linkSessionId) : undefined;
      if (!session) throw new AuthError("unauthenticated", 401);
      link = {userId: session.userId, sessionVersion: session.userSessionVersion};
    }
    const started = await startOAuth(this.db, opts, provider, {...input, link});
    this.scheduleCleanup(); return started;
  }
  async handleOAuthCallback(provider: OAuthProvider, input: {code: string; state: string; cookieState: string; requestUrl: string}, callerIp?: string): Promise<OAuthCallbackResult> {
    const opts = {...this.oauthOptions(), signup: this.options.signup} as import("./oauth.js").OAuthOptions & {signup?: string};
    const result = await handleOAuthCallback({db: this.db, opts: opts as any, port: this.port, now: () => this.now(), creating: async (port, user, info) => { await this.creating(port, user, info); }, committed: async user => { await this.created(user); },
      attempted: async (providerID, subject) => { await this.flows.rateLimitIdentity(providerID, subject); },
      gating: async (store, email) => { await this.oauthSignupGate(store, email); }}, provider, input);
    if (result.kind !== "email_code_required") { this.scheduleCleanup(); return result; }
    // Without a mailer no code can ever arrive, so the app gets the reason instead of a code screen.
    if (!this.mailEnabled) throw new OAuthCallbackError(new AuthError(emailPolicy.unverifiedCode, emailPolicy.unverifiedStatus), result.redirectTo);
    // The app opens on the code screen, so the first code leaves here, as it does for a password signup.
    // The attempt is saved by now, so a failed send still returns it and the app can ask for another code.
    try { await this.mailOAuthEmailCode(result.attempt!, callerIp); }
    catch { try { console.error(JSON.stringify({cause: "oauth_email_code_failed"})); } catch {} }
    return result;
  }
  async cancelOAuthFlow(provider: OAuthProvider, state: string, cookieState: string): Promise<{cancelled: {redirectTo: string | null} | null}> {
    const cancelled = await cancelOAuthFlow(this.db, provider, state, cookieState, this.now());
    this.scheduleCleanup(); return {cancelled};
  }

  /** New OAuth accounts pass the same registration gates a password signup applies. */
  private async oauthSignupGate(store: Store, email: string): Promise<void> {
    if (this.options.email?.verification === "required") await this.checkSignup(email);
    await this.flows.rateLimitSignup(email, store);
  }
  async exchangeOAuthCode(code: string, transport: SessionTransport = "native", previousCredential = "", codeVerifier?: string): Promise<Tokens | BrowserSession> {
    // The persisted challenge decides PKCE enforcement; caller-claimed transport never waives it.
    return exchangeOAuthCode({db: this.db, port: this.port, now: () => this.now(), issue: (tx, user) => this.flows.issueForOAuth(tx, user, transport, previousCredential)}, code, codeVerifier) as Promise<Tokens | BrowserSession>;
  }
  async sendOAuthEmailCode(attempt: string, callerIp?: string): Promise<Accepted> {
    const started = performance.now();
    if (!this.mailEnabled) throw new AuthError("not_found", 404);
    await this.mailOAuthEmailCode(attempt, callerIp);
    return this.acceptedAfter(started);
  }
  /** Replaces the attempt's code and mails it, unless the attempt is gone, was mailed within a minute, or is over the mail budget. */
  private async mailOAuthEmailCode(attempt: string, callerIp?: string): Promise<void> {
    const row = await this.db.flowStateByHash(oauthHashToken(attempt));
    if (!row || row.kind !== "oauth_email" || Date.parse(row.expiresAt) <= this.now()) return;
    // Lock the attempt row first inside one transaction so concurrent resends and verifies serialize on the same row.
    const prepared = await this.port.transaction(async port => {
      const tx = createStore(port);
      const locked = await tx.lockFlowStateById(row.id);
      if (!locked || locked.kind !== "oauth_email" || Date.parse(locked.expiresAt) <= this.now()) return undefined;
      let pending: any; try { pending = JSON.parse(locked.nonce); } catch { return undefined; }
      const email = pending.email as string;
      const failed = parseInt(String(pending.failed ?? "0"), 10) || 0;
      if (failed >= 5) return undefined;
      const lastSentAt = typeof pending.lastSentAt === "number" ? pending.lastSentAt : 0;
      if (lastSentAt && this.now() - lastSentAt < 60_000) return undefined;
      if (!(await this.flows.allowMail(email, callerIp, tx))) return undefined;
      const previousCodeId = typeof pending.codeId === "string" ? pending.codeId : "";
      if (previousCodeId) await tx.deleteFlowState(previousCodeId);
      const code = randomCode();
      const codeId = randomUUID();
      const created = await tx.createFlowState({id: codeId, kind: "oauth_email_code", provider: locked.provider, stateHash: oauthHashToken(attempt + ":" + code), codeVerifier: hashCode(email, code), nonce: locked.nonce, redirectTo: locked.redirectTo, expiresAt: locked.expiresAt, createdAt: this.timestamp()});
      pending.failed = 0;
      pending.codeId = created.id;
      pending.lastSentAt = this.now();
      await tx.updateFlowState(locked.id, {nonce: JSON.stringify(pending)});
      // Same issuance contract as password signup mail: committed code id, expiry, and current-code check at send time.
      const expiresAt = locked.expiresAt; const attemptId = locked.id; const expectedCodeId = created.id; const expectedHash = created.codeVerifier;
      return {kind: "email_verification" as const, to: email, token: code, issuance: {
        id: created.id, expiresAt,
        async isCurrent(db: RuntimeStore, now: number) {
          if (Date.parse(expiresAt) <= now) return false;
          const attemptRow = await db.flowStateByHash(oauthHashToken(attempt));
          if (!attemptRow || attemptRow.id !== attemptId || Date.parse(attemptRow.expiresAt) <= now) return false;
          let current: any; try { current = JSON.parse(attemptRow.nonce); } catch { return false; }
          if (current.codeId !== expectedCodeId || parseInt(String(current.failed ?? "0"), 10) >= 5) return false;
          const codeRow = await db.flowStateByHash(oauthHashToken(attempt + ":" + code));
          return !!codeRow && codeRow.id === expectedCodeId && codeRow.codeVerifier === expectedHash && Date.parse(codeRow.expiresAt) > now;
        },
      }};
    });
    // Mail is sent only after the replacement code is committed.
    if (prepared && !this.sendMail(prepared)) this.scheduleCleanup();
  }
  async verifyOAuthEmail(attempt: string, code: string, transport?: SessionTransport, previousCredential?: string, codeVerifier?: string): Promise<Tokens | BrowserSession>;
  async verifyOAuthEmail(attempt: string, code: string, transport: "browser", previousCredential: string, codeVerifier?: string): Promise<BrowserSession>;
  async verifyOAuthEmail(attempt: string, code: string, transport: SessionTransport = "native", previousCredential = "", codeVerifier?: string): Promise<Tokens | BrowserSession> {
    const pendingRow = await this.db.flowStateByHash(oauthHashToken(attempt));
    if (!pendingRow || pendingRow.kind !== "oauth_email" || Date.parse(pendingRow.expiresAt) <= this.now() || !/^[0-9]{6}$/.test(code = pastedValue(code))) throw new AuthError("invalid_code", 400);
    // Lock the attempt row first inside one transaction so resend and verify cannot deadlock or race.
    let created: AuthUser | undefined;
    let outcome!: {exchangeCode: string; redirectTo: string | null; userId: string};
    let wrongCode = false;
    try {
      await this.port.transaction(async port => {
        const tx = createStore(port);
        const locked = await tx.lockFlowStateById(pendingRow.id);
        if (!locked || locked.kind !== "oauth_email" || Date.parse(locked.expiresAt) <= this.now()) throw new AuthError("invalid_code", 400);
        let pending: any; try { pending = JSON.parse(locked.nonce); } catch { throw new AuthError("invalid_code", 400); }
        const storedTransport: SessionTransport = pending.transport === "browser" ? "browser" : pending.transport === "native" ? "native" : transport;
        const clientChallenge = typeof pending.clientCodeChallenge === "string" ? pending.clientCodeChallenge : "";
        // Reject any transport mismatch before consuming codes or creating users, identities, or invite redemption.
        if (storedTransport !== transport) throw new AuthError("invalid_code", 400);
        if (storedTransport === "native" && !clientChallenge) throw new AuthError("invalid_code", 400);
        const failed = parseInt(String(pending.failed ?? "0"), 10) || 0;
        if (failed >= 5) throw new AuthError("invalid_code", 400);
        const currentCodeId = typeof pending.codeId === "string" ? pending.codeId : "";
        const codeRow = await tx.flowStateByHash(oauthHashToken(attempt + ":" + code));
        const codeOk = !!currentCodeId && !!codeRow && codeRow.id === currentCodeId && verifyCode(pending.email, code, codeRow.codeVerifier);
        if (!codeOk) {
          const nextFailed = await tx.incrementFlowStateFailed(locked.id);
          if (nextFailed >= 5) {
            if (currentCodeId) await tx.deleteFlowState(currentCodeId);
            await tx.consumeFlowState("oauth_email", oauthHashToken(attempt), this.timestamp());
          }
          wrongCode = true;
          return;
        }
        // Native flows must prove the app PKCE verifier here; the issued one-time code is re-checked the same way at exchange_code.
        if (storedTransport === "native") {
          const supplied = codeVerifier ? pkceChallenge(codeVerifier) : "";
          const a = Buffer.from(supplied); const b = Buffer.from(clientChallenge);
          if (!codeVerifier || a.length !== b.length || !timingSafeEqual(a, b)) throw new AuthError("invalid_code", 400);
        }
        const cr = await tx.consumeFlowState("oauth_email_code", oauthHashToken(attempt + ":" + code), this.timestamp()); if (!cr) throw new AuthError("invalid_code", 400);
        const pr = await tx.consumeFlowState("oauth_email", oauthHashToken(attempt), this.timestamp()); if (!pr) throw new AuthError("invalid_code", 400);
        const provider = locked.provider as OAuthProvider;
        const profile = {subject: pending.subject as string, email: pending.email as string, emailVerified: true, profile: pending.profile ?? {}};
        const flowNonce = JSON.stringify({nonce: "", clientCodeChallenge: clientChallenge, ...(typeof pending.inviteCodeHash === "string" && pending.inviteCodeHash ? {inviteCodeHash: pending.inviteCodeHash} : {}), transport: storedTransport, ...(pending.signupConsent ? {signupConsent: pending.signupConsent} : {})});
        const flow = {...pr, nonce: flowNonce, redirectTo: pending.redirectTo ?? pr.redirectTo};
        const opts = {...this.oauthOptions(), signup: this.options.signup} as any;
        const done = await completeOAuthWithStore(tx, provider, profile, flow as any, this.now(), opts, async (_s, user, info) => { created = user; await this.creating(port, user, info); }, {gating: async (store, email) => { await this.oauthSignupGate(store, email); }});
        if (!done.out.exchangeCode) throw new AuthError("invalid_code", 400);
        outcome = {exchangeCode: done.out.exchangeCode, redirectTo: done.out.redirectTo, userId: done.out.userId ?? ""};
      });
    } catch (error) { if (uniqueViolation(error)) throw new AuthError("identity_conflict", 409); throw error; }
    if (wrongCode) throw new AuthError("invalid_code", 400);
    // The host committed hook runs once the creation transaction commits; a later exchange failure must not skip it.
    if (created) await this.created(created);
    const verifier = codeVerifier ?? "";
    if (transport === "browser") {
      const exchanged = await this.exchangeOAuthCode(outcome.exchangeCode, "browser", previousCredential, verifier);
      this.scheduleCleanup(); return exchanged;
    }
    const tokens = await this.exchangeOAuthCode(outcome.exchangeCode, "native", "", verifier) as Tokens;
    this.scheduleCleanup(); return tokens;
  }
  async listIdentities(accessToken: string, transport: SessionTransport = "native") {
    const session = await this.session(accessToken, transport);
    const rows = await this.db.identitiesByUser(session.id);
    return {identities: rows.map(r => ({provider: r.provider, subject: r.subject, email: r.email, email_verified: r.emailVerified, created_at: r.createdAt, last_sign_in_at: r.lastSignInAt}))};
  }
  async linkIdentity(accessToken: string, credential: unknown, transport: SessionTransport = "native", codeVerifier?: string) {
    const session = await this.session(accessToken, transport);
    const cred = credential as any;
    const code = typeof cred?.code === "string" ? cred.code : typeof cred === "string" ? cred : "";
    const verifier = typeof cred?.code_verifier === "string" ? cred.code_verifier : codeVerifier;
    if (!code || !/^[A-Za-z0-9_-]{43}$/.test(code)) throw new AuthError("invalid_input", 400);
    if (cred && (typeof cred.subject === "string" || typeof cred.provider === "string") && !cred.code) throw new AuthError("invalid_input", 400);
    const peek = await this.db.flowStateByHash(oauthHashToken(code));
    if (!peek || peek.kind !== "oauth_link") throw new AuthError("invalid_code", 400);
    if (peek.codeVerifier) {
      if (!verifier) throw new AuthError("invalid_code", 400);
      const challenge = pkceChallenge(verifier);
      const a = Buffer.from(challenge); const b = Buffer.from(peek.codeVerifier);
      if (a.length !== b.length || !timingSafeEqual(a, b)) throw new AuthError("invalid_code", 400);
    }
    let verified: any; try { verified = JSON.parse(peek.nonce); } catch { throw new AuthError("invalid_code", 400); }
    // The link code binds to the account that started the flow; any other session is rejected before the code is consumed.
    if (verified.userId !== session.id) throw new AuthError("invalid_code", 400);
    const nowIso = this.timestamp();
    try {
      return await this.port.transaction(async port => {
        const tx = createStore(port);
        const claimed = await tx.consumeFlowState("oauth_link", oauthHashToken(code), nowIso);
        if (!claimed) throw new AuthError("invalid_code", 400);
        const locked = await this.flows.lockSessionUser(tx, session.sessionId);
        // The owner may have taken the account back after someone else started this link.
        if (locked.sessionVersion !== verified.sessionVersion) throw new AuthError("invalid_code", 400);
        const existing = await tx.getIdentity(verified.provider, verified.subject);
        if (existing && existing.userId !== session.id) throw new AuthError("identity_conflict", 409);
        if (!existing) await tx.createIdentityFull({provider: verified.provider, subject: verified.subject, userId: session.id, email: verified.email ?? null, emailVerified: verified.emailVerified === true, profile: JSON.stringify(verified.profile ?? {}), lastSignInAt: nowIso, createdAt: nowIso, updatedAt: nowIso});
        return {linked: true, provider: verified.provider, subject: verified.subject};
      });
    } catch (error) { if (uniqueViolation(error)) throw new AuthError("identity_conflict", 409); throw error; }
  }
  async unlinkIdentity(accessToken: string, provider: string, subject: string, transport: SessionTransport = "native") {
    const session = await this.session(accessToken, transport);
    return this.port.transaction(async port => {
      const tx = createStore(port);
      const locked = await this.flows.lockSessionUser(tx, session.sessionId);
      const rows = await tx.identitiesByUser(session.id);
      const target = rows.find(r => r.provider === provider && r.subject === subject);
      if (!target) throw new AuthError("not_found", 404);
      // Count only usable sign-in methods: an enabled password row, plus identities on providers the host registered or whose start path is configured.
      const started = new Set<string>((["github", "google"] as OAuthProvider[]).filter(p => {
        try { oauthProviderConfig(this.oauthOptions(), p); return true; } catch { return false; }
      }));
      const configured = (id: string) => started.has(id) || this.flows.hasProvider(id);
      const passwordUsable = this.options.oauthPasswordEnabled !== false && this.oauthOptions().passwordMethodEnabled !== false && !!locked.passwordHash;
      const usable = (passwordUsable ? 1 : 0) + rows.filter(r => configured(r.provider)).length;
      if (configured(target.provider) && usable <= 1) throw new AuthError("invalid_input", 400);
      await tx.deleteIdentity(provider, subject);
      return {unlinked: true};
    });
  }

  async inviteIssue(accessToken: string, id: string, email: string, transport: SessionTransport = "native"): Promise<InviteSummary & {code: string}> {
    id = inviteID(id);
    email = normalizeEmail(email);
    let result: InviteSummary & {code: string};
    try {
      result = await this.manageInvites(accessToken, tx => this.flows.commitInviteIssue(tx.db, tx.actor, id, email), transport);
    } catch (error) {
      if (uniqueViolation(error) && await this.db.invite(id)) {
        throw new AuthError("invite_issue_replayed", 409);
      }
      throw error;
    }
    this.scheduleCleanup(true);
    return result;
  }

  async inviteList(accessToken: string, cursor: string, transport: SessionTransport = "native"): Promise<{items: InviteSummary[]; nextCursor: string}> {
    const after = inviteCursor(cursor);
    const result = await this.manageInvites(accessToken, tx => this.flows.commitInviteList(tx.db, after), transport);
    this.scheduleCleanup(true);
    return result;
  }

  async inviteRevoke(accessToken: string, id: string, transport: SessionTransport = "native"): Promise<{id: string; status: InviteSummary["status"]}> {
    id = inviteID(id);
    const result = await this.manageInvites(accessToken, tx => this.flows.commitInviteRevoke(tx.db, id), transport);
    this.scheduleCleanup(true);
    return result;
  }

  private async manageInvites<T>(accessToken: string,
    work: (context: {db: Store; actor: AuthActor}) => Promise<T>, transport: SessionTransport): Promise<T> {
    if (this.options.signup !== "invite-only") throw new AuthError("not_found", 404);
    validateToken(accessToken);
    const result = await this.port.transaction(async port => {
      const db = createStore(port);
      const actor = await this.flows.commitInviteActor(db, accessToken, transport, async (actor, projectId) => {
        if (!this.hooks.inviteManaging) throw new AuthError("permission_denied", 403);
        if (!projectId || !uuidPattern.test(projectId)) throw new AuthError("service_unavailable", 503);
        try { await this.hooks.inviteManaging(port, actor, projectId); }
        catch (error) {
          if (error instanceof AuthError) throw error;
          throw new AuthError("permission_denied", 403);
        }
      });
      if (!actor) return undefined;
      return {value: await work({db, actor})};
    });
    if (!result) throw new AuthError("invalid_token", 401);
    return result.value;
  }

  private async created(user: AuthUser): Promise<void> {
    try { await this.hooks.committed?.(user); }
    catch { throw new AuthError("user_created_effect_failed", 500); }
  }

  private async creating(port: DatabasePort, user: AuthUser, info?: {signupConsent?: SignupConsent}): Promise<void> {
    const hook = this.hooks.creating;
    if (hook) await this.leasedHook(port, lease => hook.call(this.hooks, lease, user, info));
  }

  private async signupAttempting(port: DatabasePort, attempt: string): Promise<void> {
    const hook = this.hooks.signupAttempting;
    if (hook) await this.leasedHook(port, lease => hook.call(this.hooks, lease, attempt));
  }

  private deviceAuthorizing(port: DatabasePort, outcome: LeasedHookOutcome): ((user: AuthUser) => Promise<void>) | undefined {
    const hook = this.hooks.deviceAuthorizing;
    return hook && (user => this.leasedHook(port, lease => hook.call(this.hooks, lease, user), outcome));
  }

  /** Runs a hook on a leased handle of the open transaction with the shared time budget. */
  private async leasedHook(port: DatabasePort, call: (lease: DatabasePort) => Promise<SignupHookResult>,
    outcome: LeasedHookOutcome = signupHookOutcome): Promise<void> {
    const started = performance.now();
    let active = true, timedOut = false;
    let pending: Promise<unknown> = Promise.resolve();
    const expire = () => {
      active = false;
      if (!timedOut) {
        timedOut = true;
        try { console.error(JSON.stringify({cause: outcome.timeoutCause, elapsedMillis: Math.round(performance.now() - started)})); } catch {}
      }
      return new AuthError(outcome.failedCode, 500);
    };
    const remaining = () => {
      if (!active) throw new Error("The transaction is no longer active.");
      const milliseconds = Math.floor(signupHookBudgetMillis - (performance.now() - started));
      if (milliseconds <= 0) throw expire();
      return milliseconds;
    };
    // A connection with statement batches sends the time limits in one round trip with the statement they
    // bound. Other connections send the limits before each statement.
    let connectionBatch: HookBatch | undefined = (port as {batch?: HookBatch}).batch?.bind(port);
    // A missing result would pass for a statement that ran and returned no rows.
    const exchange = async (batch: HookBatch, statements: readonly HookBatchStatement[]) => {
      const results = await batch(statements);
      if (results.length !== statements.length) throw new Error("The statement batch returned the wrong number of results.");
      return results;
    };
    let settings: Record<string, unknown> | undefined;
    const restore = () => ({sql: hookLimitsSql, parameters: [settings!.lock_timeout, settings!.statement_timeout]});
    // Reads the transaction state and the current limits. It changes nothing, so a lost answer can be read again.
    const opening = (async (): Promise<string> => {
      let rows: Rows | undefined;
      if (connectionBatch) {
        try { [rows] = await exchange(connectionBatch, [{sql: transactionOpeningSql}]); }
        catch (error) {
          // The request goes on with single statements.
          if (!refusedBatch(error)) throw error;
          connectionBatch = undefined;
        }
      }
      rows ??= await port.query(transactionOpeningSql, []);
      settings = rows[0] as Record<string, unknown>;
      return transactionState(rows[0]);
    })();
    // Every statement of the lease waits for the ones before it, so settings never overtake their statement.
    const send = <T>(work: () => Promise<T>): Promise<T> => {
      const result = pending.then(async () => {
        await opening;
        remaining();
        return work();
      }).catch(error => {
        if (error && typeof error === "object" && "code" in error && ["57014", "55P03"].includes(String(error.code))) throw expire();
        throw error;
      });
      pending = result.catch(() => {});
      return result;
    };
    // The statement is copied before the check, so the caller cannot change it while it waits.
    const admit = (sql: string, parameters?: readonly unknown[] | null) => {
      const statement = {sql, parameters: [...parameters ?? []]};
      assertHostTransaction(statement.sql, statement.parameters);
      return statement;
    };
    // The limits carry the time left when this statement is sent.
    const execute = async ({sql, parameters}: ReturnType<typeof admit>): Promise<Rows> => {
      const milliseconds = String(remaining());
      const limits = {sql: hookLimitsSql, parameters: [milliseconds, milliseconds]};
      if (connectionBatch) return (await exchange(connectionBatch, [limits, {sql, parameters}]))[1]!;
      await port.query(limits.sql, limits.parameters);
      remaining();
      return port.query(sql, parameters);
    };
    const lease: HookLease = {
      query(sql, parameters) {
        let statement: ReturnType<typeof admit>;
        try { remaining(); statement = admit(sql, parameters); } catch (error) { return Promise.reject(error); }
        return send(() => execute(statement));
      },
      // Each statement gets its own limits, so a batch ends within the same budget as single statements.
      batch(statements) {
        let admitted: ReturnType<typeof admit>[];
        try { remaining(); admitted = statements.map(({sql, parameters}) => admit(sql, parameters)); }
        catch (error) { return Promise.reject(error); }
        return send(async () => {
          const results: Rows[] = [];
          for (const statement of admitted) results.push(await execute(statement));
          return results;
        });
      },
      transaction() { throw new Error("Nested transactions are not supported."); },
    };
    let timer: ReturnType<typeof setTimeout> | undefined;
    let rejection: string | undefined;
    try {
      await Promise.race([
        new Promise<never>((_, reject) => { timer = setTimeout(() => reject(expire()), signupHookBudgetMillis); }),
        (async () => {
          const before = await opening;
          remaining();
          rejection = signupRejection(await call(lease));
          await pending;
          remaining();
          active = false;
          if (!connectionBatch) {
            const saved = restore();
            await port.query(saved.sql, saved.parameters);
            if (before !== transactionState((await port.query(transactionStateSql, []))[0])) throw new Error("Transaction state changed during borrowed work.");
            return;
          }
          // The closing batch restores the limits and reads the state again.
          const [, state] = await exchange(connectionBatch, [restore(), {sql: transactionStateSql}]);
          if (before !== transactionState(state![0])) throw new Error("Transaction state changed during borrowed work.");
        })(),
      ]);
    } catch {
      if (!timedOut) {
        try { console.error(JSON.stringify({cause: outcome.failedCause})); } catch {}
      }
      throw new AuthError(outcome.failedCode, 500);
    }
    finally { active = false; clearTimeout(timer); }
    if (rejection === undefined) return;
    outcome.rejected?.();
    throw outcome.withholdReason ? new AuthError(outcome.rejectedCode, outcome.rejectedStatus)
      : publicRejection(outcome.rejectedCode, outcome.rejectedStatus, rejection);
  }

  async session(accessToken: string, transport: SessionTransport = "native"): Promise<{ id: string; email: string; sessionId: string; authenticatedAt: string | null; expiresAt: string; emailVerified: boolean }> {
    validateToken(accessToken);
    const checked = await this.flows.checkSession(accessToken, transport);
    const result = checked === undefined
      ? await this.port.transaction(port => this.flows.commitSession(createStore(port), accessToken, transport)) : checked;
    if (!result) throw new AuthError("invalid_token", 401);
    return result;
  }

  async enrollMfa(accessToken: string, transport: SessionTransport) {
    if (!this.loadMfaVerification) throw new AuthError("not_found", 404);
    validateToken(accessToken);
    return this.port.transaction(async port => {
      const store = createStore(port);
      const session = await this.flows.commitSession(store, accessToken, transport);
      if (!session) throw new AuthError("invalid_token", 401);
      await requireMfaMigration(port);
      // Without this lock a factor could be added after an account merge removed the old ones.
      await this.flows.lockSessionUser(store, session.sessionId);
      // The rate limit row serializes factor changes across the user's sessions.
      await this.flows.limitMfaAttempts(session.id, store);
      return enrollTotpFactor(port, session.id, () => this.mfaVerifier());
    });
  }

  async verifyMfa(accessToken: string, transport: SessionTransport, method: string, code: string, factorId?: string) {
    if (!this.loadMfaVerification) throw new AuthError("not_found", 404);
    const totp = method === "totp";
    if (!(totp && /^[0-9]{6}$/.test(code) || method === "recovery_code" && /^[A-Za-z0-9_-]{43}$/.test(code)) ||
      (factorId !== undefined && !/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(factorId))) {
      throw new AuthError("invalid_input", 400);
    }
    validateToken(accessToken);
    const verified = await this.port.transaction(async port => {
      const store = createStore(port);
      const session = await this.flows.commitSession(store, accessToken, transport);
      if (!session) throw new AuthError("invalid_token", 401);
      await requireMfaMigration(port);
      await this.flows.limitMfaAttempts(session.id, store);
      return verifyMfaFactor(port, session, {method, code, factorId}, () => this.now(), () => this.mfaVerifier());
    });
    if (!verified) throw new AuthError("invalid_mfa_code", 401);
    return verified;
  }

  private async mfaVerifier(): Promise<AuthMfaVerification> {
    try {
      return await this.loadMfaVerification!();
    } catch {
      throw new AuthError("mfa_unavailable", 503);
    }
  }

  /** Resolves a verified vendor subject through the project-owned user and identity tables. */
  async vendorSession(identity: VerifiedVendorSession): ReturnType<Auth["session"]> {
    const find = async (store: Store) => {
      const linked = await store.identity(identity.provider, identity.subject);
      if (!linked) return undefined;
      const user = await store.user(linked.userId);
      if (!user || user.disabledAt !== null) throw new AuthError("invalid_token", 401);
      return user;
    };
    let user = await find(this.db);
    if (!user) {
      let created: AuthUser | undefined;
      try {
        user = await this.port.transaction(async port => {
          const store = createStore(port);
          const existing = await find(store);
          if (existing) return existing;
          const row = await store.createUser(identity.email, null);
          await store.createIdentity(identity.provider, identity.subject, row.id);
          created = Object.freeze({id: row.id, email: row.email, createdAt: row.createdAt});
          await this.creating(port, created);
          return row;
        });
      } catch (error) {
        if (!uniqueViolation(error)) throw error;
        user = await find(this.db);
        if (!user) throw new AuthError("identity_conflict", 409);
        created = undefined;
      }
      if (created) await this.created(created);
    }
    if (Date.parse(identity.expiresAt) <= this.now()) throw new AuthError("invalid_token", 401);
    return {id: user.id, email: user.email, sessionId: identity.sessionId, authenticatedAt: null, expiresAt: identity.expiresAt,
      emailVerified: user.emailVerifiedAt !== null};
  }

  /** Revalidates an already authenticated connection; session IDs cannot establish a login. */
  async revalidateSession(sessionId: string, userId: string, transport: SessionTransport = "native"): Promise<{ id: string; email: string; sessionId: string; authenticatedAt: string | null; expiresAt: string; emailVerified: boolean }> {
    const checked = await this.flows.checkRevalidateSession(sessionId, userId, transport);
    const result = checked === undefined
      ? await this.port.transaction(port => this.flows.commitRevalidateSession(createStore(port), sessionId, userId, transport)) : checked;
    if (!result) throw new AuthError("invalid_token", 401);
    return result;
  }

  async logout(accessToken: string, transport: SessionTransport = "native"): Promise<void> {
    if (transport === "native") {
      const session = await this.session(accessToken);
      await this.db.revokeSession(session.sessionId, this.timestamp());
      return;
    }
    // Missing or malformed browser credentials still allow trusted cookie cleanup.
    if (!/^[A-Za-z0-9_-]{43}$/.test(accessToken)) return;
    await this.port.transaction(port => this.flows.commitBrowserLogout(createStore(port), accessToken));
  }

  async startDeviceAuthorization(input: {deviceName?: unknown}, callerIp?: string) {
    const started = await this.flows.startDevice(input, callerIp);
    this.scheduleCleanup();
    return started;
  }

  async describeDeviceAuthorization(code: string, callerIp?: string, user?: {id: string}) {
    return this.flows.describeDevice(code, callerIp, user?.id);
  }

  async approveDeviceAuthorization(user: {id: string; sessionId: string; authenticatedAt?: string | null}, code: string, approvalToken: string, callerIp?: string) {
    const candidate = await this.flows.prepareDeviceApproval(user, code, approvalToken, callerIp);
    return this.port.transaction(port => this.flows.commitDeviceApproval(createStore(port), user, candidate, approvalToken,
      this.deviceAuthorizing(port, deviceHookOutcome)));
  }

  async denyDeviceAuthorization(user: {id: string; sessionId: string}, code: string, approvalToken: string, callerIp?: string) {
    const candidate = await this.flows.prepareDeviceDecision(user, code, approvalToken, callerIp);
    return this.port.transaction(port => this.flows.commitDeviceDenial(createStore(port), user, candidate, approvalToken));
  }

  async pollDeviceAuthorization(deviceCode: string, callerIp?: string): Promise<Tokens> {
    const {candidate} = await this.flows.pollDevice(deviceCode, callerIp);
    let refused = false;
    const outcome = {...deviceExchangeHookOutcome, rejected: () => { refused = true; }};
    try {
      const tokens = await this.port.transaction(port => this.flows.commitDeviceExchange(createStore(port), candidate,
        this.deviceAuthorizing(port, outcome)));
      this.scheduleCleanup();
      return tokens;
    } catch (error) {
      // Stored after the rollback, which discards what the refusing hook wrote.
      if (refused) await this.storeRefusal(candidate);
      throw error;
    }
  }

  private async storeRefusal(candidate: Parameters<Flows["refuseDeviceExchange"]>[0]): Promise<void> {
    try {
      await this.flows.refuseDeviceExchange(candidate);
    } catch (error) {
      // The request stays approved, so a later poll asks the hook again. Only the code is logged: a database
      // message can carry connection details.
      const code = (error as {code?: unknown} | null)?.code;
      const shown = typeof code === "string" && /^[A-Za-z0-9_]{1,64}$/.test(code) ? code : undefined;
      try { console.error(JSON.stringify({cause: "device_refusal_not_stored", code: shown})); } catch {}
      throw new AuthError(devicePolicy.checkFailedCode, 500);
    }
  }

  async refresh(refreshToken: string): Promise<Tokens> {
    validateToken(refreshToken);
    const stored = await this.flows.prepareRefresh(refreshToken);
    const outcome = await this.port.transaction(port => this.flows.commitRefresh(createStore(port), stored));
    if (!outcome) throw new AuthError("session_revoked", 401);
    this.scheduleCleanup();
    return outcome;
  }

  private scheduleCleanup(invitesOnly = false): void {
    const context = this.cleanupContext;
    // Without a runtime owner, only physical cleanup is skipped; expiry checks remain each auth path's responsibility.
    if (!context) return;
    let accepted = false;
    const work = Promise.resolve().then(async () => {
      if (!accepted) return;
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), cleanupBudgetMillis);
      let port: ReturnType<AuthCleanupContext["createPort"]> | undefined;
      try {
        port = context.createPort(controller.signal);
        const db = createStore(port);
        if (invitesOnly) {
          await this.cleanupSignupRequests(db, controller.signal);
          if (!controller.signal.aborted) await this.cleanupInvites(db, controller.signal);
        }
        else await this.cleanup(db, controller.signal);
      } finally {
        try { await port?.close(); }
        finally { clearTimeout(timeout); }
      }
    }).catch(() => cleanupFailure("port"));
    try {
      context.waitUntil(work);
      accepted = true;
    } catch { cleanupFailure("schedule"); }
  }

  private cleanupStart(): string { return randomUUID(); }

  private async cleanup(db: RuntimeStore, signal: AbortSignal): Promise<void> {
    let stage = "session";
    try {
      const cutoff = this.timestamp();
      let refreshBudget = cleanupLimit;
      const start = this.cleanupStart();
      const eligible = cleanupCandidates(this.policy, Date.parse(cutoff));
      const page = cleanupPage(start, false, 0, cleanupLimit);
      const sessions = await db.cleanupSessions(eligible, page.start, page.wrap, page.limit);
      if (sessions.length < cleanupLimit) {
        const page = cleanupPage(start, true, sessions.length, cleanupLimit);
        sessions.push(...await db.cleanupSessions(eligible, page.start, page.wrap, page.limit));
      }
      for (const candidate of sessions) {
        signal.throwIfAborted();
        const deleted = await db.transaction(tx => this.flows.commitCleanupSession(tx, candidate, refreshBudget));
        refreshBudget -= deleted;
      }

      stage = "rate_limit";
      signal.throwIfAborted();
      const limits = await db.expiredRateLimits(cutoff, cleanupLimit);
      for (const candidate of limits) await db.transaction(tx => this.flows.commitCleanupRateLimit(tx, candidate, cutoff));
    } catch {
      cleanupFailure(stage);
    }
    if (!signal.aborted) await this.cleanupSignupRequests(db, signal);
    if (!signal.aborted) await this.cleanupInvites(db, signal);
    if (!signal.aborted) await this.cleanupDeviceRequests(db, signal);
    if (!signal.aborted && this.mailEnabled) {
      try {
        const cutoff = this.timestamp();
        for (const consumed of [true, false]) {
          const rows = consumed ? await db.consumedActionTokens(cleanupLimit) : await db.expiredActionTokens(cutoff, cleanupLimit);
          for (const row of rows) {
            signal.throwIfAborted();
            await db.transaction(tx => tx.deleteExpiredActionToken(row, cutoff));
          }
        }
      } catch { cleanupFailure("action_token"); }
    }
    if (!signal.aborted) await this.cleanupFlowStates(db, signal);
  }

  private async cleanupFlowStates(db: RuntimeStore, signal: AbortSignal): Promise<void> {
    try {
      signal.throwIfAborted();
      await db.cleanupExpiredFlowStates(this.timestamp(), cleanupLimit);
    } catch (error) {
      if (error instanceof AuthError && error.code === "oauth_migration_required") return;
      cleanupFailure("oauth_flow_state");
    }
  }

  private async cleanupDeviceRequests(db: RuntimeStore, signal: AbortSignal): Promise<void> {
    try {
      signal.throwIfAborted();
      const cutoff = this.timestamp();
      for (const row of await db.expiredDeviceRequests(cutoff, cleanupLimit)) {
        signal.throwIfAborted();
        await db.transaction(tx => this.flows.commitCleanupDeviceRequest(tx, row, cutoff));
      }
    } catch (error) {
      // Runtimes without the device migration still serve the other authentication paths.
      if (typeof error === "object" && error !== null && "code" in error && (error.code === "42P01" || error.code === "23503")) return;
      cleanupFailure("device_authorization");
    }
  }

  private async cleanupInvites(db: RuntimeStore, signal: AbortSignal): Promise<void> {
    try {
      signal.throwIfAborted();
      const cutoff = new Date(this.now() - 30 * day).toISOString();
      const candidates = await db.expiredInvites(cutoff, cleanupLimit);
      for (const row of candidates) await db.transaction(tx => this.flows.commitCleanupInvite(tx, row, cutoff));
    } catch (error) {
      // A bounded signup pass may not yet have reached every invite reference.
      if (typeof error === "object" && error !== null && "code" in error && error.code === "23503") return;
      cleanupFailure("invite");
    }
  }

  private async cleanupSignupRequests(db: RuntimeStore, signal: AbortSignal): Promise<void> {
    try {
      signal.throwIfAborted();
      const cutoff = this.timestamp();
      for (const row of await db.expiredSignupRequests(cutoff, cleanupLimit)) {
        signal.throwIfAborted();
        await db.transaction(tx => tx.deleteExpiredSignupRequest(row, cutoff));
      }
    } catch (error) {
      // Off mode may still use the earlier email schema without pending signup storage.
      if (this.options.email?.verification !== "required" && typeof error === "object" && error !== null &&
        "code" in error && error.code === "42P01") return;
      cleanupFailure("signup_request");
    }
  }

  private timestamp(): string { return new Date(this.now()).toISOString(); }
}

function signupRejection(result: unknown): string | undefined {
  if (result === undefined) return undefined;
  if (typeof result !== "object" || result === null || Array.isArray(result) || !Object.hasOwn(result, "reject")) throw new Error();
  const message = (result as {reject: unknown}).reject;
  if (typeof message !== "string") throw new Error();
  const trimmed = message.trim();
  if (trimmed.length === 0 || [...trimmed].length > 200) throw new Error();
  return trimmed;
}

function publicRejection(code: string, status: number, message: string): AuthError {
  const error = new AuthError(code, status);
  error.message = message;
  return error;
}

/** Prints authentication mail locally; never use this mailer in production. */
export function developmentAuthMailer(log: (text: string) => void = console.info): AuthMailer {
  return {async send(message) { log(message.text); }};
}

function cleanupFailure(stage: string): void {
  try { console.error(`Authentication cleanup failed (${stage}).`); } catch {}
}

function uniqueViolation(error: unknown): boolean {
  return typeof error === "object" && error !== null && "code" in error && error.code === "23505";
}

const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function inviteID(value: string): string {
  if (typeof value !== "string" || !uuidPattern.test(value)) throw new AuthError("invalid_input", 400);
  return value.toLowerCase();
}

function inviteCursor(value: string): [string, string] | undefined {
  if (typeof value !== "string") throw new AuthError("invalid_input", 400);
  if (value === "") return undefined;
  try {
    if (value.length > 512 || !/^[A-Za-z0-9_-]+$/.test(value)) throw new Error();
    const bytes = Buffer.from(value, "base64url");
    if (bytes.toString("base64url") !== value) throw new Error();
    const parsed: unknown = JSON.parse(bytes.toString("utf8"));
    if (!Array.isArray(parsed) || parsed.length !== 2 || typeof parsed[0] !== "string" ||
        typeof parsed[1] !== "string" || !uuidPattern.test(parsed[1]) ||
        encodeTimestampValue(parsed[0]) !== parsed[0]) throw new Error();
    return [parsed[0], parsed[1].toLowerCase()];
  } catch { throw new AuthError("invalid_input", 400); }
}
