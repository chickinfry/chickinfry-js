import { Buffer } from "node:buffer";
import { createHash, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { AuthError } from "./core/errors.js";
import { hashToken, randomToken } from "./core/crypto.js";
import { normalizeEmail } from "./core/rules.js";
import type { DatabasePort } from "./store.js";
import { createStore, type RuntimeStore } from "./store.js";
import type { Store, AppAuthUsersRow } from "./core/store.js";
import type { OAuthFlowStateRow, OAuthStore } from "./private/oauth-store.js";
export { requireOAuthMigration } from "./private/oauth-store.js";

export type OAuthProvider = "github" | "google";
export interface OAuthConfig {
  readonly clientId?: string; readonly clientSecret?: string;
  readonly authorizationUrl?: string; readonly tokenUrl?: string; readonly userinfoUrl?: string; readonly emailsUrl?: string; readonly jwksUrl?: string; readonly issuer?: string;
}
export interface OAuthOptions {
  readonly providers?: Partial<Record<OAuthProvider, OAuthConfig>>;
  readonly origins?: readonly string[]; readonly redirectUris?: readonly string[];
  readonly fetch?: typeof fetch; readonly lookupEnv?: (name: string) => string | undefined;
  readonly accountLinking?: "automatic" | "manual"; readonly projectId?: string;
  readonly signup?: "open" | "invite-only";
  readonly passwordMethodEnabled?: boolean;
}
export interface OAuthStart { readonly redirectUrl: string; readonly cookie: string; readonly state: string; readonly cookieName: string; }
export const oauthFlowLifetimeMillis = 10 * 60_000;
export const oauthExchangeLifetimeMillis = 60_000;
const PROVIDERS: Record<OAuthProvider, {scope: string; authorize: string; token: string; userinfo: string}> = {
  github: {scope: "user:email", authorize: "https://github.com/login/oauth/authorize", token: "https://github.com/login/oauth/access_token", userinfo: "https://api.github.com/user"},
  google: {scope: "openid email", authorize: "https://accounts.google.com/o/oauth2/v2/auth", token: "https://oauth2.googleapis.com/token", userinfo: "https://openidconnect.googleapis.com/v1/userinfo"},
};
export function pkceChallenge(verifier: string): string { return createHash("sha256").update(verifier).digest("base64url"); }
export function oauthCookieName(projectId: string, requestUrl?: string): string {
  const id = /^[0-9a-f-]{36}$/i.test(projectId) ? projectId.toLowerCase() : "project";
  if (requestUrl) { try { const u = new URL(requestUrl); if (u.protocol === "http:" && (u.hostname === "127.0.0.1" || u.hostname === "localhost")) return "chik_oauth_" + id; } catch {} }
  return "__Host-chik_oauth_" + id;
}
export function oauthCookie(name: string, value: string, maxAge: number): string {
  const secure = name.startsWith("__Host-") ? "Secure; " : "";
  return name + "=" + value + "; Path=/; " + secure + "HttpOnly; SameSite=Lax; Max-Age=" + maxAge;
}
// The exchange binding travels only in a same-site HttpOnly cookie, so a code leaked through the redirect URL cannot be redeemed without it.
export function oauthBindingCookieName(projectId: string, requestUrl?: string): string {
  const id = /^[0-9a-f-]{36}$/i.test(projectId) ? projectId.toLowerCase() : "project";
  if (requestUrl) { try { const u = new URL(requestUrl); if (u.protocol === "http:" && (u.hostname === "127.0.0.1" || u.hostname === "localhost")) return "chik_oauth_bind_" + id; } catch {} }
  return "__Host-chik_oauth_bind_" + id;
}
export function oauthBindingSetCookie(projectId: string, requestUrl: string, value: string, maxAge = Math.ceil(oauthExchangeLifetimeMillis / 1_000)): string {
  return oauthCookie(oauthBindingCookieName(projectId, requestUrl), value, maxAge);
}
function cookieValue(header: string | null, names: readonly string[]): string {
  if (!header) return "";
  for (const part of header.split(";")) { const t = part.trim(); const eq = t.indexOf("="); if (eq < 0) continue; if (names.includes(t.slice(0, eq))) { try { return decodeURIComponent(t.slice(eq + 1)); } catch { return ""; } } }
  return "";
}
export function parseOAuthCookie(header: string | null, projectId: string, requestUrl?: string): string {
  return cookieValue(header, [oauthCookieName(projectId, requestUrl), oauthCookieName(projectId)]);
}
export function parseOAuthBindingCookie(header: string | null, projectId: string, requestUrl?: string): string {
  return cookieValue(header, [oauthBindingCookieName(projectId, requestUrl), oauthBindingCookieName(projectId)]);
}
export function validateRedirectTo(value: string | undefined, origins: readonly string[], redirectUris: readonly string[]): string | null {
  if (value === undefined || value === null || value === "") return null;
  if (typeof value !== "string" || value.length > 2048 || /[\s\u0000-\u001f]/.test(value)) throw new AuthError("invalid_input", 400);
  if (redirectUris.includes(value)) return value;
  let u: URL; try { u = new URL(value); } catch { throw new AuthError("origin_denied", 403); }
  if (u.username || u.password) throw new AuthError("origin_denied", 403);
  const allowed = origins.map(o => { try { return new URL(o).origin; } catch { return o; } });
  const okProto = u.protocol === "https:" || (u.protocol === "http:" && (u.hostname === "127.0.0.1" || u.hostname === "localhost"));
  if (okProto && allowed.includes(u.origin)) return u.toString();
  throw new AuthError("origin_denied", 403);
}
function cfg(opts: OAuthOptions, p: OAuthProvider): Required<Pick<OAuthConfig, "clientId" | "clientSecret">> & OAuthConfig {
  const c = opts.providers?.[p] ?? {};
  const env = opts.lookupEnv ?? ((n: string) => typeof process === "undefined" ? undefined : process.env[n]);
  const pre = p === "github" ? "AUTH_GITHUB" : "AUTH_GOOGLE";
  const clientId = c.clientId ?? env(pre + "_CLIENT_ID") ?? "";
  const clientSecret = c.clientSecret ?? env(pre + "_CLIENT_SECRET") ?? "";
  if (!clientId || !clientSecret) throw new AuthError("oauth_not_configured", 503);
  return {...c, clientId, clientSecret};
}
export function oauthProviderConfig(opts: OAuthOptions, p: OAuthProvider) { return cfg(opts, p); }
function safeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a); const bb = Buffer.from(b);
  return ab.length === bb.length && timingSafeEqual(ab, bb);
}
/** A provider that accepts the request and stays silent must not hold the sign-in open. */
const providerTimeoutMillis = 10_000;
async function postForm(url: string, body: URLSearchParams, f: typeof fetch): Promise<any> {
  const r = await f(url, {method: "POST", headers: {"content-type": "application/x-www-form-urlencoded", accept: "application/json"}, body, signal: AbortSignal.timeout(providerTimeoutMillis)});
  const t = await r.text(); let j: any; try { j = JSON.parse(t); } catch { j = Object.fromEntries(new URLSearchParams(t)); }
  if (!r.ok || j.error) throw new AuthError("oauth_token_failed", 401); return j;
}
async function getJson(url: string, token: string, f: typeof fetch): Promise<any> {
  const r = await f(url, {headers: {authorization: "Bearer " + token, accept: "application/json", "user-agent": "chickinfry-oauth"}, signal: AbortSignal.timeout(providerTimeoutMillis)});
  if (!r.ok) throw new AuthError("oauth_token_failed", 401); return r.json();
}
const keyDownloadErrors = ["ERR_JOSE_GENERIC", "ERR_JWKS_TIMEOUT", "ERR_JWKS_INVALID"];
const googleJwksCache = new Map<string, unknown>();
async function googleProfile(tokenJson: any, c: OAuthConfig, f: typeof fetch, expectedNonce?: string) {
  const idToken = typeof tokenJson.id_token === "string" ? tokenJson.id_token : "";
  if (!idToken && expectedNonce) throw new AuthError("invalid_credentials", 401);
  if (idToken) {
    const parts = idToken.split("."); if (parts.length !== 3) throw new AuthError("invalid_credentials", 401);
    const {createRemoteJWKSet, errors, jwtVerify} = await import("jose");
    const jwksUrl = c.jwksUrl ?? "https://www.googleapis.com/oauth2/v3/certs";
    let jwks = googleJwksCache.get(jwksUrl);
    if (!jwks) { jwks = createRemoteJWKSet(new URL(jwksUrl)); googleJwksCache.set(jwksUrl, jwks); }
    let payload: any;
    try { payload = (await jwtVerify(idToken, jwks as any, {issuer: c.issuer ?? "https://accounts.google.com", algorithms: ["RS256"], audience: c.clientId})).payload; }
    catch (error) {
      // Without the signing keys the token was never judged, so that is a provider outage and not a bad credential.
      if (!(error instanceof errors.JOSEError) || keyDownloadErrors.includes(error.code)) throw error;
      throw new AuthError("invalid_credentials", 401);
    }
    if (typeof payload.sub !== "string" || !payload.sub) throw new AuthError("invalid_credentials", 401);
    if (expectedNonce !== undefined) {
      if (typeof payload.nonce !== "string" || !safeEqual(payload.nonce, expectedNonce)) throw new AuthError("invalid_credentials", 401);
    }
    return {subject: payload.sub, email: normalizeEmail(String(payload.email ?? "")), emailVerified: payload.email_verified === true, profile: payload};
  }
  const u = await getJson(c.userinfoUrl ?? PROVIDERS.google.userinfo, tokenJson.access_token, f);
  if (typeof u.sub !== "string" || !u.sub) throw new AuthError("invalid_credentials", 401);
  return {subject: u.sub, email: normalizeEmail(String(u.email ?? "")), emailVerified: u.email_verified === true, profile: u};
}
async function githubProfile(tokenJson: any, c: OAuthConfig, f: typeof fetch) {
  const user = await getJson(c.userinfoUrl ?? PROVIDERS.github.userinfo, tokenJson.access_token, f);
  const subject = String(user.id ?? ""); if (!subject) throw new AuthError("invalid_credentials", 401);
  // A refused list ends the sign-in, also for a token without email access: the public profile does not say whether its address is verified.
  const list = await getJson(c.emailsUrl ?? "https://api.github.com/user/emails", tokenJson.access_token, f);
  if (!Array.isArray(list)) throw new AuthError("oauth_token_failed", 401);
  const addresses = list.filter((e: any) => e?.email);
  const verified = addresses.find((e: any) => e.primary && e.verified) ?? addresses.find((e: any) => e.verified);
  const address = (verified ?? addresses.find((e: any) => e.primary) ?? addresses[0])?.email ?? user.email;
  if (!address) throw new AuthError("invalid_credentials", 401);
  return {subject, email: normalizeEmail(String(address)), emailVerified: !!verified, profile: user};
}
export interface SignupConsent { readonly termsVersion: string; readonly privacyVersion: string; }
/** Versions are opaque labels chosen by the project; the bound keeps a start URL from storing arbitrary text. */
function checkedSignupConsent(consent: SignupConsent | undefined): SignupConsent | undefined {
  if (!consent) return undefined;
  const {termsVersion, privacyVersion} = consent;
  for (const version of [termsVersion, privacyVersion]) {
    if (typeof version !== "string" || !version || version.length > 128 || /[\u0000-\u001f\u007f]/.test(version)) throw new AuthError("invalid_input", 400);
  }
  return {termsVersion, privacyVersion};
}
/** The account a link flow started from, at the version of the session that started it. */
export interface OAuthLinkOrigin { readonly userId: string; readonly sessionVersion: number; }
/** Only this runtime writes flow rows, so the stored value is read back without another check. */
interface OAuthFlowMeta { nonce: string; link?: OAuthLinkOrigin; clientCodeChallenge?: string; inviteCodeHash?: string; transport?: "native" | "browser"; signupConsent?: SignupConsent; }

export async function startOAuth(db: RuntimeStore, opts: OAuthOptions, provider: OAuthProvider, input: {redirectTo?: string; requestUrl: string; now?: number; link?: OAuthLinkOrigin; codeChallenge?: string; inviteCode?: string; transport: "native" | "browser"; signupConsent?: SignupConsent}): Promise<OAuthStart> {
  if (provider !== "github" && provider !== "google") throw new AuthError("unsupported_identity_provider", 400);
  const redirectTo = validateRedirectTo(input.redirectTo, opts.origins ?? [], opts.redirectUris ?? []);
  const c = cfg(opts, provider); const now = input.now ?? Date.now();
  const state = randomBytes(32).toString("base64url"); const nonce = randomBytes(32).toString("base64url"); const verifier = randomBytes(32).toString("base64url");
  const clientCodeChallenge = input.codeChallenge ?? "";
  // Transport is required; callers must name the native or browser flow explicitly.
  const {transport} = input;
  if (transport !== "native" && transport !== "browser") throw new AuthError("invalid_input", 400);
  if ((transport === "native" || clientCodeChallenge) && !/^[A-Za-z0-9_-]{43}$/.test(clientCodeChallenge)) throw new AuthError("invalid_input", 400);
  const inviteCode = typeof input.inviteCode === "string" ? input.inviteCode : "";
  if (inviteCode && !/^[A-Za-z0-9_-]{43}$/.test(inviteCode)) throw new AuthError("invalid_input", 400);
  const signupConsent = checkedSignupConsent(input.signupConsent);
  const meta: OAuthFlowMeta = {nonce, link: input.link, clientCodeChallenge, ...(inviteCode ? {inviteCodeHash: hashToken(inviteCode)} : {}), transport, signupConsent};
  await db.createFlowState({id: randomUUID(), kind: "oauth", provider, stateHash: hashToken(state), codeVerifier: verifier, nonce: JSON.stringify(meta), redirectTo: redirectTo ?? "", expiresAt: new Date(now + oauthFlowLifetimeMillis).toISOString(), createdAt: new Date(now).toISOString()});
  const callback = new URL(input.requestUrl).origin + "/auth/callback/" + provider;
  const u = new URL(c.authorizationUrl ?? PROVIDERS[provider].authorize);
  u.searchParams.set("response_type", "code");
  u.searchParams.set("client_id", c.clientId); u.searchParams.set("redirect_uri", callback); u.searchParams.set("state", state);
  u.searchParams.set("code_challenge", pkceChallenge(verifier)); u.searchParams.set("code_challenge_method", "S256"); u.searchParams.set("scope", PROVIDERS[provider].scope);
  if (provider === "google") u.searchParams.set("nonce", nonce);
  const cookieName = oauthCookieName(opts.projectId ?? "", input.requestUrl);
  return {redirectUrl: u.toString(), cookie: oauthCookie(cookieName, state, 600), state, cookieName};
}
export interface OAuthCallbackResult { readonly kind: "session" | "email_code_required" | "link"; readonly exchangeCode?: string; readonly exchangeBinding?: string; readonly redirectTo: string | null; readonly attempt?: string; readonly userId?: string; readonly email?: string; readonly linkCode?: string; readonly code?: string; readonly provider?: string; readonly subject?: string; }
export type OAuthProfile = {subject: string; email: string; emailVerified: boolean; profile: unknown};
/**
 * Whoever registered an unverified account may not own its address. Once the owner proves it,
 * nothing set up before that point may sign in: sessions, exchange codes and link codes end with
 * the session version, and the rest is removed here.
 */
async function claimUnverifiedAccount(store: RuntimeStore, user: AppAuthUsersRow, nowIso: string): Promise<AppAuthUsersRow> {
  await store.invalidatePasswordAndBumpSession(user.id, user.sessionVersion);
  await store.deleteIdentities(user.id);
  await store.denyApprovedDevices(user.id);
  await store.deleteMfaFactors(user.id);
  await store.markEmailVerified(user.id, nowIso);
  return {...user, emailVerifiedAt: nowIso, passwordHash: null, sessionVersion: user.sessionVersion + 1};
}
export async function completeOAuthWithStore(store: RuntimeStore, provider: OAuthProvider, profile: OAuthProfile, flow: OAuthFlowStateRow, now: number, opts: OAuthOptions, creating: (store: Store, user: {id: string; email: string; createdAt: string}, info?: {signupConsent?: SignupConsent}) => Promise<void>, extras?: {gating?: (store: Store, email: string) => Promise<void>; browserBinding?: string}): Promise<{out: OAuthCallbackResult; createdUser?: {id: string; email: string; createdAt: string}}> {
  const nowIso = new Date(now).toISOString();
  const existing = await store.getIdentity(provider, profile.subject);
  let user: AppAuthUsersRow | undefined; let createdUser: {id: string; email: string; createdAt: string} | undefined;
  const flowMeta: OAuthFlowMeta = JSON.parse(flow.nonce);
  if (existing) {
    user = await store.user(existing.userId) ?? undefined;
    if (!user || user.disabledAt !== null) throw new AuthError("invalid_credentials", 401);
    // A merge or an unlink may have removed this identity after it was read above.
    if (!await store.updateIdentity(provider, profile.subject, user.id, {email: profile.email, emailVerified: profile.emailVerified, profile: JSON.stringify(profile.profile ?? {}), lastSignInAt: nowIso, updatedAt: nowIso})) throw new AuthError("invalid_credentials", 401);
  } else if (!profile.emailVerified) {
    const attempt = randomUUID();
    // Carry the app PKCE challenge, transport, and invite binding into the email-code step so neither binding is lost.
    const pending = JSON.stringify({email: profile.email, subject: profile.subject, profile: profile.profile ?? {}, redirectTo: flow.redirectTo ?? "", failed: 0,
      ...(flowMeta.clientCodeChallenge ? {clientCodeChallenge: flowMeta.clientCodeChallenge} : {}),
      ...(flowMeta.inviteCodeHash ? {inviteCodeHash: flowMeta.inviteCodeHash} : {}),
      ...(flowMeta.transport ? {transport: flowMeta.transport} : {}),
      ...(flowMeta.signupConsent ? {signupConsent: flowMeta.signupConsent} : {})});
    await store.createFlowState({id: randomUUID(), kind: "oauth_email", provider, stateHash: hashToken(attempt), codeVerifier: "", nonce: pending, redirectTo: flow.redirectTo ?? "", expiresAt: new Date(now + oauthFlowLifetimeMillis).toISOString(), createdAt: nowIso});
    return {out: {kind: "email_code_required", redirectTo: flow.redirectTo || null, attempt, email: profile.email}};
  } else {
    const byEmail = await store.userByEmail(profile.email);
    const linking = opts.accountLinking ?? "automatic";
    if (byEmail && linking === "manual") throw new AuthError("account_linking_required", 409);
    if (byEmail) {
      const locked = await store.lockUser(byEmail.id, byEmail.sessionVersion);
      if (!locked) throw new AuthError("invalid_credentials", 401);
      user = locked.emailVerifiedAt === null ? await claimUnverifiedAccount(store, locked, nowIso) : locked;
      await store.createIdentityFull({provider, subject: profile.subject, userId: user.id, email: profile.email, emailVerified: true, profile: JSON.stringify(profile.profile ?? {}), lastSignInAt: nowIso, createdAt: nowIso, updatedAt: nowIso});
      for (const s of await store.signupsByEmail(profile.email)) await store.deleteSignup(s.id);
    } else {
      // New users pass the same registration gates as a password signup before any row is created.
      if (extras?.gating) await extras.gating(store, profile.email);
      let invite: Awaited<ReturnType<Store["inviteByCode"]>>;
      if (opts.signup === "invite-only") {
        const inviteHash = flowMeta.inviteCodeHash ?? "";
        if (!inviteHash) throw new AuthError("invite_required", 403);
        const candidate = await store.inviteByCode(inviteHash);
        if (!candidate || candidate.email !== profile.email || candidate.redeemedAt !== null || candidate.redeemedBy !== null || candidate.revokedAt !== null || Date.parse(candidate.expiresAt) <= now) throw new AuthError("invite_invalid", 403);
        invite = await store.lockInvite(candidate, profile.email, inviteHash, nowIso);
        if (!invite || Date.parse(invite.expiresAt) <= now) throw new AuthError("invite_invalid", 403);
      }
      const row = await store.createUser(profile.email, null);
      await store.markEmailVerified(row.id, nowIso);
      if (invite) await store.updateInvite(invite.id, {redeemedAt: nowIso, redeemedBy: row.id});
      await store.createIdentityFull({provider, subject: profile.subject, userId: row.id, email: profile.email, emailVerified: true, profile: JSON.stringify(profile.profile ?? {}), lastSignInAt: nowIso, createdAt: nowIso, updatedAt: nowIso});
      for (const s of await store.signupsByEmail(profile.email)) await store.deleteSignup(s.id);
      createdUser = {id: row.id, email: row.email, createdAt: row.createdAt};
      await creating(store, createdUser, flowMeta.signupConsent ? {signupConsent: flowMeta.signupConsent} : undefined);
      user = {...row, emailVerifiedAt: nowIso};
    }
  }
  if (!user) throw new AuthError("invalid_credentials", 401);
  const clientChallenge = flowMeta.clientCodeChallenge ?? "";
  if (flowMeta.transport === "native" && !clientChallenge) throw new AuthError("invalid_input", 400);
  const code = randomToken();
  // Native codes keep the persisted app PKCE challenge; a browser code delivered through a URL is bound to the cookie-carried secret instead.
  const boundVerifier = flowMeta.transport === "native" ? clientChallenge : extras?.browserBinding ? pkceChallenge(extras.browserBinding) : "";
  await store.createFlowState({id: randomUUID(), kind: "oauth_exchange", provider, stateHash: hashToken(code), codeVerifier: boundVerifier, nonce: JSON.stringify({userId: user.id, sessionVersion: user.sessionVersion}), redirectTo: flow.redirectTo ?? "", expiresAt: new Date(now + oauthExchangeLifetimeMillis).toISOString(), createdAt: nowIso});
  return {out: {kind: "session", exchangeCode: code, redirectTo: flow.redirectTo || null, userId: user.id, email: user.email, ...(boundVerifier && flowMeta.transport !== "native" ? {exchangeBinding: extras!.browserBinding} : {})}, createdUser};
}
/** The state is already consumed, so the browser can only continue at the address the flow started from. */
export class OAuthCallbackError extends AuthError {
  constructor(cause: AuthError, readonly redirectTo: string | null) {
    super(cause.code, cause.status);
  }
}
interface OAuthCallbackDeps {db: RuntimeStore; opts: OAuthOptions; port: DatabasePort; creating?: (port: DatabasePort, user: {id: string; email: string; createdAt: string}, info?: {signupConsent?: SignupConsent}) => Promise<void>; committed?: (user: {id: string; email: string; createdAt: string}) => Promise<void>; gating?: (store: Store, email: string) => Promise<void>; attempted?: (provider: OAuthProvider, subject: string) => Promise<void>; now?: () => number}
export async function handleOAuthCallback(deps: OAuthCallbackDeps, provider: OAuthProvider, input: {code: string; state: string; cookieState: string; requestUrl: string}): Promise<OAuthCallbackResult> {
  const now = deps.now?.() ?? Date.now();
  if (provider !== "github" && provider !== "google") throw new AuthError("unsupported_identity_provider", 400);
  if (!input.code || !input.state || !input.cookieState || !safeEqual(input.state, input.cookieState)) throw new AuthError("invalid_state", 400);
  // Consume the one-time state atomically before any upstream exchange, so a state holder cannot race the legitimate callback.
  const row = await deps.db.consumeFlowState("oauth", hashToken(input.state), new Date(now).toISOString());
  if (!row || row.provider !== provider) throw new AuthError("invalid_state", 400);
  try { return await completeCallback(deps, provider, input, row, now); }
  catch (error) { throw error instanceof AuthError ? new OAuthCallbackError(error, row.redirectTo || null) : error; }
}
async function completeCallback(deps: OAuthCallbackDeps, provider: OAuthProvider, input: {code: string; requestUrl: string}, row: OAuthFlowStateRow, now: number): Promise<OAuthCallbackResult> {
  const f = deps.opts.fetch ?? fetch; const nowIso = new Date(now).toISOString();
  const flowMeta: OAuthFlowMeta = JSON.parse(row.nonce);
  const expectedNonce = flowMeta.nonce; const clientCodeChallenge = flowMeta.clientCodeChallenge ?? "";
  if (flowMeta.transport === "native" && !clientCodeChallenge) throw new AuthError("invalid_input", 400);
  const c = cfg(deps.opts, provider);
  const callback = new URL(input.requestUrl).origin + "/auth/callback/" + provider;
  const body = new URLSearchParams({code: input.code, client_id: c.clientId, client_secret: c.clientSecret, redirect_uri: callback, grant_type: "authorization_code", code_verifier: row.codeVerifier});
  let profile: OAuthProfile;
  try {
    const tokenJson = await postForm(c.tokenUrl ?? PROVIDERS[provider].token, body, f);
    profile = provider === "google" ? await googleProfile(tokenJson, c, f, expectedNonce) : await githubProfile(tokenJson, c, f);
  } catch (error) {
    if (error instanceof AuthError) throw error;
    // The provider was unreachable or sent an unreadable answer, so the person goes back to the app to try again.
    try { console.error(JSON.stringify({cause: "oauth_provider_failed", provider})); } catch {}
    throw new AuthError("oauth_token_failed", 401);
  }
  await deps.attempted?.(provider, profile.subject);
  if (flowMeta.link) {
    const linkCode = randomToken();
    const pending = JSON.stringify({provider, subject: profile.subject, email: profile.email, emailVerified: profile.emailVerified, profile: profile.profile ?? {}, ...flowMeta.link});
    await deps.db.createFlowState({id: randomUUID(), kind: "oauth_link", provider, stateHash: hashToken(linkCode), codeVerifier: clientCodeChallenge, nonce: pending, redirectTo: row.redirectTo, expiresAt: new Date(now + 60_000).toISOString(), createdAt: nowIso});
    return {kind: "link", linkCode, redirectTo: row.redirectTo || null, provider, subject: profile.subject, email: profile.email} as OAuthCallbackResult;
  }
  let createdUser: {id: string; email: string; createdAt: string} | undefined; let out!: OAuthCallbackResult;
  // A browser exchange code leaves through the redirect URL, so it is bound to a cookie-carried secret.
  const browserBinding = flowMeta.transport !== "native" ? randomToken() : "";
  try {
    await deps.port.transaction(async (port: DatabasePort) => {
      const r = await completeOAuthWithStore(createStore(port), provider, profile, row, now, deps.opts, async (_store, user, info) => { if (deps.creating) await deps.creating(port, user, info); }, {gating: deps.gating, browserBinding: browserBinding || undefined});
      out = r.out; createdUser = r.createdUser;
    });
  } catch (error) {
    const code = (error as {code?: string} | null)?.code;
    if (code === "23505") throw new AuthError("identity_conflict", 409);
    throw error;
  }
  if (createdUser && deps.committed) await deps.committed(createdUser);
  return out;
}
export async function cancelOAuthFlow(db: RuntimeStore, provider: OAuthProvider, state: string, cookieState: string, now: number): Promise<{redirectTo: string | null} | null> {
  if (!state || !cookieState || !safeEqual(state, cookieState)) return null;
  const row = await db.consumeFlowState("oauth", hashToken(state), new Date(now).toISOString());
  if (!row || row.provider !== provider) return null;
  return {redirectTo: row.redirectTo || null};
}
export async function exchangeOAuthCode(deps: {db: RuntimeStore; port: DatabasePort; issue: (tx: Store, user: AppAuthUsersRow) => Promise<unknown>; now?: () => number}, code: string, codeVerifier?: string): Promise<any> {
  const now = deps.now?.() ?? Date.now();
  if (!/^[A-Za-z0-9_-]{43}$/.test(code ?? "")) throw new AuthError("invalid_code", 400);
  const peek = await deps.db.flowStateByHash(hashToken(code));
  if (!peek || peek.kind !== "oauth_exchange" || Date.parse(peek.expiresAt) <= now) throw new AuthError("invalid_code", 400);
  // A persisted challenge binds the exchange regardless of the caller-claimed transport.
  if (peek.codeVerifier) {
    if (!codeVerifier || !safeEqual(pkceChallenge(codeVerifier), peek.codeVerifier)) throw new AuthError("invalid_code", 400);
  }
  return deps.port.transaction(async (port: DatabasePort) => {
    const tx = createStore(port);
    const claimed = await tx.consumeFlowState("oauth_exchange", hashToken(code), new Date(now).toISOString());
    if (!claimed) throw new AuthError("invalid_code", 400);
    const grant = JSON.parse(claimed.nonce) as {userId: string; sessionVersion: number};
    const user = await tx.lockUser(grant.userId, grant.sessionVersion);
    if (!user) throw new AuthError("invalid_code", 400);
    return deps.issue(tx, user);
  });
}
