import { Auth, AuthError, type Tokens, type InviteSummary, type BrowserSession, type Accepted } from "./runtime.js";
import { oauthCookie, oauthCookieName, parseOAuthCookie, oauthBindingSetCookie, parseOAuthBindingCookie, OAuthCallbackError, type OAuthCallbackResult, type OAuthProvider } from "./oauth.js";

export const authOperations = ["auth.signup", "auth.signin", "auth.refresh", "auth.session", "auth.logout", "auth.identity",
  "auth.invite_issue", "auth.invite_list", "auth.invite_revoke",
  "auth.send_verification_email", "auth.verify_email", "auth.request_password_reset", "auth.reset_password",
  "auth.exchange_code", "auth.send_oauth_email_code", "auth.verify_oauth_email", "auth.list_identities", "auth.link_identity", "auth.unlink_identity",
  "auth.start_device_authorization", "auth.describe_device_authorization", "auth.approve_device_authorization", "auth.deny_device_authorization", "auth.poll_device_authorization"];

export function bearer(request: Request): string {
  const match = /^Bearer ([A-Za-z0-9_-]{43})$/i.exec(request.headers.get("authorization") ?? "");
  if (!match) throw new AuthError("invalid_token", 401);
  return match[1]!;
}

/** callerIp comes from the trusted host connection, never from client forwarding headers. */
export async function invokeAuth(auth: Auth, operation: string, input: unknown, request: Request,
  browser?: BrowserRequest & {headers: Headers}, callerIp?: string): Promise<unknown> {
  const removed = /^auth\.browser_(signup|signin|identity|session|logout)$/.exec(operation);
  if (removed) {
    const error = new AuthError("auth_operation_removed", 400);
    error.message = `${operation} was removed; use auth.${removed[1]}.`;
    throw error;
  }
  if (typeof input !== "object" || input === null || Array.isArray(input)) throw new AuthError("invalid_input", 400);
  const value = input as Record<string, unknown>;
  const text = (key: string): string => {
    if (typeof value[key] !== "string") throw new AuthError("invalid_input", 400);
    return value[key];
  };
  const inviteCode = (): string => Object.hasOwn(value, "invite_code") ? text("invite_code") : "";
  const managementToken = (): string => {
    if (browser) return browser.credential;
    if (!request.headers.has("authorization")) throw new AuthError("unauthenticated", 401);
    return bearer(request);
  };
  switch (operation) {
    case "auth.exchange_code": {
      const code = text("code");
      const verifier = Object.hasOwn(value, "code_verifier") ? text("code_verifier") : undefined;
      if (browser) {
        const {projectId} = auth.oauthRouteInfo();
        const bound = parseOAuthBindingCookie(request.headers.get("cookie"), projectId, request.url) || verifier;
        const r = await auth.exchangeOAuthCode(code, "browser", browser.credential, bound);
        browser.headers.set("set-cookie", browserCookie(browser.cookieName, (r as BrowserSession).credential, (r as BrowserSession).cookieMaxAge));
        browser.headers.append("set-cookie", oauthBindingSetCookie(projectId, request.url, "", 0));
        return browserInfo(r as BrowserSession);
      }
      return tokens(await auth.exchangeOAuthCode(code, "native", "", verifier) as unknown as Tokens);
    }
    case "auth.send_oauth_email_code": return auth.sendOAuthEmailCode(text("attempt"), callerIp);
    case "auth.verify_oauth_email": {
      const attempt = text("attempt"); const code = text("code");
      const verifier = Object.hasOwn(value, "code_verifier") ? text("code_verifier") : undefined;
      if (browser) { const r = await auth.verifyOAuthEmail(attempt, code, "browser", browser.credential, verifier); browser.headers.set("set-cookie", browserCookie(browser.cookieName, (r as BrowserSession).credential, (r as BrowserSession).cookieMaxAge)); return browserInfo(r as BrowserSession); }
      return tokens(await auth.verifyOAuthEmail(attempt, code, "native", "", verifier) as unknown as Tokens);
    }
    case "auth.list_identities": { const t = browser ? browser.credential : bearer(request); return auth.listIdentities(t, browser ? "browser" : "native"); }
    case "auth.link_identity": { const t = browser ? browser.credential : bearer(request); const input = {code: text("code"), ...(Object.hasOwn(value, "code_verifier") ? {code_verifier: text("code_verifier")} : {})}; return auth.linkIdentity(t, input, browser ? "browser" : "native"); }
    case "auth.unlink_identity": { const t = browser ? browser.credential : bearer(request); return auth.unlinkIdentity(t, text("provider"), text("subject"), browser ? "browser" : "native"); }
    case "auth.mfa_enroll": return auth.enrollMfa(managementToken(), browser ? "browser" : "native");
    case "auth.mfa_verify": return auth.verifyMfa(managementToken(), browser ? "browser" : "native",
      text("method"), text("code"), Object.hasOwn(value, "factor_id") ? text("factor_id") : undefined);
    case "auth.start_device_authorization": {
      const started = await auth.startDeviceAuthorization({deviceName: value.device_name}, callerIp);
      return {device_code: started.deviceCode, user_code: started.userCode,
        verification_uri: started.verificationUri, expires_at: started.expiresAt};
    }
    case "auth.describe_device_authorization": {
      // Resolve the signed-in account whenever credentials are present (or whenever no caller IP
      // exists to count guesses) so describe binds the approval token to the shown subject.
      const hasCredential = browser ? Boolean(browser.credential) : request.headers.has("authorization");
      const user = hasCredential || !callerIp ? await authenticatedUser(auth, browser, request) : undefined;
      const details = await auth.describeDeviceAuthorization(text("user_code"), callerIp, user);
      return {
        device_name: details.deviceName,
        created_at: details.createdAt,
        expires_at: details.expiresAt,
        user_id: details.userId,
        approval_token: details.approvalToken,
      };
    }
    case "auth.approve_device_authorization": {
      const user = await authenticatedUser(auth, browser, request);
      const result = await auth.approveDeviceAuthorization(user, text("user_code"), text("approval_token"), callerIp);
      return {status: result.status, expires_at: result.expiresAt};
    }
    case "auth.deny_device_authorization": {
      const user = await authenticatedUser(auth, browser, request);
      const result = await auth.denyDeviceAuthorization(user, text("user_code"), text("approval_token"), callerIp);
      return {status: result.status};
    }
    case "auth.poll_device_authorization": return tokens(await auth.pollDeviceAuthorization(text("device_code"), callerIp));
    case "auth.send_verification_email": return auth.sendVerificationEmail(
      Object.hasOwn(value, "attempt") ? {attempt: !Object.hasOwn(value, "email") ? text("attempt") : ""} : text("email"), callerIp);
    case "auth.request_password_reset": return auth.requestPasswordReset(text("email"), callerIp);
    case "auth.verify_email": {
      const target = Object.hasOwn(value, "attempt")
        ? {attempt: typeof value.attempt === "string" && !Object.hasOwn(value, "email") ? value.attempt : ""}
        : typeof value.email === "string" ? value.email : "";
      const code = typeof value.code === "string" ? value.code : "";
      if (!browser) {
        return tokens(await auth.verifyEmail(target, code));
      }
      const result = await auth.verifyEmail(target, code, "browser", browser.credential);
      browser.headers.set("set-cookie", browserCookie(browser.cookieName, result.credential, result.cookieMaxAge));
      return browserInfo(result);
    }
    case "auth.reset_password": return auth.resetPassword(typeof value.token === "string" ? value.token : "", text("password"));
  }
  if (browser && !operation.startsWith("auth.invite_")) {
    let result: BrowserSession | Accepted;
    switch (operation) {
      case "auth.signup": result = await auth.signup(text("email"), text("password"), inviteCode(), "browser", browser.credential, callerIp); break;
      case "auth.signin": result = await auth.signin(text("email"), text("password"), "browser", browser.credential, callerIp); break;
      case "auth.identity": result = await auth.signinIdentity(text("provider"), value.credential, inviteCode(), "browser", browser.credential); break;
      case "auth.session": return browserInfo(await auth.session(browser.credential, "browser"));
      case "auth.logout":
        await auth.logout(browser.credential, "browser");
        browser.headers.set("set-cookie", browserCookie(browser.cookieName, "", 0));
        return {status: "ok"};
      case "auth.refresh": throw new AuthError("invalid_input", 400);
      default: throw new AuthError("not_found", 404);
    }
    if ("accepted" in result) return result;
    browser.headers.set("set-cookie", browserCookie(browser.cookieName, result.credential, result.cookieMaxAge));
    return browserInfo(result);
  }
  switch (operation) {
    case "auth.signup": {
      const result = await auth.signup(text("email"), text("password"), inviteCode(), "native", "", callerIp);
      return "accepted" in result ? result : tokens(result);
    }
    case "auth.signin": return tokens(await auth.signin(text("email"), text("password"), "native", "", callerIp));
    case "auth.refresh": return tokens(await auth.refresh(text("refresh_token")));
    case "auth.session": {
      const user = await auth.session(bearer(request));
      return browserInfo(user);
    }
    case "auth.logout": await auth.logout(bearer(request)); return {status: "ok"};
    case "auth.identity": return tokens(await auth.signinIdentity(text("provider"), value.credential, inviteCode()));
    case "auth.invite_issue": {
      const id = text("id"), email = text("email");
      const result = await auth.inviteIssue(managementToken(), id, email, browser ? "browser" : "native");
      return {...summary(result), code: result.code};
    }
    case "auth.invite_list": {
      const cursor = text("cursor");
      const result = await auth.inviteList(managementToken(), cursor, browser ? "browser" : "native");
      return {items: result.items.map(summary), next_cursor: result.nextCursor};
    }
    case "auth.invite_revoke": {
      const id = text("id");
      return auth.inviteRevoke(managementToken(), id, browser ? "browser" : "native");
    }
    default: throw new AuthError("not_found", 404);
  }
}

function summary(value: InviteSummary) {
  return {id: value.id, email: value.email, status: value.status,
    created_at: value.createdAt, expires_at: value.expiresAt};
}

/** Handles GET /auth/signin/<provider> and GET /auth/callback/<provider>. */
export async function handleOAuthRoute(auth: Auth, request: Request, callerIp?: string): Promise<Response> {
  if (request.method !== "GET") throw new AuthError("invalid_input", 400);
  const url = new URL(request.url);
  const start = /^\/auth\/signin\/(github|google)$/.exec(url.pathname);
  const cb = /^\/auth\/callback\/(github|google)$/.exec(url.pathname);
  const authOptions = auth.oauthRouteInfo();
  const projectId = authOptions.projectId;
  const headers = new Headers({"cache-control": "no-store", "referrer-policy": "no-referrer"});
  if (start) {
    const provider = start[1] as OAuthProvider;
    const redirectTo = url.searchParams.get("redirect_to") ?? undefined;
    const intent = url.searchParams.get("intent") === "link" ? "link" : undefined;
    const codeChallenge = url.searchParams.get("code_challenge") ?? undefined;
    const inviteCode = url.searchParams.get("invite_code") ?? undefined;
    const termsVersion = url.searchParams.get("terms_version") ?? undefined;
    const privacyVersion = url.searchParams.get("privacy_version") ?? undefined;
    const signupConsent = termsVersion && privacyVersion ? {termsVersion, privacyVersion} : undefined;
    // A code_challenge marks a native app flow; without one the top-level browser redirect is the browser flow.
    const transport = codeChallenge ? ("native" as const) : ("browser" as const);
    const linkSessionId = intent === "link" ? (await linkSession(auth, request, projectId)).sessionId : undefined;
    const started = await auth.startOAuth(provider, {redirectTo, requestUrl: request.url, intent, codeChallenge, inviteCode, transport, linkSessionId, ...(signupConsent ? {signupConsent} : {})}, callerIp);
    headers.set("location", started.redirectUrl);
    headers.set("set-cookie", started.cookie);
    return new Response(null, {status: 302, headers});
  }
  if (cb) {
    const provider = cb[1] as OAuthProvider;
    const code = url.searchParams.get("code") ?? "", state = url.searchParams.get("state") ?? "";
    const cookieState = parseOAuthCookie(request.headers.get("cookie"), projectId, request.url);
    // Every outcome after the state is consumed returns to the app; the query is added without touching a fragment.
    const returnToApp = (redirectTo: string | null, query: Record<string, string>) => {
      const origin = authOptions.origins[0];
      if (!redirectTo && !(origin && URL.canParse(origin))) throw new AuthError("origin_denied", 403);
      const target = new URL(redirectTo ?? new URL(origin!).origin + "/");
      for (const [name, value] of Object.entries(query)) target.searchParams.set(name, value);
      headers.append("set-cookie", oauthCookie(oauthCookieName(projectId, request.url), "", 0));
      headers.set("location", target.toString());
      return new Response(null, {status: 302, headers});
    };
    if (!code && url.searchParams.has("error")) {
      const {cancelled} = await auth.cancelOAuthFlow(provider, state, cookieState);
      if (!cancelled) throw new AuthError("invalid_state", 400);
      return returnToApp(cancelled.redirectTo, {oauth_error: "cancelled"});
    }
    let result: OAuthCallbackResult;
    try { result = await auth.handleOAuthCallback(provider, {code, state, cookieState, requestUrl: request.url}, callerIp); }
    catch (error) {
      if (!(error instanceof OAuthCallbackError)) throw error;
      return returnToApp(error.redirectTo, {oauth_error: error.code});
    }
    if (result.kind === "email_code_required") return returnToApp(result.redirectTo, {oauth_attempt: result.attempt ?? "", oauth_email: result.email ?? ""});
    if (result.kind === "link") return returnToApp(result.redirectTo, {link_code: result.linkCode ?? "", intent: "link"});
    if (result.exchangeBinding) headers.append("set-cookie", oauthBindingSetCookie(projectId, request.url, result.exchangeBinding));
    return returnToApp(result.redirectTo, {code: result.exchangeCode ?? ""});
  }
  throw new AuthError("not_found", 404);
}

function tokens(value: Tokens) {
  return {access_token: value.accessToken, refresh_token: value.refreshToken,
    expires_at: value.expiresAt, refresh_expires_at: value.refreshExpiresAt,
    user_id: value.userId, session_id: value.sessionId, email_verified: value.emailVerified};
}

async function authenticatedUser(auth: Auth, browser: BrowserRequest | undefined, request: Request) {
  if (browser) return auth.session(browser.credential, "browser");
  if (!request.headers.has("authorization")) throw new AuthError("unauthenticated", 401);
  return auth.session(bearer(request));
}

/** A link start binds to the signed-in account: a bearer token or the browser session cookie. */
async function linkSession(auth: Auth, request: Request, projectId: string) {
  if (request.headers.has("authorization")) return auth.session(bearer(request));
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(projectId)) {
    const name = `__Host-chik_session_${projectId.toLowerCase()}`;
    const match = (request.headers.get("cookie") ?? "").split(";").map(item => item.trim())
      .find(item => item.split("=", 1)[0] === name);
    const credential = match?.slice(name.length + 1) ?? "";
    if (credential) return auth.session(credential, "browser");
  }
  throw new AuthError("unauthenticated", 401);
}

export interface BrowserRequest {
  readonly credential: string;
  readonly cookieName: string;
}

/** Validates browser transport before any database or application effects. */
export function browserRequest(request: Request, projectId: string, origins: ReadonlySet<string>):
  (BrowserRequest & {readonly hasCredential: boolean}) | undefined {
  const cookies = (request.headers.get("cookie") ?? "").split(";").map(item => item.trim());
  const marker = request.headers.get("x-chik-browser");
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(projectId)) {
    if (marker === null && !cookies.some(item => /^__Host-chik_session_/.test(item.split("=", 1)[0]!))) return undefined;
    throw new AuthError("service_unavailable", 503);
  }
  const cookieName = `__Host-chik_session_${projectId.toLowerCase()}`;
  const matches = cookies.filter(item => item.split("=", 1)[0] === cookieName);
  if (marker === null && matches.length === 0) return undefined;
  if (request.headers.has("authorization") || matches.length > 1) throw new AuthError("invalid_input", 400);
  if (marker !== "1" || !origins.has(request.headers.get("origin") ?? "") ||
      request.headers.get("sec-fetch-site") === "cross-site") throw new AuthError("origin_denied", 403);
  if (request.method !== "POST" || request.headers.get("content-type")?.split(";", 1)[0] !== "application/json") {
    throw new AuthError("invalid_input", 400);
  }
  return {cookieName, hasCredential: matches.length > 0, credential: matches[0]?.slice(cookieName.length + 1) ?? ""};
}

export function browserCookie(name: string, value: string, maxAge: number): string {
  return `${name}=${value}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=${maxAge}`;
}

function browserInfo(value: {id: string; email: string; sessionId: string; expiresAt: string; emailVerified: boolean}) {
  return {id: value.id, email: value.email, session_id: value.sessionId, expires_at: value.expiresAt, email_verified: value.emailVerified};
}
