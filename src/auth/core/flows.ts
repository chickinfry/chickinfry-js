import { Buffer } from "node:buffer";
import { hashPassword, verifyPassword, randomToken, hashToken, randomCode, hashCode, verifyCode, randomCodeFrom, deviceApprovalToken, verifyDeviceApprovalToken } from "./crypto.js";
import { sessionPolicy, sessionExpiry, sessionState, cookieMaxAge, accessLifetimeMillis, normalizeEmail, validatePassword, nextRateLimit,
  emailPolicy, signupPolicy, emailSigninAllowed, mailRateKeys, actionTokenExpiry, devicePolicy, normalizeUserCode, deviceName, pastedValue, deviceVerificationUri, validateDeviceApprovalToken, type SessionPolicy } from "./rules.js";
import { AuthError } from "./errors.js";
import type { Store, AppAuthUsersRow, AppAuthInvitesRow, AppAuthSessionsRow, AppAuthRefreshTokensRow, AppAuthRateLimitsRow, AppAuthSignupRequestsRow,
  AppAuthDeviceRequestsRow, SessionFacts, SessionKey, SessionUser } from "./store.js";
import type { Tokens, BrowserSession, IdentityProvider, AuthUser, AuthOptions, SessionTransport, InviteSummary, AuthActor, ActionTokenKind,
  SignupRateLimitOptions, AbuseLimitOptions, DeviceAuthorization, DeviceApproval, DeviceDetails, PendingAuthMail } from "./types.js";

const day = 24 * 60 * 60_000;

function signupMail({id, email, codeHash, codeExpiresAt, expiresAt, updatedAt}: AppAuthSignupRequestsRow, token: string): PendingAuthMail {
  return {kind: "email_verification", to: email, token, signup: true, issuance: {
    id: `${id}:${updatedAt}`,
    expiresAt: Date.parse(codeExpiresAt) < Date.parse(expiresAt) ? codeExpiresAt : expiresAt,
    signupAttemptId: id,
    async isCurrent(db, now) {
      if (await db.userByEmail(email)) return false;
      const current = await db.signup(id);
      return current?.codeHash === codeHash && current.updatedAt === updatedAt && current.codeExpiresAt === codeExpiresAt &&
        Date.parse(current.expiresAt) > now && current.attempts < emailPolicy.codeMaximumAttempts;
    },
  }};
}

/** The access credential ends at its own expiry or with its family, whichever is first. */
function accessExpiry(session: AppAuthSessionsRow, family: ReturnType<typeof sessionState>, now: number): string | undefined {
  const expiresAt = Date.parse(session.expiresAt);
  if (!Number.isFinite(expiresAt) || expiresAt <= now) return undefined;
  return family.expiresAt < expiresAt ? new Date(family.expiresAt).toISOString() : session.expiresAt;
}

function authenticatedSession(session: AppAuthSessionsRow, user: SessionUser, expiresAt: string) {
  return {id: user.id, email: user.email, sessionId: session.id, authenticatedAt: session.authenticatedAt, expiresAt, emailVerified: user.emailVerifiedAt !== null};
}

export class Flows {
  private readonly providers = new Map<string, IdentityProvider>();
  readonly policy: Required<SessionPolicy>;
  private readonly passwordMinLength: number | undefined;

  constructor(private readonly db: Store, providers: readonly IdentityProvider[], private readonly now: () => number,
    private readonly options: AuthOptions, private readonly signupRateLimit: Required<SignupRateLimitOptions>,
    private readonly abuseLimits: Required<AbuseLimitOptions>) {
    if (options.signup !== undefined && options.signup !== "open" && options.signup !== "invite-only") {
      throw new Error("Invalid signup policy.");
    }
    this.policy = sessionPolicy(options.session);
    const minimum = options.passwordMinLength;
    if (minimum !== undefined && (!Number.isInteger(minimum) || minimum < 8 || minimum > 64)) {
      throw new Error("auth.email.password_min_length must be an integer between 8 and 64.");
    }
    this.passwordMinLength = minimum;
    for (const provider of providers) {
      if (!/^[a-z][a-z0-9_-]{0,62}$/.test(provider.id) || provider.id === "password" || this.providers.has(provider.id)) {
        throw new Error("Invalid or duplicate identity provider.");
      }
      this.providers.set(provider.id, provider);
    }
  }

  hasProvider(id: string): boolean { return this.providers.has(id); }

  async prepareSignup(email: string, password: string, inviteCode: string) {
    email = normalizeEmail(email);
    validatePassword(password, this.passwordMinLength);
    if (typeof inviteCode !== "string") throw new AuthError("invalid_input", 400);
    await this.rateLimitSignup(email);
    const invite = this.options.signup === "invite-only" ? await this.checkInvite(this.db, email, inviteCode) : undefined;
    const passwordHash = await hashPassword(password);
    return {email, passwordHash, inviteId: invite?.id ?? null};
  }

  async commitSignup(tx: Store, input: {email: string; passwordHash: string}, inviteCode: string,
    transport: SessionTransport, previousCredential: string, creating: (user: AuthUser) => Promise<void>) {
    const {email, passwordHash} = input;
    const invite = await this.lockInvite(tx, email, inviteCode);
    const user = await tx.createUser(email, passwordHash);
    if (invite) await tx.updateInvite(invite.id, {redeemedAt: this.timestamp(), redeemedBy: user.id});
    const authenticatedAt = this.timestamp();
    await creating(publicUser(user));
    return this.issue(tx, user, transport, authenticatedAt, previousCredential);
  }

  async prepareSignin(email: string, password: string, callerIp?: string) {
    email = normalizeEmail(email);
    // Equivalent Better Auth inputs can be shorter before normalization.
    validatePassword(password, 1);
    await this.rateLimit("signin", email);
    const user = await this.db.userByEmail(email);
    const matched = await verifyPassword(password, user?.passwordHash ?? null);
    if (!matched || !user || user.disabledAt !== null) throw new AuthError("invalid_credentials", 401);
    const authenticatedAt = this.timestamp();
    const unverified = this.options.email?.verification === "required" && !emailSigninAllowed(user.emailVerifiedAt);
    const previous = unverified ? await this.db.liveActionToken(user.id, "email_verification", this.timestamp()) : undefined;
    const mailAllowed = unverified && (!previous || this.now() - Date.parse(previous.createdAt) >= emailPolicy.codeResendMillis) &&
      await this.allowMail(user.email, callerIp);
    return {user, mailAllowed, authenticatedAt};
  }

  async commitSignin(tx: Store, prepared: Awaited<ReturnType<Flows["prepareSignin"]>>, transport: SessionTransport, previousCredential: string) {
    const user = await tx.lockUser(prepared.user.id, prepared.user.sessionVersion);
    if (!user) throw new AuthError("invalid_credentials", 401);
    if (this.options.email?.verification === "required" && !emailSigninAllowed(user.emailVerifiedAt)) {
      const previous = await tx.liveActionToken(user.id, "email_verification", this.timestamp());
      const mail = prepared.mailAllowed && (!previous || this.now() - Date.parse(previous.createdAt) >= emailPolicy.codeResendMillis)
        ? await this.issueActionToken(tx, user.id, user.email, "email_verification") : undefined;
      return {mail};
    }
    return {tokens: await this.issue(tx, user, transport, prepared.authenticatedAt, previousCredential)};
  }

  async commitEmailSignup(tx: Store, input: Awaited<ReturnType<Flows["prepareSignup"]>> & {attempt: string}) {
    await this.lockSignupEmail(tx, input.email);
    if (await tx.userByEmail(input.email)) {
      return {kind: "account_exists" as const, to: input.email, token: ""};
    }
    const previous = await tx.signupsByEmail(input.email);
    const active = [];
    for (const row of previous) {
      if (Date.parse(row.expiresAt) <= this.now()) await tx.deleteSignup(row.id);
      else active.push(row);
    }
    if (active.length >= this.abuseLimits.pendingSignupMax) return undefined;
    const token = await this.newCode(tx, input.email, ...active.map(row => row.codeHash)), at = this.timestamp();
    const row = {id: input.attempt, email: input.email, passwordHash: input.passwordHash, codeHash: hashCode(input.email, token),
      codeExpiresAt: actionTokenExpiry("email_verification", this.now()), inviteId: input.inviteId,
      expiresAt: new Date(this.now() + signupPolicy.requestLifetimeMillis).toISOString(),
      attempts: 0, createdAt: at, updatedAt: at};
    await tx.saveSignup(row);
    return signupMail(row, token);
  }

  private async lockSignupEmail(tx: Store, email: string) {
    await tx.lockSignupEmail(hashToken(email), new Date(this.now() + signupPolicy.requestLifetimeMillis).toISOString());
  }

  async commitSignupVerification(tx: Store, candidate: AppAuthSignupRequestsRow, code: string,
    transport: SessionTransport, previousCredential: string, creating: (user: AuthUser) => Promise<void>) {
    await this.lockSignupEmail(tx, candidate.email);
    const row = await tx.lockSignup(candidate, this.timestamp());
    if (!row || Date.parse(row.expiresAt) <= this.now() || Date.parse(row.codeExpiresAt) <= this.now() ||
        row.attempts >= emailPolicy.codeMaximumAttempts) return undefined;
    if (!verifyCode(row.email, code, row.codeHash)) {
      await tx.failSignupCode(row);
      return undefined;
    }
    if (await tx.userByEmail(row.email)) return undefined;
    let invite;
    if (row.inviteId !== null) {
      const candidate = await tx.invite(row.inviteId);
      if (!candidate) throw new AuthError("invite_invalid", 403);
      invite = await tx.lockInvite(candidate, row.email, candidate.codeHash, this.timestamp());
      if (!invite || Date.parse(invite.expiresAt) <= this.now()) throw new AuthError("invite_invalid", 403);
    } else if (this.options.signup === "invite-only") throw new AuthError("invite_required", 403);
    if (Date.parse(row.codeExpiresAt) <= this.now() || Date.parse(row.expiresAt) <= this.now()) return undefined;
    const created = await tx.createUser(row.email, row.passwordHash);
    const verifiedAt = this.timestamp();
    await tx.markEmailVerified(created.id, verifiedAt);
    if (invite) await tx.updateInvite(invite.id, {redeemedAt: verifiedAt, redeemedBy: created.id});
    await creating(publicUser(created));
    const result = await this.issue(tx, {...created, emailVerifiedAt: verifiedAt}, transport, verifiedAt, previousCredential);
    for (const attempt of await tx.signupsByEmail(row.email)) await tx.deleteSignup(attempt.id);
    return result;
  }

  async prepareMail(email: string, kind: ActionTokenKind, callerIp?: string, attempt?: string) {
    email = normalizeEmail(email);
    if (kind === "email_verification") {
      const signup = attempt === undefined ? undefined : await this.db.signup(attempt);
      const user = attempt === undefined ? await this.db.userByEmail(email) : undefined;
      const previous = user ? await this.db.liveActionToken(user.id, kind, this.timestamp()) : undefined;
      if ((attempt !== undefined && (!signup || Date.parse(signup.expiresAt) <= this.now())) ||
          !signup && (!previous || previous.attempts >= emailPolicy.codeMaximumAttempts)) return {email, attempt, allowed: false};
      if (this.now() - Date.parse(signup?.updatedAt ?? previous?.createdAt ?? "") < emailPolicy.codeResendMillis) {
        return {email, attempt, allowed: false};
      }
    }
    return {email, attempt, allowed: await this.allowMail(email, callerIp)};
  }

  async commitMail(tx: Store, input: Awaited<ReturnType<Flows["prepareMail"]>>, kind: ActionTokenKind) {
    if (!input.allowed) return undefined;
    if (input.attempt !== undefined) {
      await this.lockSignupEmail(tx, input.email);
      const signup = await tx.signup(input.attempt);
      if (!signup || signup.email !== input.email) return undefined;
      const previous = await tx.signupsByEmail(input.email);
      const token = await this.newCode(tx, input.email, ...previous.map(row => row.codeHash));
      const row = await tx.renewSignup(signup, hashCode(input.email, token), actionTokenExpiry(kind, this.now()), this.timestamp());
      return row ? signupMail(row, token) : undefined;
    }
    const candidate = await tx.userByEmail(input.email);
    if (!candidate) return undefined;
    const user = await tx.lockUser(candidate.id, candidate.sessionVersion);
    if (!user) return undefined;
    if (kind === "email_verification") {
      if (user.emailVerifiedAt !== null) return undefined;
      const previous = await tx.liveActionToken(user.id, kind, this.timestamp());
      if (!previous || previous.attempts >= emailPolicy.codeMaximumAttempts ||
          this.now() - Date.parse(previous.createdAt) < emailPolicy.codeResendMillis) return undefined;
    }
    return this.issueActionToken(tx, user.id, user.email, kind);
  }

  async prepareAction(token: string, kind: ActionTokenKind) {
    const pasted = pastedValue(token);
    if (!/^[A-Za-z0-9_-]{43}$/.test(pasted)) throw invalidActionToken();
    const row = await this.db.actionByToken(hashToken(pasted), kind);
    if (!row) throw invalidActionToken();
    return row;
  }

  async preparePasswordReset(token: string, password: string) {
    validatePassword(password, this.passwordMinLength);
    const row = await this.prepareAction(token, "password_reset");
    return {row, passwordHash: await hashPassword(password)};
  }

  async commitVerifyEmail(tx: Store, email: string, code: string, transport: SessionTransport, previousCredential: string) {
    const candidate = await tx.userByEmail(email);
    if (!candidate) return undefined;
    const user = await tx.lockUser(candidate.id, candidate.sessionVersion);
    if (!user || user.emailVerifiedAt !== null) return undefined;
    const row = await tx.liveActionToken(user.id, "email_verification", this.timestamp());
    if (!row || Date.parse(row.expiresAt) <= this.now() || row.attempts >= emailPolicy.codeMaximumAttempts) return undefined;
    if (!verifyCode(email, code, row.tokenHash)) {
      await tx.failActionCode(row);
      return undefined;
    }
    if (!await tx.consumeActionToken(row.id, "email_verification", this.timestamp())) return undefined;
    const verifiedAt = this.timestamp();
    await this.proveAddress(tx, user, verifiedAt);
    return this.issue(tx, {...user, emailVerifiedAt: verifiedAt}, transport, verifiedAt, previousCredential);
  }

  async commitPasswordReset(tx: Store, input: Awaited<ReturnType<Flows["preparePasswordReset"]>>) {
    await this.consumeActionToken(tx, input.row, "password_reset");
    const user = await tx.user(input.row.userId);
    await this.revokeSessions(tx, input.row.userId, input.passwordHash);
    if (user?.emailVerifiedAt === null) await this.proveAddress(tx, user, this.timestamp());
  }

  async commitSessionRevocation(tx: Store, userId: string): Promise<void> {
    if (!await this.revokeSessions(tx, userId)) throw new AuthError("not_found", 404);
  }

  /**
   * The account is written first. A device approval or issuance that already holds it finishes before the
   * approvals are cancelled, and one that comes later is refused by the new version.
   */
  private async revokeSessions(tx: Store, userId: string, passwordHash?: string): Promise<boolean> {
    const raised = await tx.raiseSessionVersion(userId, passwordHash);
    await tx.denyApprovedDevices(userId);
    return raised;
  }

  /** Whoever chose the password had not proved the address until now, so sign-in they linked must not outlive the proof. */
  private async proveAddress(tx: Store, user: AppAuthUsersRow, at: string) {
    if (user.passwordHash !== null) await tx.deleteIdentities(user.id);
    await tx.markEmailVerified(user.id, at);
  }

  private async consumeActionToken(tx: Store, row: Awaited<ReturnType<Flows["prepareAction"]>>, kind: ActionTokenKind) {
    const user = await tx.user(row.userId);
    if (!user || !await tx.lockUser(user.id, user.sessionVersion)) throw invalidActionToken();
    const consumed = await tx.consumeActionToken(row.id, kind, this.timestamp());
    if (!consumed || Date.parse(consumed.expiresAt) <= this.now()) throw invalidActionToken();
  }

  private async issueActionToken(tx: Store, userId: string, to: string, kind: ActionTokenKind): Promise<PendingAuthMail> {
    const token = kind === "email_verification" ? await this.newCode(tx, to) : randomToken();
    const now = this.now();
    const createdAt = new Date(now).toISOString();
    await tx.invalidateActionTokens(userId, kind, createdAt);
    const {id, expiresAt} = await tx.createActionToken({userId, kind, tokenHash: kind === "email_verification" ? hashCode(to, token) : hashToken(token),
      expiresAt: actionTokenExpiry(kind, now), createdAt});
    return {kind, to, token, issuance: {id, expiresAt, async isCurrent(db, now) {
      const user = await db.user(userId);
      if (user?.disabledAt !== null || (kind === "email_verification" && user.emailVerifiedAt !== null)) return false;
      const current = await db.liveActionToken(userId, kind, new Date(now).toISOString());
      return current?.id === id && current.expiresAt === expiresAt &&
        (kind !== "email_verification" || current.attempts < emailPolicy.codeMaximumAttempts);
    }}};
  }

  private async newCode(tx: Store, email: string, ...previousHashes: string[]): Promise<string> {
    let code: string;
    do { code = randomCode(); }
    while (previousHashes.includes(hashCode(email, code)) || await tx.actionByToken(hashCode(email, code), "email_verification"));
    return code;
  }

  async allowMail(email: string, callerIp?: string, db = this.db): Promise<boolean> {
    const keys = mailRateKeys(email, callerIp);
    const {mailIpMax, mailAddressMax, mailWindowSeconds} = this.abuseLimits;
    try {
      if (keys.ip) await this.rateLimit("auth_mail_ip", keys.ip, mailIpMax, mailWindowSeconds * 1_000, db);
      await this.rateLimit("auth_mail_address", keys.address, mailAddressMax, mailWindowSeconds * 1_000, db);
      return true;
    } catch (error) {
      if (error instanceof AuthError && error.code === "rate_limited") return false;
      throw error;
    }
  }

  async prepareIdentity(providerID: string, credential: unknown, inviteCode: string) {
    if (typeof inviteCode !== "string") throw new AuthError("invalid_input", 400);
    const provider = this.providers.get(providerID);
    if (!provider) throw new AuthError("unsupported_identity_provider", 400);
    await this.rateLimit("identity_attempt", providerID, 100, 60_000);
    let identity: Awaited<ReturnType<IdentityProvider["verify"]>>;
    try { identity = await provider.verify(credential); }
    catch { throw new AuthError("invalid_credentials", 401); }
    const email = normalizeEmail(identity.verifiedEmail);
    if (typeof identity.subject !== "string" || identity.subject.length === 0 || identity.subject.length > 2048) {
      throw new AuthError("invalid_credentials", 401);
    }
    await this.rateLimitIdentity(providerID, identity.subject);
    if (this.options.signup === "invite-only" &&
        !await this.db.identity(providerID, identity.subject)) {
      await this.rateLimitSignup(email);
      await this.checkInvite(this.db, email, inviteCode);
    }
    const verifiedAt = typeof identity.authenticatedAt === "string" ? Date.parse(identity.authenticatedAt) : NaN;
    const normalized = Number.isFinite(verifiedAt) && verifiedAt <= this.now() ? new Date(verifiedAt).toISOString() : null;
    const authenticatedAt = normalized === identity.authenticatedAt ? normalized : null;
    return {providerID, identity, email, authenticatedAt};
  }

  async commitIdentity(tx: Store, input: Awaited<ReturnType<Flows["prepareIdentity"]>>, inviteCode: string,
    transport: SessionTransport, previousCredential: string, creating: (user: AuthUser) => Promise<void>) {
    const {providerID, identity, email, authenticatedAt} = input;
    const stored = await tx.identity(providerID, identity.subject);
    const invite = stored ? undefined : await this.lockInvite(tx, email, inviteCode);
    const user = stored
      ? await tx.user(stored.userId)
      : await tx.createUser(email, null);
    if (!user || user.disabledAt !== null) throw new AuthError("invalid_credentials", 401);
    // Reading the identity again after the account catches a merge that removed it and raised the session version.
    if (stored && (await tx.identity(providerID, identity.subject))?.userId !== user.id) throw new AuthError("invalid_credentials", 401);
    if (!stored) {
      if (invite) await tx.updateInvite(invite.id, {redeemedAt: this.timestamp(), redeemedBy: user.id});
      await tx.createIdentity(providerID, identity.subject, user.id);
      await creating(publicUser(user));
    }
    return this.issue(tx, user, transport, authenticatedAt, previousCredential);
  }

  async rateLimitStart(action: "device_start" | "oauth_start", callerIp?: string): Promise<void> {
    // Everyone in one office signs in from the same address, so only device starts use the per-caller budget.
    await this.rateLimit(action, callerIp ? "ip:" + callerIp : "shared",
      callerIp && action === "device_start" ? devicePolicy.startMaximum : devicePolicy.sharedStartMaximum, devicePolicy.startWindowMillis);
  }

  async startDevice(input: {deviceName?: unknown}, callerIp?: string): Promise<DeviceAuthorization> {
    const name = deviceName(input.deviceName);
    await this.rateLimitStart("device_start", callerIp);
    const deviceCode = randomToken();
    let userCode: string;
    do {
      userCode = randomCodeFrom(devicePolicy.alphabet, devicePolicy.codeLength);
    } while (await this.db.deviceRequestByUserCodeHash(hashToken(normalizeUserCode(userCode))));
    const expiresAt = new Date(this.now() + devicePolicy.lifetimeMillis).toISOString();
    await this.db.createDeviceRequest({
      deviceCodeHash: hashToken(deviceCode),
      userCodeHash: hashToken(normalizeUserCode(userCode)),
      status: "pending",
      userId: null,
      deviceName: name,
      expiresAt,
      createdAt: this.timestamp(),
    });
    return {deviceCode, userCode: normalizeUserCode(userCode),
      verificationUri: deviceVerificationUri(this.options.deviceVerificationBase), expiresAt};
  }

  // The approval page shows what the terminal asked for before the person approves.
  async describeDevice(code: string, callerIp?: string, userId?: string): Promise<DeviceDetails> {
    // Lookups that no budget counts would let anyone enumerate pending codes.
    if (!callerIp && userId === undefined) throw new AuthError("unauthenticated", 401);
    const candidate = await this.lookupDevice(code, callerIp, userId);
    return {
      deviceName: candidate.deviceName,
      createdAt: candidate.createdAt,
      expiresAt: candidate.expiresAt,
      userId: userId ?? null,
      approvalToken: userId === undefined ? null : deviceApprovalToken(candidate.deviceCodeHash, candidate.id, userId),
    };
  }

  // A budget shared by every caller would let anonymous requests block all approvals, so
  // describe counts per client address when available, or per signed-in user otherwise.
  // Approve and deny count per signed-in user and also per client address when available.
  // Without an address the total guess rate grows with the accounts a caller
  // holds, and signup limits are per email address. At ten guesses per account per ten-minute
  // code lifetime and 31^8 codes, an even chance of hitting any of 1,000 pending codes still
  // takes about 4 * 10^7 accounts.
  private async lookupDevice(code: string, callerIp: string | undefined, userId: string | undefined): Promise<AppAuthDeviceRequestsRow> {
    const userCodeHash = hashToken(normalizeUserCode(code));
    if (userId !== undefined) {
      await this.rateLimit("device_code_user", userId, devicePolicy.attemptMaximum, devicePolicy.attemptWindowMillis);
    }
    if (callerIp) {
      await this.rateLimit("device_code", "ip:" + callerIp, devicePolicy.attemptMaximum, devicePolicy.attemptWindowMillis);
    }
    const candidate = await this.db.deviceRequestByUserCodeHash(userCodeHash);
    if (!candidate) throw new AuthError("device_code_invalid", 400);
    if (Date.parse(candidate.expiresAt) <= this.now()) throw new AuthError("expired_token", 400);
    if (candidate.status !== "pending") throw new AuthError("device_code_used", 400);
    return candidate;
  }

  async prepareDeviceDecision(user: {id: string}, code: string, approvalToken: string, callerIp?: string): Promise<AppAuthDeviceRequestsRow> {
    normalizeUserCode(code);
    const token = validateDeviceApprovalToken(approvalToken);
    const candidate = await this.lookupDevice(code, callerIp, user.id);
    if (!verifyDeviceApprovalToken(candidate.deviceCodeHash, candidate.id, user.id, token)) {
      throw new AuthError("device_account_mismatch", 409);
    }
    return candidate;
  }

  async prepareDeviceApproval(user: {id: string}, code: string, approvalToken: string, callerIp?: string): Promise<AppAuthDeviceRequestsRow> {
    return this.prepareDeviceDecision(user, code, approvalToken, callerIp);
  }

  async commitDeviceApproval(tx: Store, user: {id: string; sessionId: string; authenticatedAt?: string | null}, candidate: AppAuthDeviceRequestsRow, approvalToken: string,
    authorize?: (user: AuthUser) => Promise<void>): Promise<DeviceApproval> {
    const locked = await this.lockDeviceDecision(tx, user, candidate, approvalToken);
    await authorize?.(publicUser(locked));
    // Clearing the poll clock lets the first exchange through without waiting for the interval.
    return this.decideDevice(tx, candidate, {status: "approved", userId: locked.id, approvedAt: this.timestamp(),
      authenticatedAt: user.authenticatedAt ?? null, lastPolledAt: null});
  }

  async commitDeviceDenial(tx: Store, user: {id: string; sessionId: string}, candidate: AppAuthDeviceRequestsRow, approvalToken: string): Promise<DeviceApproval> {
    await this.lockDeviceDecision(tx, user, candidate, approvalToken);
    return this.decideDevice(tx, candidate, {status: "denied"});
  }

  /** Checks the deciding session, account and approval value under the locks the decision is written with. */
  private async lockDeviceDecision(tx: Store, user: {id: string; sessionId: string}, candidate: AppAuthDeviceRequestsRow,
    approvalToken: string): Promise<AppAuthUsersRow> {
    const token = validateDeviceApprovalToken(approvalToken);
    const locked = await this.lockSessionUser(tx, user.sessionId);
    if (locked.id !== user.id || !verifyDeviceApprovalToken(candidate.deviceCodeHash, candidate.id, locked.id, token)) {
      throw new AuthError("device_account_mismatch", 409);
    }
    return locked;
  }

  private async decideDevice(db: Store, candidate: AppAuthDeviceRequestsRow,
    values: {status: "denied"} | {status: "approved"; userId: string; approvedAt: string; authenticatedAt: string | null; lastPolledAt: null}): Promise<DeviceApproval> {
    const updated = await db.updatePendingDeviceRequest(candidate.id, this.timestamp(), values);
    if (!updated) throw new AuthError("device_code_used", 400);
    return {status: values.status, expiresAt: candidate.expiresAt};
  }

  async pollDevice(deviceCode: string, callerIp?: string): Promise<{candidate: AppAuthDeviceRequestsRow; userId: string}> {
    // Polling is already bounded by the request lifetime and interval; a caller-wide
    // budget here would reject legitimate long waits on shared egress addresses.

    if (typeof deviceCode !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(deviceCode)) throw new AuthError("invalid_input", 400);
    const candidate = await this.db.deviceRequestByCodeHash(hashToken(deviceCode));
    if (!candidate) throw new AuthError("invalid_grant", 400);
    if (Date.parse(candidate.expiresAt) <= this.now()) {
      if (candidate.status === "pending" || candidate.status === "approved") {
        await this.db.updatePendingDeviceRequest(candidate.id, this.timestamp(), {status: "expired"});
      }
      throw new AuthError("expired_token", 400);
    }
    if (candidate.status === "pending") {
      // The first poll only records the client's clock; later polls must respect the interval.
      const waited = candidate.lastPolledAt === null ? Number.POSITIVE_INFINITY : this.now() - Date.parse(candidate.lastPolledAt);
      await this.db.updatePendingDeviceRequest(candidate.id, this.timestamp(), {lastPolledAt: this.timestamp()});
      if (waited < devicePolicy.intervalMillis) throw new AuthError("slow_down", 400);
      throw new AuthError("authorization_pending", 400);
    }
    if (candidate.status !== "approved" || candidate.userId === null) throw new AuthError("access_denied", 400);
    // A failed exchange leaves the request approved, so its retries keep the interval. The claim is one
    // conditional write: polls that arrive together cannot all reach the hook.
    const now = this.now();
    const claimed = await this.db.claimDeviceExchange(candidate.id, new Date(now).toISOString(),
      new Date(now - devicePolicy.intervalMillis).toISOString());
    if (!claimed) throw new AuthError("slow_down", 400);
    return {candidate, userId: candidate.userId};
  }

  async commitDeviceExchange(tx: Store, candidate: AppAuthDeviceRequestsRow, authorize?: (user: AuthUser) => Promise<void>): Promise<Tokens> {
    // The account is locked before the device request, the order approval and account merges use, and stays
    // locked while the hook runs.
    const owner = candidate.userId === null ? undefined : await tx.user(candidate.userId);
    const user = owner && await tx.lockUser(owner.id, owner.sessionVersion);
    if (!user) throw new AuthError("access_denied", 400);
    const claimed = await tx.updateApprovedDeviceRequest(candidate.id, this.timestamp(), {status: "exchanged", consumedAt: this.timestamp()});
    if (!claimed || claimed.userId !== user.id) throw new AuthError("access_denied", 400);
    await authorize?.(publicUser(user));
    // The hook shares this transaction and takes time, so the account and the code lifetime are read again.
    const current = await tx.user(user.id);
    if (!current || current.disabledAt !== null) throw new AuthError("access_denied", 400);
    if (Date.parse(claimed.expiresAt) <= this.now()) throw new AuthError("expired_token", 400);
    return this.issue(tx, current, "native", claimed.authenticatedAt) as Promise<Tokens>;
  }

  /** Ends a request the application refused. An exchange that another poll has already completed stays. */
  async refuseDeviceExchange(candidate: AppAuthDeviceRequestsRow): Promise<void> {
    await this.db.updateApprovedDeviceRequest(candidate.id, this.timestamp(), {status: "denied"});
  }

  async prepareRefresh(refreshToken: string) {
    const stored = await this.db.refreshByToken(hashToken(refreshToken));
    if (!stored) throw new AuthError("invalid_token", 401);
    return stored;
  }

  async commitRefresh(tx: Store, stored: AppAuthRefreshTokensRow) {
    const session = await tx.lockSession(stored.sessionId);
    if (!session || session.transport !== "native") return undefined;
    const current = await tx.refresh(stored.id);
    const issuedAt = this.now();
    const state = await this.familyState(tx, session, issuedAt);
    const user = await tx.user(session.userId);
    if (!current || current.consumedAt !== null || state.expired || Date.parse(current.expiresAt) <= issuedAt ||
        !user || user.disabledAt !== null || user.sessionVersion !== session.userSessionVersion ||
        this.options.email?.verification === "required" && !emailSigninAllowed(user.emailVerifiedAt)) {
      await tx.updateSession(session.id, {revokedAt: this.timestamp()});
      return undefined;
    }
    const timestamp = new Date(issuedAt).toISOString();
    const consumed = await tx.consumeRefresh(current.id, timestamp);
    if (!consumed) {
      await tx.updateSession(session.id, {revokedAt: this.timestamp()});
      return undefined;
    }
    const accessToken = randomToken();
    const nextRefresh = randomToken();
    const expiresAt = new Date(issuedAt + accessLifetimeMillis).toISOString();
    const refreshExpiresAt = new Date(sessionExpiry(this.policy, state.firstLoginAt, issuedAt)).toISOString();
    await tx.updateSession(session.id, {tokenHash: hashToken(accessToken), expiresAt,
      firstLoginAt: new Date(state.firstLoginAt).toISOString(), lastRenewedAt: timestamp});
    await tx.createRefresh({sessionId: session.id, tokenHash: hashToken(nextRefresh), expiresAt: refreshExpiresAt, createdAt: timestamp});
    return {accessToken, refreshToken: nextRefresh, expiresAt, refreshExpiresAt, userId: user.id, sessionId: session.id, emailVerified: user.emailVerifiedAt !== null};
  }

  /**
   * Checks a session in one statement without a transaction. Null refuses it. Undefined means the answer
   * needs a write or an exact reason, which commitSession decides under the session lock.
   */
  async checkSession(accessToken: string, transport: SessionTransport) {
    const key = {tokenHash: hashToken(accessToken)};
    if (transport === "browser") return this.checkBrowserSession(key);
    const facts = await this.db.sessionFacts(key);
    if (facts && facts.session.transport !== transport) throw new AuthError("invalid_token", 401);
    return this.checkNativeSession(facts);
  }

  /** The one-statement form of commitRevalidateSession, with the same results as checkSession. */
  async checkRevalidateSession(sessionId: string, userId: string, transport: SessionTransport) {
    const key = {id: sessionId, userId};
    if (transport === "browser") return this.checkBrowserSession(key);
    const facts = await this.db.sessionFacts(key);
    return facts?.session.userId === userId && facts.session.transport === transport ? this.checkNativeSession(facts) : null;
  }

  private checkNativeSession(facts: SessionFacts | undefined) {
    if (!facts || facts.session.revokedAt !== null) return null;
    const {session, refresh, user} = facts;
    const now = this.now();
    const state = sessionState(session, refresh, this.policy, now);
    if (state.expired) return undefined;
    if (!this.sessionUserAllowed(session, user)) return null;
    const expiresAt = accessExpiry(session, state, now);
    return expiresAt === undefined ? null : authenticatedSession(session, user, expiresAt);
  }

  private async checkBrowserSession(key: SessionKey) {
    const now = this.now();
    const renewed = await this.db.renewBrowserSession(key, {
      now: new Date(now).toISOString(),
      idleCutoff: new Date(now - this.policy.idleTimeoutSeconds * 1000).toISOString(),
      expiresAt: new Date(now + this.policy.idleTimeoutSeconds * 1000).toISOString(),
      absoluteLifetimeSeconds: this.policy.absoluteLifetimeSeconds,
      requireVerifiedEmail: this.options.email?.verification === "required",
    });
    return renewed && authenticatedSession(renewed.session, renewed.user, new Date(renewed.session.expiresAt).toISOString());
  }

  async commitSession(tx: Store, accessToken: string, transport: SessionTransport) {
    const candidate = await tx.sessionByToken(hashToken(accessToken));
    if (candidate && candidate.transport !== transport) throw new AuthError(transport === "browser" ? "invalid_input" : "invalid_token", transport === "browser" ? 400 : 401);
    const session = await this.lockSession(tx, candidate, hashToken(accessToken));
    return session && this.validateSession(tx, session);
  }

  async commitRevalidateSession(tx: Store, sessionId: string, userId: string, transport: SessionTransport = "native") {
    const candidate = await tx.session(sessionId);
    if (candidate?.userId !== userId || candidate.transport !== transport) return undefined;
    const session = await this.lockSession(tx, candidate);
    return session && this.validateSession(tx, session);
  }

  async commitBrowserLogout(tx: Store, accessToken: string) {
    const session = await tx.sessionByToken(hashToken(accessToken));
    if (!session) return;
    if (session.transport !== "browser") throw new AuthError("invalid_input", 400);
    await tx.revokeSession(session.id, this.timestamp(), hashToken(accessToken));
  }

  async commitInviteActor(db: Store, accessToken: string, transport: SessionTransport,
    managing: (actor: AuthActor, projectId: string) => Promise<void>) {
    const candidate = await db.sessionByToken(hashToken(accessToken));
    if (candidate && candidate.transport !== transport) {
      throw new AuthError(transport === "browser" ? "invalid_input" : "invalid_token", transport === "browser" ? 400 : 401);
    }
    const session = await this.lockSession(db, candidate, hashToken(accessToken));
    if (!session) return undefined;
    const authenticated = await this.validateSession(db, session);
    if (!authenticated) return undefined;
    const user = await db.lockUser(authenticated.id, session.userSessionVersion);
    if (!user) return undefined;
    const actor = Object.freeze({id: session.id, user: Object.freeze({id: user.id, email: user.email})});
    await managing(actor, this.options.projectId ?? "");
    return actor;
  }

  async commitInviteIssue(db: Store, actor: AuthActor, id: string, email: string) {
    if (await db.invite(id)) throw new AuthError("invite_issue_replayed", 409);
    const code = randomToken();
    const createdAt = this.timestamp();
    const row = await db.createInvite({id, email, codeHash: hashToken(code), issuedBy: actor.user.id,
      createdAt, expiresAt: new Date(Date.parse(createdAt) + 7 * day).toISOString()});
    return {...inviteSummary(row, this.now()), code};
  }

  async commitInviteList(db: Store, after: [string, string] | undefined) {
    const rows = await db.listInvites(after);
    const page = rows.slice(0, 50);
    const last = page.at(-1);
    return {items: page.map(row => inviteSummary(row, this.now())), nextCursor: rows.length > 50 && last
      ? Buffer.from(JSON.stringify([last.createdAt, last.id])).toString("base64url") : ""};
  }

  async commitInviteRevoke(db: Store, id: string) {
    const candidate = await db.invite(id);
    if (!candidate) throw new AuthError("not_found", 404);
    const row = await db.lockInviteExpiry(candidate);
    if (!row) throw new AuthError("not_found", 404);
    const summary = inviteSummary(row, this.now());
    if (summary.status === "redeemed") throw new AuthError("invite_already_redeemed", 409);
    if (summary.status === "issued") await db.updateInvite(id, {revokedAt: this.timestamp()});
    return {id, status: summary.status === "issued" ? "revoked" as const : summary.status};
  }

  async commitCleanupSession(tx: Store, candidate: AppAuthSessionsRow, refreshBudget: number) {
    // Candidate timestamps never authorize deletion; recheck the locked family under Q1.
    const locked = await tx.lockCleanupSession(candidate);
    if (!locked || !(await this.familyState(tx, locked, this.now())).expired) return 0;
    const children = await tx.refreshChildren(locked.id, refreshBudget + 1);
    const deleting = children.slice(0, refreshBudget);
    for (const child of deleting) await tx.deleteRefresh(child.id);
    if (children.length === deleting.length) await tx.deleteSession(locked.id);
    return deleting.length;
  }

  async commitCleanupRateLimit(tx: Store, candidate: AppAuthRateLimitsRow, cutoff: string) {
    const locked = await tx.lockRateLimit(candidate, cutoff);
    if (locked) await tx.deleteRateLimit({action: candidate.action, keyHash: candidate.keyHash});
  }

  async commitCleanupDeviceRequest(tx: Store, row: AppAuthDeviceRequestsRow, cutoff: string) {
    const locked = await tx.lockExpiredDeviceRequest(row, cutoff);
    if (locked) await tx.deleteDeviceRequest(row.id);
  }

  async commitCleanupInvite(tx: Store, row: AppAuthInvitesRow, cutoff: string) {
    const locked = await tx.lockInviteExpiry(row, cutoff);
    if (locked) await tx.deleteInvite(row.id);
  }

  private async checkInvite(db: Store, email: string, code: string): Promise<AppAuthInvitesRow> {
    if (!code) throw new AuthError("invite_required", 403);
    if (!/^[A-Za-z0-9_-]{43}$/.test(code) || Buffer.from(code, "base64url").toString("base64url") !== code) {
      throw new AuthError("invite_invalid", 403);
    }
    const row = await db.inviteByCode(hashToken(code));
    if (!row || row.email !== email || row.redeemedAt !== null || row.redeemedBy !== null ||
        row.revokedAt !== null || Date.parse(row.expiresAt) <= this.now()) throw new AuthError("invite_invalid", 403);
    return row;
  }

  private async lockInvite(db: Store, email: string, code: string): Promise<AppAuthInvitesRow | undefined> {
    if (this.options.signup !== "invite-only") return undefined;
    const candidate = await this.checkInvite(db, email, code);
    const row = await db.lockInvite(candidate, email, hashToken(code), this.timestamp());
    if (!row || Date.parse(row.expiresAt) <= this.now()) throw new AuthError("invite_invalid", 403);
    return row;
  }

  /**
   * Locks a live session, then its account at the version the session was issued for, so neither a logout nor
   * an account revocation can land between this check and the write. Keep this order: session, then account.
   */
  async lockSessionUser(tx: Store, sessionId: string): Promise<AppAuthUsersRow> {
    const session = await this.lockSession(tx, await tx.session(sessionId));
    if (session) {
      const now = this.now();
      const state = await this.familyState(tx, session, now);
      if (!state.expired && accessExpiry(session, state, now) !== undefined) {
        const user = await tx.lockUser(session.userId, session.userSessionVersion);
        if (user) return user;
      }
    }
    throw new AuthError("invalid_token", 401);
  }

  private lockSession(tx: Store, candidate: AppAuthSessionsRow | null | undefined, tokenHash?: string): Promise<AppAuthSessionsRow | undefined> {
    if (!candidate) return Promise.resolve(undefined);
    return tx.lockSession(candidate.id, tokenHash);
  }

  private async familyState(tx: Store, session: AppAuthSessionsRow, now: number) {
    const latest = session.transport === "native" ? await tx.latestRefresh(session.id) : undefined;
    return sessionState(session, latest, this.policy, now);
  }

  private async validateSession(tx: Store, session: AppAuthSessionsRow) {
    const now = this.now();
    const state = await this.familyState(tx, session, now);
    if (state.expired) {
      await tx.updateSession(session.id, {revokedAt: new Date(now).toISOString()});
      return undefined;
    }
    const user = await tx.user(session.userId);
    if (!this.sessionUserAllowed(session, user)) return undefined;
    let expiresAt: string | undefined;
    if (state.renew) {
      expiresAt = new Date(sessionExpiry(this.policy, state.firstLoginAt, now)).toISOString();
      await tx.updateSession(session.id, {expiresAt,
        firstLoginAt: new Date(state.firstLoginAt).toISOString(), lastRenewedAt: new Date(now).toISOString()});
    } else expiresAt = accessExpiry(session, state, now);
    return expiresAt === undefined ? undefined : authenticatedSession(session, user, expiresAt);
  }

  private sessionUserAllowed<User extends SessionUser>(session: AppAuthSessionsRow, user: User | null | undefined): user is User {
    return !!user && user.disabledAt === null && user.sessionVersion === session.userSessionVersion &&
      (this.options.email?.verification !== "required" || emailSigninAllowed(user.emailVerifiedAt));
  }

  async issueForOAuth(tx: Store, user: AppAuthUsersRow, transport: SessionTransport, previousCredential = ""): Promise<Tokens | BrowserSession> { return this.issue(tx, user, transport, this.timestamp(), previousCredential); }

  private async issue(tx: Store, user: AppAuthUsersRow, transport: SessionTransport, authenticatedAt: string | null, previousCredential = ""): Promise<Tokens | BrowserSession> {
    if (this.options.email?.verification === "required" && !emailSigninAllowed(user.emailVerifiedAt)) {
      throw new AuthError(emailPolicy.unverifiedCode, emailPolicy.unverifiedStatus);
    }
    if (transport === "browser" && /^[A-Za-z0-9_-]{43}$/.test(previousCredential)) {
      const previous = await tx.sessionByToken(hashToken(previousCredential));
      if (previous) {
        if (previous.transport !== "browser") throw new AuthError("invalid_input", 400);
        await tx.revokeSession(previous.id, this.timestamp());
      }
    }
    const accessToken = randomToken();
    const issuedAt = this.now();
    const timestamp = new Date(issuedAt).toISOString();
    const refreshExpiresAt = new Date(sessionExpiry(this.policy, issuedAt, issuedAt)).toISOString();
    const expiresAt = transport === "browser" ? refreshExpiresAt : new Date(issuedAt + accessLifetimeMillis).toISOString();
    const session = await tx.createSession({userId: user.id, tokenHash: hashToken(accessToken), userSessionVersion: user.sessionVersion, expiresAt, transport,
      authenticatedAt, createdAt: timestamp, firstLoginAt: timestamp, lastRenewedAt: timestamp});
    if (transport === "browser") return {credential: accessToken, cookieMaxAge: cookieMaxAge(this.policy, issuedAt, issuedAt),
      id: user.id, email: user.email, sessionId: session.id, expiresAt, emailVerified: user.emailVerifiedAt !== null};
    const refreshToken = randomToken();
    await tx.createRefresh({sessionId: session.id, tokenHash: hashToken(refreshToken), expiresAt: refreshExpiresAt, createdAt: timestamp});
    return {accessToken, refreshToken, expiresAt, refreshExpiresAt, userId: user.id, sessionId: session.id, emailVerified: user.emailVerifiedAt !== null};
  }

  private timestamp(): string { return new Date(this.now()).toISOString(); }

  async rateLimitSignup(email: string, db = this.db): Promise<void> {
    const {signal, max, windowSeconds} = this.signupRateLimit;
    if (signal !== "off") await this.rateLimit("signup", signal === "email" ? email : "signup:global", max, windowSeconds * 1_000, db);
  }

  async rateLimitIdentity(providerID: string, subject: string, db = this.db): Promise<void> {
    const {defaultMax, defaultWindowSeconds} = this.abuseLimits;
    await this.rateLimit("identity", `${providerID}:${subject}`, defaultMax, defaultWindowSeconds * 1_000, db);
  }

  async limitMfaAttempts(userId: string, tx: Store): Promise<void> {
    await this.rateLimit("mfa", userId, devicePolicy.attemptMaximum, devicePolicy.attemptWindowMillis, tx);
  }

  private async rateLimit(action: string, value: string, maximum = this.abuseLimits.defaultMax,
    windowMillis = this.abuseLimits.defaultWindowSeconds * 1_000, db = this.db): Promise<void> {
    const key = {action, keyHash: hashToken(value)};
    for (let attempt = 0; attempt < 4; attempt++) {
      const row = await db.rateLimit(key);
      const expiresAt = new Date(this.now() + windowMillis).toISOString();
      if (!row) {
        if (await db.tryCreateRateLimit({...key, attemptCount: 1, expiresAt})) return;
        continue;
      }
      const next = nextRateLimit(row, expiresAt, maximum, this.now());
      const updated = await db.updateRateLimit(row, next, maximum);
      if (updated) return;
    }
    throw new AuthError("rate_limited", 429);
  }
}

function publicUser(user: AppAuthUsersRow): AuthUser {
  return Object.freeze({id:user.id, email:user.email, createdAt:user.createdAt});
}

function invalidActionToken(): AuthError {
  return new AuthError(emailPolicy.invalidTokenCode, emailPolicy.invalidTokenStatus);
}

function inviteSummary(row: AppAuthInvitesRow, now: number): InviteSummary {
  if ((row.redeemedAt === null) !== (row.redeemedBy === null) || row.redeemedAt !== null && row.revokedAt !== null) {
    throw new AuthError("operation_failed", 500);
  }
  const status = row.redeemedAt !== null ? "redeemed" : row.revokedAt !== null ? "revoked"
    : Date.parse(row.expiresAt) <= now ? "expired" : "issued";
  return {id: row.id, email: row.email, status, createdAt: row.createdAt, expiresAt: row.expiresAt};
}
