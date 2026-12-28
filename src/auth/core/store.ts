export interface AppAuthIdentitiesRow {
  readonly createdAt: string;
  readonly provider: string;
  readonly subject: string;
  readonly userId: string;
}

export interface AppAuthInvitesRow {
  readonly codeHash: string;
  readonly createdAt: string;
  readonly email: string;
  readonly expiresAt: string;
  readonly id: string;
  readonly issuedBy: string;
  readonly redeemedAt: string | null;
  readonly redeemedBy: string | null;
  readonly revokedAt: string | null;
}

export interface AppAuthRateLimitsRow {
  readonly action: string;
  readonly attemptCount: number;
  readonly expiresAt: string;
  readonly keyHash: string;
}

export interface AppAuthRefreshTokensRow {
  readonly consumedAt: string | null;
  readonly createdAt: string;
  readonly expiresAt: string;
  readonly id: string;
  readonly sessionId: string;
  readonly tokenHash: string;
}

export interface AppAuthSessionsRow {
  readonly authenticatedAt: string | null;
  readonly createdAt: string;
  readonly expiresAt: string;
  readonly firstLoginAt: string | null;
  readonly id: string;
  readonly lastRenewedAt: string | null;
  readonly revokedAt: string | null;
  readonly tokenHash: string;
  readonly transport: string;
  readonly userId: string;
  readonly userSessionVersion: number;
}

export interface AppAuthUsersRow {
  readonly createdAt: string;
  readonly disabledAt: string | null;
  readonly emailVerifiedAt: string | null;
  readonly email: string;
  readonly id: string;
  readonly passwordHash: string | null;
  readonly sessionVersion: number;
}

export interface AppAuthActionTokensRow {
  readonly id: string;
  readonly userId: string;
  readonly kind: string;
  readonly tokenHash: string;
  readonly expiresAt: string;
  readonly consumedAt: string | null;
  readonly createdAt: string;
  readonly attempts: number;
}

export interface AppAuthSignupRequestsRow {
  readonly id: string;
  readonly email: string;
  readonly passwordHash: string;
  readonly codeHash: string;
  readonly codeExpiresAt: string;
  readonly inviteId: string | null;
  readonly expiresAt: string;
  readonly attempts: number;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface AppAuthDeviceRequestsRow {
  readonly approvedAt: string | null;
  readonly authenticatedAt: string | null;
  readonly consumedAt: string | null;
  readonly createdAt: string;
  readonly deviceCodeHash: string;
  readonly deviceName: string | null;
  readonly expiresAt: string;
  readonly id: string;
  readonly lastPolledAt: string | null;
  readonly status: string;
  readonly userCodeHash: string;
  readonly userId: string | null;
}

/** Selects a session by its credential, or by the owner an established connection already proved. */
export type SessionKey = {readonly tokenHash: string} | {readonly id: string; readonly userId: string};

export type SessionUser = Omit<AppAuthUsersRow, "createdAt" | "passwordHash">;

/** Everything a session check decides on, read in one statement and therefore in one snapshot. */
export interface SessionFacts {
  readonly session: AppAuthSessionsRow;
  /** The newest unused refresh token of the family. */
  readonly refresh: Pick<AppAuthRefreshTokensRow, "createdAt" | "expiresAt"> | undefined;
  readonly user: SessionUser | undefined;
}

export interface BrowserRenewal {
  readonly now: string;
  /** A family last renewed at or before this time is idle. */
  readonly idleCutoff: string;
  readonly expiresAt: string;
  /** Zero disables the absolute lifetime. */
  readonly absoluteLifetimeSeconds: number;
  readonly requireVerifiedEmail: boolean;
}

export interface Store {
  signup(id: string): Promise<AppAuthSignupRequestsRow | null | undefined>;
  signupsByEmail(email: string): Promise<AppAuthSignupRequestsRow[]>;
  lockSignupEmail(keyHash: string, expiresAt: string): Promise<void>;
  saveSignup(values: AppAuthSignupRequestsRow): Promise<void>;
  lockSignup(row: AppAuthSignupRequestsRow, at: string): Promise<AppAuthSignupRequestsRow | undefined>;
  renewSignup(row: AppAuthSignupRequestsRow, codeHash: string, codeExpiresAt: string, at: string): Promise<AppAuthSignupRequestsRow | undefined>;
  failSignupCode(row: AppAuthSignupRequestsRow): Promise<void>;
  deleteSignup(id: string): Promise<void>;
  expiredSignupRequests(cutoff: string, limit: number): Promise<AppAuthSignupRequestsRow[]>;
  deleteExpiredSignupRequest(row: AppAuthSignupRequestsRow, cutoff: string): Promise<void>;
  user(id: string): Promise<AppAuthUsersRow | null | undefined>;
  userByEmail(email: string): Promise<AppAuthUsersRow | undefined>;
  createUser(email: string, passwordHash: string | null): Promise<AppAuthUsersRow>;
  lockUser(id: string, version: number): Promise<AppAuthUsersRow | undefined>;
  markEmailVerified(userId: string, at: string): Promise<void>;
  /**
   * Ends every session, refresh token and sign-in code of the account, which all carry the version raised here.
   * A new password hash is stored with the same write, unless the account is disabled.
   * False when no account was changed.
   */
  raiseSessionVersion(userId: string, passwordHash?: string): Promise<boolean>;
  /** Cancels the device sign-ins the account approved that have not been exchanged. */
  denyApprovedDevices(userId: string): Promise<void>;
  actionByToken(hash: string, kind: string): Promise<AppAuthActionTokensRow | undefined>;
  failActionCode(row: AppAuthActionTokensRow): Promise<void>;
  liveActionToken(userId: string, kind: string, at: string): Promise<AppAuthActionTokensRow | undefined>;
  createActionToken(values: Omit<AppAuthActionTokensRow, "id" | "consumedAt" | "attempts">): Promise<AppAuthActionTokensRow>;
  invalidateActionTokens(userId: string, kind: string, at: string): Promise<void>;
  consumeActionToken(id: string, kind: string, at: string): Promise<AppAuthActionTokensRow | undefined>;
  consumedActionTokens(limit: number): Promise<AppAuthActionTokensRow[]>;
  expiredActionTokens(cutoff: string, limit: number): Promise<AppAuthActionTokensRow[]>;
  deleteExpiredActionToken(row: AppAuthActionTokensRow, cutoff: string): Promise<void>;
  identity(provider: string, subject: string): Promise<AppAuthIdentitiesRow | null | undefined>;
  createIdentity(provider: string, subject: string, userId: string): Promise<AppAuthIdentitiesRow>;
  deleteIdentities(userId: string): Promise<void>;
  session(id: string): Promise<AppAuthSessionsRow | null | undefined>;
  sessionByToken(hash: string): Promise<AppAuthSessionsRow | undefined>;
  sessionFacts(key: SessionKey): Promise<SessionFacts | undefined>;
  /** Extends a browser session only while every condition of a usable session holds. */
  renewBrowserSession(key: SessionKey, renewal: BrowserRenewal): Promise<{session: AppAuthSessionsRow; user: SessionUser} | undefined>;
  lockSession(id: string, hash?: string): Promise<AppAuthSessionsRow | undefined>;
  lockCleanupSession(row: AppAuthSessionsRow): Promise<AppAuthSessionsRow | undefined>;
  updateSession(id: string, values: Partial<Pick<AppAuthSessionsRow, "tokenHash" | "expiresAt" | "firstLoginAt" | "lastRenewedAt" | "revokedAt">>): Promise<AppAuthSessionsRow>;
  createSession(values: Omit<AppAuthSessionsRow, "id" | "revokedAt">): Promise<AppAuthSessionsRow>;
  revokeSession(id: string, at: string, browserHash?: string): Promise<AppAuthSessionsRow | undefined>;
  deleteSession(id: string): Promise<void>;
  cleanupSessions(condition: import("./rules.js").CleanupCondition, start: string, wrap: boolean, limit: number): Promise<AppAuthSessionsRow[]>;
  refresh(id: string): Promise<AppAuthRefreshTokensRow | null | undefined>;
  refreshByToken(hash: string): Promise<AppAuthRefreshTokensRow | undefined>;
  latestRefresh(sessionId: string): Promise<AppAuthRefreshTokensRow | undefined>;
  refreshChildren(sessionId: string, limit: number): Promise<AppAuthRefreshTokensRow[]>;
  createRefresh(values: Omit<AppAuthRefreshTokensRow, "id" | "consumedAt">): Promise<AppAuthRefreshTokensRow>;
  consumeRefresh(id: string, at: string): Promise<AppAuthRefreshTokensRow | undefined>;
  deleteRefresh(id: string): Promise<void>;
  invite(id: string): Promise<AppAuthInvitesRow | null | undefined>;
  inviteByCode(hash: string): Promise<AppAuthInvitesRow | undefined>;
  createInvite(values: Omit<AppAuthInvitesRow, "redeemedAt" | "redeemedBy" | "revokedAt">): Promise<AppAuthInvitesRow>;
  updateInvite(id: string, values: Partial<Pick<AppAuthInvitesRow, "redeemedAt" | "redeemedBy" | "revokedAt">>): Promise<AppAuthInvitesRow>;
  lockInvite(row: AppAuthInvitesRow, email: string, hash: string, now: string): Promise<AppAuthInvitesRow | undefined>;
  lockInviteExpiry(row: AppAuthInvitesRow, cutoff?: string): Promise<AppAuthInvitesRow | undefined>;
  listInvites(after: [string, string] | undefined): Promise<AppAuthInvitesRow[]>;
  expiredInvites(cutoff: string, limit: number): Promise<AppAuthInvitesRow[]>;
  deleteInvite(id: string): Promise<void>;
  rateLimit(key: RateKey): Promise<AppAuthRateLimitsRow | null | undefined>;
  tryCreateRateLimit(values: AppAuthRateLimitsRow): Promise<boolean>;
  updateRateLimit(row: AppAuthRateLimitsRow, values: RateState, maximum: number): Promise<AppAuthRateLimitsRow | undefined>;
  expiredRateLimits(cutoff: string, limit: number): Promise<AppAuthRateLimitsRow[]>;
  lockRateLimit(row: AppAuthRateLimitsRow, cutoff: string): Promise<AppAuthRateLimitsRow | undefined>;
  deleteRateLimit(key: RateKey): Promise<void>;
  createDeviceRequest(values: Omit<AppAuthDeviceRequestsRow, "id" | "approvedAt" | "authenticatedAt" | "consumedAt" | "lastPolledAt">): Promise<AppAuthDeviceRequestsRow>;
  deviceRequestByCodeHash(hash: string): Promise<AppAuthDeviceRequestsRow | undefined>;
  deviceRequestByUserCodeHash(hash: string): Promise<AppAuthDeviceRequestsRow | undefined>;
  updatePendingDeviceRequest(id: string, at: string, values: Partial<Pick<AppAuthDeviceRequestsRow, "status" | "userId" | "approvedAt" | "authenticatedAt" | "consumedAt" | "lastPolledAt">>): Promise<AppAuthDeviceRequestsRow | undefined>;
  updateApprovedDeviceRequest(id: string, at: string, values: Partial<Pick<AppAuthDeviceRequestsRow, "status" | "consumedAt">>): Promise<AppAuthDeviceRequestsRow | undefined>;
  /** Records an exchange attempt, unless an earlier one is newer than `before`. */
  claimDeviceExchange(id: string, at: string, before: string): Promise<AppAuthDeviceRequestsRow | undefined>;
  deleteDeviceRequest(id: string): Promise<void>;
  expiredDeviceRequests(cutoff: string, limit: number): Promise<AppAuthDeviceRequestsRow[]>;
  lockExpiredDeviceRequest(row: AppAuthDeviceRequestsRow, cutoff: string): Promise<AppAuthDeviceRequestsRow | undefined>;
}

export type RateKey = Pick<AppAuthRateLimitsRow, "action" | "keyHash">;
export type RateState = Pick<AppAuthRateLimitsRow, "attemptCount" | "expiresAt">;
