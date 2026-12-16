import { AuthError } from "../core/errors.js";
import type { DatabasePort } from "./database.js";

/** OAuth-only flow-state and provider-identity store. Access uses parameterized SQL only. */
export interface OAuthFlowStateRow {
  readonly id: string; readonly kind: string; readonly provider: string;
  readonly stateHash: string; readonly codeVerifier: string; readonly nonce: string;
  readonly redirectTo: string; readonly expiresAt: string; readonly createdAt: string;
}
export interface OAuthIdentityRow {
  readonly provider: string; readonly subject: string; readonly userId: string;
  readonly email: string | null; readonly emailVerified: boolean;
  readonly profile: string | null; readonly createdAt: string;
  readonly lastSignInAt: string | null; readonly updatedAt: string | null;
}
export interface OAuthFlowStateInsert {
  readonly id: string; readonly kind: string; readonly provider: string;
  readonly stateHash: string; readonly codeVerifier?: string; readonly nonce?: string;
  readonly redirectTo?: string; readonly expiresAt: string; readonly createdAt: string;
}
export interface OAuthIdentityInsert {
  readonly provider: string; readonly subject: string; readonly userId: string;
  readonly email?: string | null; readonly emailVerified?: boolean;
  readonly profile?: string | null; readonly createdAt: string;
  readonly lastSignInAt?: string | null; readonly updatedAt?: string | null;
}
function migrationError(): AuthError {
  const error = new AuthError("oauth_migration_required", 503);
  error.message = "Apply the OAuth migration before using OAuth sign-in.";
  return error;
}
async function query(port: DatabasePort, sql: string, parameters: readonly unknown[]): Promise<readonly Record<string, unknown>[]> {
  try { return await port.query(sql, parameters); }
  catch (error) {
    const code = (error as {code?: string} | null)?.code;
    if (code === "42P01" || code === "42703") throw migrationError();
    throw error;
  }
}
/** Verifies that the OAuth migration has been applied and recorded in the canonical migration ledger. */
export async function requireOAuthMigration(port: DatabasePort): Promise<void> {
  await query(port, "SELECT email_verified, updated_at FROM public.app_auth_identities LIMIT 0", []);
  await query(port, "SELECT state_hash FROM public.app_auth_flow_states LIMIT 0", []);
  const rows = await query(port, "SELECT feature FROM public.app_auth_migrations WHERE feature = 'oauth' AND version = 1 LIMIT 1", []);
  if (!rows[0]) throw migrationError();
}
function iso(value: unknown): string {
  if (value instanceof Date) return value.toISOString();
  if (typeof value === "string") { const d = new Date(value); return Number.isFinite(d.getTime()) ? d.toISOString() : value; }
  return String(value ?? "");
}
function isoOrNull(value: unknown): string | null { return value === null || value === undefined ? null : iso(value); }
function profileText(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  return typeof value === "string" ? value : JSON.stringify(value);
}
function flowRow(r: Record<string, unknown>): OAuthFlowStateRow {
  return {id: String(r.id), kind: String(r.kind), provider: String(r.provider), stateHash: String(r.state_hash),
    codeVerifier: String(r.code_verifier ?? ""), nonce: String(r.nonce ?? ""), redirectTo: String(r.redirect_to ?? ""),
    expiresAt: iso(r.expires_at), createdAt: iso(r.created_at)};
}
function identityRow(r: Record<string, unknown>): OAuthIdentityRow {
  return {provider: String(r.provider), subject: String(r.subject), userId: String(r.user_id),
    email: r.email === null || r.email === undefined ? null : String(r.email),
    emailVerified: r.email_verified === true || r.email_verified === "true",
    profile: profileText(r.profile), createdAt: iso(r.created_at),
    lastSignInAt: isoOrNull(r.last_sign_in_at), updatedAt: isoOrNull(r.updated_at)};
}
const flowColumns = "id, kind, provider, state_hash, code_verifier, nonce, redirect_to, expires_at, created_at";
const identityColumns = "provider, subject, user_id, email, email_verified, profile, created_at, last_sign_in_at, updated_at";
export interface OAuthStore {
  createFlowState(values: OAuthFlowStateInsert): Promise<OAuthFlowStateRow>;
  flowStateByHash(stateHash: string): Promise<OAuthFlowStateRow | undefined>;
  lockFlowStateById(id: string): Promise<OAuthFlowStateRow | undefined>;
  consumeFlowState(kind: string, stateHash: string, nowIso: string): Promise<OAuthFlowStateRow | undefined>;
  updateFlowState(id: string, values: {codeVerifier?: string; nonce?: string}): Promise<void>;
  incrementFlowStateFailed(id: string): Promise<number>;
  deleteFlowState(id: string): Promise<void>;
  cleanupExpiredFlowStates(cutoffIso: string, limit: number): Promise<void>;
  getIdentity(provider: string, subject: string): Promise<OAuthIdentityRow | undefined>;
  createIdentityFull(values: OAuthIdentityInsert): Promise<void>;
  /** Returns false when the identity no longer belongs to this user. */
  updateIdentity(provider: string, subject: string, userId: string, values: {email: string | null; emailVerified: boolean; profile: string | null; lastSignInAt: string; updatedAt: string}): Promise<boolean>;
  identitiesByUser(userId: string): Promise<OAuthIdentityRow[]>;
  deleteIdentity(provider: string, subject: string): Promise<void>;
  invalidatePasswordAndBumpSession(userId: string, version: number): Promise<void>;
  denyApprovedDevices(userId: string): Promise<void>;
  deleteMfaFactors(userId: string): Promise<void>;
}
export function createOAuthStore(port: DatabasePort): OAuthStore {
  // A project installs only the features it declared, and a missing table would abort the caller's transaction.
  const installed = async (feature: string) =>
    (await query(port, "SELECT feature FROM public.app_auth_migrations WHERE feature = $1 LIMIT 1", [feature])).length > 0;
  return {
    async createFlowState(values) {
      const rows = await query(port, "INSERT INTO public.app_auth_flow_states (id, kind, provider, state_hash, code_verifier, nonce, redirect_to, expires_at, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8::timestamptz,$9::timestamptz) RETURNING " + flowColumns,
        [values.id, values.kind, values.provider, values.stateHash, values.codeVerifier ?? "", values.nonce ?? "", values.redirectTo ?? "", values.expiresAt, values.createdAt]);
      return flowRow(rows[0]!);
    },
    async flowStateByHash(stateHash) {
      const rows = await query(port, "SELECT " + flowColumns + " FROM public.app_auth_flow_states WHERE state_hash = $1 LIMIT 1", [stateHash]);
      return rows[0] ? flowRow(rows[0]) : undefined;
    },
    async lockFlowStateById(id) {
      const rows = await query(port, "SELECT " + flowColumns + " FROM public.app_auth_flow_states WHERE id = $1 FOR UPDATE", [id]);
      return rows[0] ? flowRow(rows[0]) : undefined;
    },
    async consumeFlowState(kind, stateHash, nowIso) {
      const rows = await query(port, "DELETE FROM public.app_auth_flow_states WHERE kind = $1 AND state_hash = $2 AND expires_at > $3::timestamptz RETURNING " + flowColumns, [kind, stateHash, nowIso]);
      return rows[0] ? flowRow(rows[0]) : undefined;
    },
    async updateFlowState(id, values) {
      await query(port, "UPDATE public.app_auth_flow_states SET code_verifier = COALESCE($2, code_verifier), nonce = COALESCE($3, nonce) WHERE id = $1", [id, values.codeVerifier ?? null, values.nonce ?? null]);
    },
    async incrementFlowStateFailed(id) {
      const rows = await query(port, "UPDATE public.app_auth_flow_states SET nonce = jsonb_set(nonce::jsonb, '{failed}', to_jsonb(COALESCE((nonce::jsonb->>'failed')::int, 0) + 1), true)::text WHERE id = $1 RETURNING (nonce::jsonb->>'failed')::int AS failed", [id]);
      return Number(rows[0]?.failed ?? 0);
    },
    async deleteFlowState(id) { await query(port, "DELETE FROM public.app_auth_flow_states WHERE id = $1", [id]); },
    async cleanupExpiredFlowStates(cutoffIso, limit) {
      if (await installed("oauth")) await query(port, "DELETE FROM public.app_auth_flow_states WHERE id IN (SELECT id FROM public.app_auth_flow_states WHERE expires_at <= $1::timestamptz ORDER BY expires_at, id LIMIT $2)", [cutoffIso, limit]);
    },
    async getIdentity(provider, subject) {
      const rows = await query(port, "SELECT " + identityColumns + " FROM public.app_auth_identities WHERE provider = $1 AND subject = $2 LIMIT 1", [provider, subject]);
      return rows[0] ? identityRow(rows[0]) : undefined;
    },
    async createIdentityFull(values) {
      await query(port, "INSERT INTO public.app_auth_identities (provider, subject, user_id, email, email_verified, profile, created_at, last_sign_in_at, updated_at) VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7::timestamptz,$8::timestamptz,$9::timestamptz)",
        [values.provider, values.subject, values.userId, values.email ?? null, values.emailVerified ?? false, values.profile, values.createdAt, values.lastSignInAt ?? null, values.updatedAt ?? null]);
    },
    async updateIdentity(provider, subject, userId, values) {
      const rows = await query(port, "UPDATE public.app_auth_identities SET email = $4, email_verified = $5, profile = $6::jsonb, last_sign_in_at = $7::timestamptz, updated_at = $8::timestamptz WHERE provider = $1 AND subject = $2 AND user_id = $3 RETURNING user_id",
        [provider, subject, userId, values.email, values.emailVerified, values.profile, values.lastSignInAt, values.updatedAt]);
      return rows.length > 0;
    },
    async identitiesByUser(userId) {
      const rows = await query(port, "SELECT " + identityColumns + " FROM public.app_auth_identities WHERE user_id = $1 ORDER BY created_at, provider, subject", [userId]);
      return rows.map(identityRow);
    },
    async deleteIdentity(provider, subject) {
      await query(port, "DELETE FROM public.app_auth_identities WHERE provider = $1 AND subject = $2", [provider, subject]);
    },
    async invalidatePasswordAndBumpSession(userId, version) {
      const rows = await query(port, "UPDATE public.app_auth_users SET password_hash = NULL, session_version = $3 WHERE id = $1 AND session_version = $2 AND disabled_at IS NULL RETURNING id", [userId, version, version + 1]);
      if (!rows[0]) throw new AuthError("invalid_credentials", 401);
    },
    async denyApprovedDevices(userId) {
      if (await installed("device_authorization")) await query(port, "UPDATE public.app_auth_device_requests SET status = 'denied' WHERE user_id = $1 AND status = 'approved'", [userId]);
    },
    async deleteMfaFactors(userId) {
      if (await installed("mfa")) await query(port, "DELETE FROM public.app_auth_mfa_factors WHERE user_id = $1", [userId]);
    },
  };
}
