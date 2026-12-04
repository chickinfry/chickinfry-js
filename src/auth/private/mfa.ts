import {randomBytes, randomUUID} from "node:crypto";
import {createDatabase as createBaseDatabase} from "./database.js";
import {and, createDatabase, type DatabasePort} from "./database-mfa.js";
import {hashToken, randomToken} from "../core/crypto.js";
import {AuthError} from "../core/errors.js";

export interface AuthMfaVerification {
  sealTotp(factorId: string, key: Uint8Array): Promise<string>;
  verifyTotp(factorId: string, ciphertext: string, code: string, now: number): Promise<number | null>;
}

export async function requireMfaMigration(port: DatabasePort): Promise<void> {
  try {
    if (await createBaseDatabase(port).appAuthMigrations.findById({feature: "mfa", version: 1})) return;
  } catch (error) {
    if ((error as {code?: string} | null)?.code !== "42P01") throw error;
  }
  const error = new AuthError("mfa_migration_required", 503);
  error.message = "Apply the authentication schema with chik db update before using MFA.";
  throw error;
}

/** Reads current enrollment from the same private tables that commit confirmation. */
export async function registeredMfaUsers(port: DatabasePort, userIds: readonly string[]): Promise<string[]> {
  if (userIds.length === 0) return [];
  await requireMfaMigration(port);
  const rows = await createDatabase(port).appAuthMfaFactors.findMany({
    where: row => and(row.userId.isIn(userIds), row.kind.eq("totp"), row.status.eq("verified")),
  });
  return [...new Set(rows.map(row => row.userId))];
}

export async function enrollTotpFactor(port: DatabasePort, userId: string, loadVerifier: () => Promise<AuthMfaVerification>) {
  const db = createDatabase(port);
  const [existing] = await db.appAuthMfaFactors.findMany({
    where: row => and(row.userId.eq(userId), row.kind.eq("totp"), row.status.isIn(["pending", "verified"])),
    orderBy: row => [row.status.desc()],
    limit: 1,
  });
  if (existing?.status === "verified") throw new AuthError("mfa_already_enrolled", 409);
  const verifier = await loadVerifier();
  const id = randomUUID();
  const key = randomBytes(20);
  try {
    const ciphertext = await verifier.sealTotp(id, key);
    if (existing) await db.appAuthMfaFactors.delete({id: existing.id});
    await db.appAuthMfaFactors.insert({id, kind: "totp", status: "pending", secretCiphertext: ciphertext, userId});
    return {factor_id: id, secret: encodeTotpSecret(key)};
  } finally {
    key.fill(0);
  }
}

export async function verifyMfaFactor(
  port: DatabasePort,
  session: {id: string; sessionId: string},
  {method, code, factorId}: {method: string; code: string; factorId: string | undefined},
  clock: () => number,
  loadVerifier: () => Promise<AuthMfaVerification>,
) {
  const db = createDatabase(port);
  const totp = method === "totp";
  const [factor] = await db.appAuthMfaFactors.findMany({
    where: row => and(row.userId.eq(session.id), row.kind.eq("totp"),
      ...(factorId ? [row.id.eq(factorId)] : []),
      row.status.isIn(totp && factorId ? ["pending", "verified"] : ["verified"])),
    limit: 1,
  });
  if (!factor) return null;
  const now = clock();
  const timestamp = new Date(now).toISOString();
  const recoveryCodes: {code: string}[] = [];
  if (totp) {
    if (!factor.secretCiphertext) throw new AuthError("mfa_unavailable", 503);
    const verifier = await loadVerifier();
    const step = await verifier.verifyTotp(factor.id, factor.secretCiphertext, code, now);
    if (step === null || !Number.isSafeInteger(step) || step <= (factor.lastVerifiedStep ?? -1)) return null;
    await db.appAuthMfaFactors.update({id: factor.id}, {status: "verified", lastVerifiedStep: step});
    if (factor.status === "pending") {
      for (let index = 0; index < 10; index++) {
        const recoveryCode = randomToken();
        await db.appAuthMfaRecoveryCodes.insert({factorId: factor.id, codeHash: hashToken(recoveryCode)});
        recoveryCodes.push({code: recoveryCode});
      }
    }
  } else {
    const [recovery] = await db.appAuthMfaRecoveryCodes.findMany({
      where: row => and(row.factorId.eq(factor.id), row.codeHash.eq(hashToken(code)), row.usedAt.isNull()),
      limit: 1,
    });
    if (!recovery) return null;
    await db.appAuthMfaRecoveryCodes.update({id: recovery.id}, {usedAt: timestamp});
  }
  await db.appAuthSessions.update({id: session.sessionId}, {aal: "aal2"});
  await db.appAuthSessionFactors.upsert({sessionId: session.sessionId, method, authenticatedAt: timestamp});
  return {aal: "aal2" as const, recovery_codes: recoveryCodes};
}

function encodeTotpSecret(key: Uint8Array): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let secret = "";
  let bits = 0;
  let remaining = 0;
  for (const byte of key) {
    bits = (bits << 8) | byte;
    remaining += 8;
    while (remaining >= 5) {
      remaining -= 5;
      secret += alphabet[(bits >>> remaining) & 31];
    }
  }
  if (remaining > 0) secret += alphabet[(bits << (5 - remaining)) & 31];
  return secret;
}
