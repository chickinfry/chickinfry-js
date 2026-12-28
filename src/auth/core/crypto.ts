import { createHash, createHmac, randomBytes, randomInt, scrypt, timingSafeEqual } from "node:crypto";
import { Buffer } from "node:buffer";

const prefix = "scrypt$32768$8$3$";
const format = /^scrypt\$32768\$8\$3\$([a-f0-9]{32})\$([a-f0-9]{64})$/;
const betterAuthFormat = /^([a-f0-9]{32}):([a-f0-9]{128})$/;
const legacyProfile = { length: 32, N: 32768, r: 8, p: 3 };
const betterAuthProfile = { length: 64, N: 16384, r: 16, p: 1 };

function derive(
  password: string,
  salt: Uint8Array | string,
  { length, N, r, p } = legacyProfile,
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scrypt(password, salt, length, { N, r, p, maxmem: 64 << 20 }, (error, key) => {
      if (error) reject(new Error("Password hashing failed."));
      else resolve(key);
    });
  });
}

export async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(16);
  const key = await derive(password, salt);
  return prefix + salt.toString("hex") + "$" + key.toString("hex");
}

export async function verifyPassword(password: string, stored: string | null): Promise<boolean> {
  const parts = stored === null ? null : format.exec(stored);
  const salt = parts ? Buffer.from(parts[1]!, "hex") : Buffer.alloc(16);
  const expected = parts ? Buffer.from(parts[2]!, "hex") : Buffer.alloc(32);
  const actual = await derive(password, salt);
  const matched = timingSafeEqual(actual, expected);

  // Run both profiles sequentially so account state does not change KDF work.
  const compatible = stored === null ? null : betterAuthFormat.exec(stored);
  const compatibleSalt = compatible?.[1] ?? "00000000000000000000000000000000";
  const compatibleExpected = compatible ? Buffer.from(compatible[2]!, "hex") : Buffer.alloc(64);
  const compatibleActual = await derive(password.normalize("NFKC"), compatibleSalt, betterAuthProfile);
  const compatibleMatched = timingSafeEqual(compatibleActual, compatibleExpected);
  return (parts !== null && matched) || (compatible !== null && compatibleMatched);
}

export function randomToken(): string {
  return randomBytes(32).toString("base64url");
}

export function hashToken(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

export function randomCode(): string {
  return randomInt(10 ** 6).toString().padStart(6, "0");
}

export function randomCodeFrom(alphabet: string, length: number): string {
  return Array.from({length}, () => alphabet[randomInt(alphabet.length)]).join("");
}

export function hashCode(email: string, code: string): string {
  return hashToken(email + "\0" + code);
}

export function verifyCode(email: string, code: string, expected: string): boolean {
  return timingSafeEqual(Buffer.from(hashCode(email, code), "hex"), Buffer.from(expected, "hex"));
}

/**
 * Binds a pending device request preview to the signed-in subject that reviewed it.
 * The request id never leaves the server, so a device client that knows its own device code
 * still cannot compute the token.
 */
export function deviceApprovalToken(deviceCodeHash: string, requestId: string, userId: string): string {
  return createHmac("sha256", deviceCodeHash)
    .update(`device-approval\0${requestId}\0${userId}`)
    .digest("base64url");
}

export function verifyDeviceApprovalToken(deviceCodeHash: string, requestId: string, userId: string, token: string): boolean {
  if (typeof token !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(token)) return false;
  const expected = Buffer.from(deviceApprovalToken(deviceCodeHash, requestId, userId));
  const actual = Buffer.from(token);
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}
