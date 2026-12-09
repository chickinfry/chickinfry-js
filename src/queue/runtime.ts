import { insertIfAbsent } from "../orm-internal.js";
import { createDatabase, type DatabasePort } from "./private/database.js";

/** The result of {@link enqueue}: the message ID, or why the message was not stored. */
export type EnqueueResult = { readonly id: string } | { readonly error: "invalid_argument" | "conflict" };

const encoder = new TextEncoder();
const queueKey = (value: unknown) => value === null || (typeof value === "string" && value !== "" && value.length <= 255 && !value.includes("\0"));
const hex = (bytes: Uint8Array) => Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");
const sha256 = async (text: string) => new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(text)));

/** Serializes a parsed JSON value with sorted object keys so content hashing ignores key order. */
function canonicalJSON(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJSON).join(",")}]`;
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  return `{${keys.map(key => `${JSON.stringify(key)}:${canonicalJSON(record[key])}`).join(",")}}`;
}

/** Formats the first 16 digest bytes as a version 8 UUID. */
function digestID(digest: Uint8Array): string {
  const bytes = digest.slice(0, 16);
  bytes[6] = (bytes[6] & 0x0f) | 0x80;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const value = hex(bytes);
  return `${value.slice(0, 8)}-${value.slice(8, 12)}-${value.slice(12, 16)}-${value.slice(16, 20)}-${value.slice(20)}`;
}

/**
 * Stores one `ctx.queue.send` message, as the generated runtime sends it in an `enqueue` frame without
 * `rid`, `op` and `lease`, in the caller's transaction. The caller owns commit and rollback.
 *
 * A message with an idempotency key gets an ID derived from that key, so a concurrent send with the same
 * key waits for the first transaction instead of aborting the caller's transaction on a unique violation.
 * A key is remembered while its message is stored.
 */
export async function enqueue(port: DatabasePort, message: unknown, now = Date.now()): Promise<EnqueueResult> {
  if (message === null || typeof message !== "object" || Array.isArray(message)) return { error: "invalid_argument" };
  const { operation, input, retries, delayMs = 0, idempotencyKey = null, orderingKey = null } = message as Record<string, unknown>;
  if (typeof operation !== "string" || operation === "" || operation.includes("\0") || input === null || typeof input !== "object" || Array.isArray(input) ||
      typeof retries !== "number" || !Number.isInteger(retries) || retries < 0 || retries > 10 ||
      typeof delayMs !== "number" || !Number.isSafeInteger(delayMs) || delayMs < 0 ||
      !queueKey(idempotencyKey) || !queueKey(orderingKey)) return { error: "invalid_argument" };
  const created = new Date(now);
  const available = new Date(now + delayMs);
  if (!(created.getUTCFullYear() >= 1 && created.getUTCFullYear() <= 9999) ||
      !(available.getUTCFullYear() >= 1 && available.getUTCFullYear() <= 9999)) return { error: "invalid_argument" };
  let body: string | undefined;
  let canonicalBody: string;
  try {
    body = JSON.stringify(input);
    if (typeof body !== "string" || !body.startsWith("{")) return { error: "invalid_argument" };
    canonicalBody = canonicalJSON(JSON.parse(body));
  } catch {
    return { error: "invalid_argument" };
  }
  const row = {
    operation, input: body, idempotencyKey: idempotencyKey as string | null, orderingKey: orderingKey as string | null,
    contentHash: hex(await sha256(JSON.stringify([operation, canonicalBody, retries, delayMs, orderingKey]))),
    maxRetries: retries, attempts: 0, fence: 0, availableAt: available.toISOString(),
    leasedUntil: null, failedAt: null, lastErrorCode: null, createdAt: created.toISOString(),
  };
  const messages = createDatabase(port).appQueueMessages;
  if (row.idempotencyKey === null) return { id: (await messages.insert({ ...row, id: crypto.randomUUID() })).id };
  const id = digestID(await sha256("chickinfry.queue.idempotency\0" + row.idempotencyKey));
  // A consumer may delete the existing message between the two calls; the second attempt then stores this one.
  for (let attempt = 0; attempt < 2; attempt++) {
    if (await insertIfAbsent(messages, { ...row, id })) return { id };
    const existing = await messages.findById({ id });
    if (existing) return existing.contentHash === row.contentHash ? { id } : { error: "conflict" };
  }
  return { error: "conflict" };
}
