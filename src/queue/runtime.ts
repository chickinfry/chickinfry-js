import { insertIfAbsent } from "../orm-internal.js";
import { and, createDatabase, not, or, type AppQueueMessagesRow, type Database, type DatabasePort } from "./private/database.js";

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

/** The lease of one claimed message. {@link finish} settles a run only while the row still has its fence. */
export interface QueueClaim {
  readonly id: string;
  readonly operation: string;
  /** The operation input in its wire form, as JSON text. */
  readonly input: string;
  readonly orderingKey: string | null;
  /** The number of runs so far, this one included. */
  readonly attempts: number;
  readonly maxRetries: number;
  readonly fence: number;
  /** When the run has to be over, as epoch milliseconds. */
  readonly deadlineAt: number;
}

/** The result of {@link finish}. `stale` means the lease has ended or a later run owns the message. */
export type FinishResult = "completed" | "retried" | "failed" | "stale";

/** A failed message as {@link listFailed} returns it. An absent error code or ordering key is an empty string. */
export interface FailedQueueMessage {
  readonly id: string;
  readonly operation: string;
  readonly failedAt: string;
  readonly attempts: number;
  readonly errorCode: string;
  readonly orderingKey: string;
}

/** The failed messages that {@link retryFailed} and {@link deleteFailed} change. */
export type FailedTarget =
  | { readonly ids: readonly string[]; readonly all?: never }
  | { readonly all: true; readonly ids?: never };

/** A run must be over within this time. The lease adds time for the settlement that follows the run. */
const runMs = 30_000;
/** Failed messages are kept this long before {@link pruneFailed} removes them. */
const retentionMs = 7 * 24 * 60 * 60_000;
const leaseMs = runMs + 30_000;
const pageSize = 64;
// shortcut: a turn stops once this many ordering keys each wait for an earlier message, the next turn goes on.
const waitingKeyLimit = 256;
/** The most failed messages that {@link retryFailed} and {@link deleteFailed} read at once. */
const targetLimit = 1000;
// The column has no length limit of its own and the code comes from customer code.
const errorCodeLimit = 255;
const invalidTarget = "A failed-message target names up to 1000 messages, or every failed message.";

/** A condition on the message row, as the repository's conditional update takes it. */
type RowFilter = Parameters<Database["appQueueMessages"]["updateIf"]>[1];

/** Waits this long before the next run of a message that has already run {@link attempts} times. */
function retryDelayMs(attempts: number): number {
  return Math.min(2 ** (attempts - 1), 15) * 60_000;
}

/**
 * The first message that can run now, or `undefined`. Messages of one ordering key run in order: the next one
 * waits until the earlier one has failed or is gone, whatever run or retry the earlier one is in.
 */
async function readyMessage(tx: Database, at: string): Promise<AppQueueMessagesRow | undefined> {
  const waiting: string[] = [];
  const waitingSet = new Set<string>();
  let checkedUnkeyed = false;
  let cursor: { availableAt: string; id: string } | undefined;
  for (let scanPages = 0; ; ) {
    const candidates = await tx.appQueueMessages.findMany({
      where: c => and(
        c.failedAt.isNull(),
        c.availableAt.lte(at),
        or(c.leasedUntil.isNull(), c.leasedUntil.lte(at)),
        ...(waiting.length ? [or(c.orderingKey.isNull(), not(c.orderingKey.isIn(waiting)))] : []),
        ...(cursor ? [or(c.availableAt.gt(cursor.availableAt), and(c.availableAt.eq(cursor.availableAt), c.id.gt(cursor.id)))] : []),
      ),
      orderBy: c => [c.availableAt.asc(), c.id.asc()],
      limit: pageSize,
    });
    for (const candidate of candidates) {
      const key = candidate.orderingKey;
      if (key === null) return candidate;
      if (waitingSet.has(key)) continue;
      const [head] = await tx.appQueueMessages.findMany({
        where: c => and(c.orderingKey.eq(key), c.failedAt.isNull()),
        orderBy: c => [c.createdAt.asc(), c.id.asc()],
        limit: 1,
      });
      if (!head) continue;
      if (head.id === candidate.id) return head;
      // Check readiness of the key's head in SQL to preserve PostgreSQL timestamp precision even when
      // more than a page of later followers sit ahead of it by available_at.
      const [readyHead] = await tx.appQueueMessages.findMany({
        where: c => and(c.id.eq(head.id), c.failedAt.isNull(), c.availableAt.lte(at), or(c.leasedUntil.isNull(), c.leasedUntil.lte(at))),
        limit: 1,
      });
      if (readyHead) return readyHead;
      waitingSet.add(key);
      if (waiting.length < waitingKeyLimit) waiting.push(key);
    }
    if (candidates.length === 0) return undefined;
    if (waiting.length >= waitingKeyLimit) {
      if (!checkedUnkeyed) {
        checkedUnkeyed = true;
        const [unkeyed] = await tx.appQueueMessages.findMany({
          where: c => and(c.failedAt.isNull(), c.orderingKey.isNull(), c.availableAt.lte(at), or(c.leasedUntil.isNull(), c.leasedUntil.lte(at))),
          orderBy: c => [c.availableAt.asc(), c.id.asc()],
          limit: 1,
        });
        if (unkeyed) return unkeyed;
      }
      if (candidates.length < pageSize || ++scanPages >= 32) return undefined;
      const last = candidates[candidates.length - 1];
      cursor = { availableAt: last.availableAt, id: last.id };
    } else if (candidates.length < pageSize) {
      return undefined;
    }
  }
}

/**
 * Claims one message for the caller's run. Two callers never claim the same message while its lease holds.
 *
 * A message whose lease has ended is a run that never settled, so it counts as a failed run: it waits like a
 * retry, or fails when no run is left.
 */
export async function claim(port: DatabasePort, now = Date.now()): Promise<QueueClaim | undefined> {
  const at = new Date(now).toISOString();
  return createDatabase(port).transaction(async tx => {
    const messages = tx.appQueueMessages;
    let unsettled = 0;
    for (;;) {
      const candidate = await readyMessage(tx, at);
      if (!candidate) return undefined;
      // The fence in the condition keeps two callers from settling or claiming the same row.
      const current: RowFilter = c => and(c.failedAt.isNull(), c.availableAt.lte(at), or(c.leasedUntil.isNull(), c.leasedUntil.lte(at)), c.fence.eq(candidate.fence));
      if (candidate.leasedUntil !== null) {
        if (unsettled === pageSize) return undefined;
        unsettled++;
        const exhausted = candidate.attempts >= candidate.maxRetries + 1;
        await messages.updateIf({ id: candidate.id }, current, exhausted
          ? { failedAt: at, leasedUntil: null, lastErrorCode: "lease_expired" }
          : { availableAt: new Date(now + retryDelayMs(candidate.attempts)).toISOString(), leasedUntil: null, lastErrorCode: "lease_expired" });
        continue;
      }
      const claimed = await messages.updateIf({ id: candidate.id }, current,
        { attempts: candidate.attempts + 1, fence: candidate.fence + 1, leasedUntil: new Date(now + leaseMs).toISOString() });
      if (claimed) {
        return { id: claimed.id, operation: claimed.operation, input: claimed.input, orderingKey: claimed.orderingKey,
          attempts: claimed.attempts, maxRetries: claimed.maxRetries, fence: claimed.fence, deadlineAt: now + runMs };
      }
    }
  });
}

/**
 * Settles a claimed run. `errorCode` is `null` when the operation completed.
 *
 * A failed message runs again after a fixed increasing wait until it has run `maxRetries` times after the first
 * run, then it is kept with its failure for {@link pruneFailed}. The result is `stale` when the lease has ended
 * or a later run owns the message, and nothing is changed then.
 */
export async function finish(port: DatabasePort, claim: QueueClaim, errorCode: string | null, now = Date.now()): Promise<FinishResult> {
  const at = new Date(now).toISOString();
  return createDatabase(port).transaction(async tx => {
    const messages = tx.appQueueMessages;
    const owned = await messages.updateIf({ id: claim.id }, c => and(c.fence.eq(claim.fence), c.leasedUntil.gt(at)), { fence: claim.fence });
    if (!owned) return "stale";
    if (errorCode === null) {
      await messages.delete({ id: claim.id });
      return "completed";
    }
    const code = errorCode.replaceAll("\0", "").slice(0, errorCodeLimit) || "failed";
    if (owned.attempts < owned.maxRetries + 1) {
      await messages.update({ id: claim.id }, {
        availableAt: new Date(now + retryDelayMs(owned.attempts)).toISOString(), leasedUntil: null, lastErrorCode: code });
      return "retried";
    }
    await messages.update({ id: claim.id }, { failedAt: at, leasedUntil: null, lastErrorCode: code });
    return "failed";
  });
}

/**
 * Gives a claimed message back for a run that never started, without counting it. Nothing changes when a later
 * run owns the message.
 */
export async function releaseClaim(port: DatabasePort, claim: QueueClaim): Promise<void> {
  await createDatabase(port).appQueueMessages.updateIf({ id: claim.id },
    c => and(c.fence.eq(claim.fence), c.leasedUntil.isNotNull()), { attempts: claim.attempts - 1, leasedUntil: null });
}

/** Deletes a failed message unless it was set to run again since it was read. */
async function removeFailed(tx: Database, id: string, failedAt: string | null): Promise<boolean> {
  if (failedAt === null) return false;
  if (!await tx.appQueueMessages.updateIf({ id }, c => c.failedAt.eq(failedAt), { failedAt })) return false;
  await tx.appQueueMessages.delete({ id });
  return true;
}

/** Removes the failed messages that were kept for longer than the retention time, oldest first. Returns how many. */
export async function pruneFailed(port: DatabasePort, now = Date.now()): Promise<number> {
  const before = new Date(now - retentionMs).toISOString();
  return createDatabase(port).transaction(async tx => {
    const messages = tx.appQueueMessages;
    const expired = await messages.findMany({
      where: c => c.failedAt.lte(before), orderBy: c => [c.failedAt.asc(), c.id.asc()], limit: pageSize,
    });
    let removed = 0;
    for (const { id, failedAt } of expired) {
      if (await removeFailed(tx, id, failedAt)) removed++;
    }
    return removed;
  });
}

/**
 * When the queue has to be read again, or `undefined` when it holds no message: the earliest time a waiting
 * message is available, a running one loses its lease, or a failed one has been kept long enough. Never before
 * `now`. A message waiting for an earlier one of its ordering key keeps the queue due.
 */
export async function pendingUntil(port: DatabasePort, now = Date.now()): Promise<number | undefined> {
  const messages = createDatabase(port).appQueueMessages;
  // Read an open row first so a run settling between reads cannot hide its message; then read the earliest
  // unleased message, earliest lease expiry, and earliest failed message without a 64-row blind spot.
  const [anyOpen] = await messages.findMany({ where: c => c.failedAt.isNull(), orderBy: c => c.availableAt.asc(), limit: 1 });
  const [waiting] = await messages.findMany({ where: c => and(c.failedAt.isNull(), c.leasedUntil.isNull()), orderBy: c => c.availableAt.asc(), limit: 1 });
  const [leased] = await messages.findMany({ where: c => and(c.failedAt.isNull(), c.leasedUntil.isNotNull()), orderBy: c => c.leasedUntil.asc(), limit: 1 });
  const [failed] = await messages.findMany({ where: c => c.failedAt.isNotNull(), orderBy: c => c.failedAt.asc(), limit: 1 });
  const times = [
    ...(anyOpen ? [Date.parse(anyOpen.leasedUntil ?? anyOpen.availableAt)] : []),
    ...(waiting ? [Date.parse(waiting.availableAt)] : []),
    ...(leased?.leasedUntil ? [Date.parse(leased.leasedUntil)] : []),
    ...(failed?.failedAt ? [Date.parse(failed.failedAt) + retentionMs] : []),
  ];
  return times.length ? Math.max(now, Math.min(...times)) : undefined;
}

/**
 * The error code {@link finish} records for the response of a run, or `null` when the operation completed:
 * the `error` of the response body, or `http_<status>` without one.
 */
export async function errorCodeOfResponse(response: Response): Promise<string | null> {
  if (response.ok) {
    // The body is read to its end so the host closes the run normally. A read error does not run it again.
    await response.arrayBuffer().catch(() => {});
    return null;
  }
  try {
    const body = await response.json() as { error?: unknown } | null;
    if (typeof body?.error === "string" && body.error !== "" && !body.error.includes("\0")) return body.error;
  } catch { /* Without a JSON body the status names the failure. */ }
  return `http_${response.status}`;
}

/** The error code {@link finish} records for a run that threw instead of responding. */
export function errorCodeOfThrown(error: unknown): "timeout" | "unavailable" {
  const name = (error as { name?: unknown } | null | undefined)?.name;
  return name === "TimeoutError" || name === "AbortError" ? "timeout" : "unavailable";
}

/**
 * Lists failed messages, newest first. A `before` message ends the page before it, so the caller pages with
 * the last message of the previous page.
 */
export async function listFailed(port: DatabasePort, page: { before?: { failedAt: string; id: string }; limit: number }): Promise<FailedQueueMessage[]> {
  const { before, limit } = page;
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 500) throw new Error("A queue page holds 1 to 500 messages.");
  const rows = await createDatabase(port).appQueueMessages.findMany({
    where: c => and(c.failedAt.isNotNull(), ...(before
      ? [or(c.failedAt.lt(before.failedAt), and(c.failedAt.eq(before.failedAt), c.id.lt(before.id)))] : [])),
    orderBy: c => [c.failedAt.desc(), c.id.desc()], limit,
  });
  return rows.map(row => ({ id: row.id, operation: row.operation, failedAt: row.failedAt ?? "", attempts: row.attempts,
    errorCode: row.lastErrorCode ?? "", orderingKey: row.orderingKey ?? "" }));
}

/** Finds the failed messages a target names, at most `targetLimit` of the oldest ones. */
async function failedRows(tx: Database, target: FailedTarget): Promise<AppQueueMessagesRow[]> {
  if (target === null || typeof target !== "object" || ("ids" in target) === ("all" in target)) throw new Error(invalidTarget);
  if (!("ids" in target)) {
    if (target.all !== true) throw new Error(invalidTarget);
    return tx.appQueueMessages.findMany({
      where: c => c.failedAt.isNotNull(), orderBy: c => [c.failedAt.asc(), c.id.asc()], limit: targetLimit,
    });
  }
  if (!Array.isArray(target.ids)) throw new Error(invalidTarget);
  const ids = [...new Set(target.ids)];
  if (ids.length > targetLimit) throw new Error(invalidTarget);
  return tx.appQueueMessages.findMany({
    where: c => and(c.failedAt.isNotNull(), c.id.isIn(ids)),
    orderBy: c => [c.failedAt.asc(), c.id.asc()], limit: targetLimit,
  });
}

/**
 * Sets failed messages to run again with the same ID and as many runs as when they were stored. Each one
 * moves behind every other message of its ordering key. Returns how many messages changed.
 */
export async function retryFailed(port: DatabasePort, target: FailedTarget, now = Date.now()): Promise<number> {
  const at = new Date(now).toISOString();
  return changeFailed(port, target, async (tx, row) => {
    let createdAt = at;
    if (row.orderingKey !== null) {
      const [latest] = await tx.appQueueMessages.findMany({
        where: c => and(c.orderingKey.eq(row.orderingKey!), c.failedAt.isNull()),
        orderBy: c => c.createdAt.desc(),
        limit: 1,
      });
      if (latest) {
        createdAt = new Date(Math.max(now, Date.parse(latest.createdAt) + 1)).toISOString();
      }
    }
    return Boolean(await tx.appQueueMessages.updateIf({ id: row.id },
      c => c.failedAt.isNotNull(), { attempts: 0, failedAt: null, availableAt: at, createdAt, leasedUntil: null, lastErrorCode: null }));
  });
}

/** Deletes failed messages. Returns how many messages were deleted. */
export async function deleteFailed(port: DatabasePort, target: FailedTarget): Promise<number> {
  return changeFailed(port, target, (tx, { id, failedAt }) => removeFailed(tx, id, failedAt));
}

/**
 * Changes the failed messages a target names, one page at a time when the target is every failed message.
 * Returns how many messages `change` reports as changed.
 */
async function changeFailed(port: DatabasePort, target: FailedTarget,
  change: (tx: Database, row: AppQueueMessagesRow) => Promise<boolean>): Promise<number> {
  let changed = 0;
  for (;;) {
    let page = 0;
    const read = await createDatabase(port).transaction(async tx => {
      const rows = await failedRows(tx, target);
      for (const row of rows) {
        if (await change(tx, row)) changed++, page++;
      }
      return rows.length;
    });
    if (!("all" in target) || read < targetLimit || page === 0) return changed;
  }
}
