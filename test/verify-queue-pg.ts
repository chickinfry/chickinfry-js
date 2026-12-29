import {strict as assert} from "node:assert";
import {spawnSync} from "node:child_process";
import {randomBytes} from "node:crypto";
import {createRequire} from "node:module";
import {createDatabase} from "../src/queue/private/database.js";
import type {DatabasePort} from "../src/queue/private/database.js";
import {claim, deleteFailed, enqueue, finish, pruneFailed, retryFailed} from "../src/queue/runtime.js";
import {waitForPostgres} from "./postgres-startup.js";

// Runs the changes of failed queue messages against a real PostgreSQL 17, because which rows they lock and in
// which order is what these checks are about. Needs the pg driver from internal/database and either Docker,
// to start one throwaway container, or CHIK_TEST_PG_URL naming a disposable server, on which one database is
// created and dropped. Build with esbuild --bundle --platform=node --format=esm, then run with node.
// eslint-disable-next-line @typescript-eslint/no-require-imports
const pg = createRequire(new URL("../internal/database/package.json", import.meta.url))("pg") as {
  Client: new (options: {connectionString: string}) => PgClient;
  types: {setTypeParser(oid: number, parse: (value: string) => string): void};
};
interface PgClient {
  query(text: string, values?: readonly unknown[]): Promise<{rows: Record<string, unknown>[]}>;
  connect(): Promise<void>;
  end(): Promise<void>;
}
// The adapters hand timestamps to the runtime as text.
pg.types.setTypeParser(1184, value => value);

let serverURL = process.env.CHIK_TEST_PG_URL;
let container: string | undefined;
if (!serverURL) {
  if (spawnSync("docker", ["info"], {encoding: "utf8"}).status !== 0) {
    if (process.env.CI && process.env.CI !== "false" && process.env.CI !== "0") {
      console.error("QUEUE_PG_FAILED docker is not available in CI");
      process.exit(1);
    }
    console.log("QUEUE_PG_SKIPPED docker is not available");
    process.exit(0);
  }
  const password = randomBytes(12).toString("hex");
  container = "chik-queue-pg-" + randomBytes(6).toString("hex");
  const run = spawnSync("docker", ["run", "-d", "--pull=never", "--name", container, "-p", "127.0.0.1::5432",
    "-e", "POSTGRES_PASSWORD=" + password, "postgres:17-alpine"], {encoding: "utf8"});
  assert.equal(run.status, 0, run.stderr);
  process.on("exit", () => { spawnSync("docker", ["rm", "-f", "-v", container!]); });
  const port = spawnSync("docker", ["port", container, "5432"], {encoding: "utf8"}).stdout.trim().split(":").at(-1);
  serverURL = `postgres://postgres:${password}@127.0.0.1:${port}/postgres`;
  await waitForPostgres(container, password, async () => {
    const client = new pg.Client({connectionString: serverURL!});
    try { await client.connect(); await client.query("select 1"); return true; }
    catch { return false; }
    finally { await client.end().catch(() => {}); }
  });
}

const clients: PgClient[] = [];
async function connect(connectionString: string): Promise<PgClient> {
  const client = new pg.Client({connectionString});
  await client.connect();
  clients.push(client);
  return client;
}

const server = await connect(serverURL);
const name = "chik_queue_" + randomBytes(6).toString("hex");
await server.query(`create database ${name}`);
const url = new URL(serverURL);
url.pathname = "/" + name;

/** Called after a statement of a transaction, so a check can hold a transaction between two statements. */
type After = (sql: string, rows: readonly unknown[]) => Promise<void>;

async function port(after?: After): Promise<DatabasePort> {
  const client = await connect(url.toString());
  const query = async (sql: string, params: readonly unknown[]) => (await client.query(sql, params)).rows;
  return {
    query,
    async transaction(work) {
      await client.query("begin");
      try {
        const result = await work({
          query: async (sql, params) => {
            const rows = await query(sql, params);
            await after?.(sql, rows);
            return rows;
          },
          transaction() { throw new Error("Nested transactions are not supported."); },
        });
        await client.query("commit");
        return result;
      } catch (error) {
        await client.query("rollback");
        throw error;
      }
    },
  };
}

const admin = await connect(url.toString());
// The table the product's migration creates for queued operations, with the indexes these changes can use.
for (const sql of [
  `create table app_queue_messages (id uuid primary key, operation text not null, input text not null,
    content_hash text not null, idempotency_key text unique, ordering_key text,
    send_seq bigint generated always as identity, max_retries integer not null, attempts integer not null,
    fence integer not null, available_at timestamptz not null, leased_until timestamptz, failed_at timestamptz,
    last_error_code text, created_at timestamptz not null)`,
  "create index on app_queue_messages (failed_at, id)",
  "create index on app_queue_messages (available_at, id)",
  "create index on app_queue_messages (ordering_key, send_seq, id)",
]) await admin.query(sql);

/** Stops the transaction after the first statement `when` names, until `release` is called. */
function gate(when: (sql: string, rows: readonly unknown[]) => boolean) {
  let reach!: () => void, release!: () => void, fired = false;
  const reached = new Promise<void>(resolve => { reach = resolve; });
  const released = new Promise<void>(resolve => { release = resolve; });
  const after: After = async (sql, rows) => {
    if (fired || !when(sql, rows)) return;
    fired = true;
    reach();
    await released;
  };
  return {after, reached, release};
}

/** Returns once `work` has settled or a session of this database waits for a lock. */
async function settledOrWaiting(work: Promise<unknown>): Promise<void> {
  let settled = false;
  void work.then(() => { settled = true; }, () => { settled = true; });
  for (const deadline = Date.now() + 10_000; !settled;) {
    const {rows} = await admin.query("select 1 from pg_stat_activity where datname = current_database() and wait_event_type = 'Lock'");
    if (rows.length > 0) return;
    assert.ok(Date.now() < deadline, "the other call neither finished nor waited");
    await new Promise(resolve => setTimeout(resolve, 10));
  }
}

/** Runs `second` while `first` is held after the statement its gate names, and requires both to succeed. */
async function interleave<A, B>(held: ReturnType<typeof gate>, first: Promise<A>, second: () => Promise<B>): Promise<[A, B]> {
  await held.reached;
  const other = second();
  await settledOrWaiting(other);
  held.release();
  const [a, b] = await Promise.allSettled([first, other]);
  const failures = [a, b].flatMap(result => result.status === "rejected" ? [(result.reason as {code?: string}).code ?? String(result.reason)] : []);
  assert.deepEqual(failures, [], "both calls succeed");
  return [(a as PromiseFulfilledResult<A>).value, (b as PromiseFulfilledResult<B>).value];
}

const failedAt = Date.now() - 60_000;

async function retryBesideNewGeneration(replace: boolean): Promise<void> {
  await admin.query("truncate app_queue_messages");
  const setup = await port();
  const message = {operation: "probe.run", input: {version: 1}, retries: 0, idempotencyKey: "k", orderingKey: "o"};
  const {id} = await enqueue(setup, message, failedAt) as {id: string};
  await finish(setup, (await claim(setup, failedAt))!, "boom", failedAt);

  const held = gate((sql, rows) => sql.startsWith("select") && rows.length > 0);
  const first = retryFailed(await port(held.after), {ids: [id]}, failedAt);
  // The other caller runs the message again, or replaces it, and fails it in the same millisecond.
  const other = await port();
  const [, claimed] = await interleave(held, first, async () => {
    if (replace) {
      await deleteFailed(other, {ids: [id]});
      await enqueue(other, {...message, input: {version: 2}}, failedAt);
    } else {
      await retryFailed(other, {ids: [id]}, failedAt);
    }
    const next = (await claim(other, failedAt))!;
    await finish(other, next, "boom", failedAt);
    return next;
  });
  const stored = (await createDatabase(setup).appQueueMessages.findById({id}))!;
  assert.deepEqual({fence: stored.fence, input: stored.input}, {fence: claimed.fence, input: claimed.input},
    "the newest run of the message survives");
}

/** `pruneFailed` as released before failed rows were locked ahead of their change: one row at a time, oldest first. */
async function releasedPrune(target: DatabasePort, now: number): Promise<number> {
  return createDatabase(target).transaction(async tx => {
    const before = new Date(now - 7 * 24 * 60 * 60_000).toISOString();
    const rows = await tx.appQueueMessages.findMany({
      where: c => c.failedAt.lte(before), orderBy: c => [c.failedAt.asc(), c.id.asc()], limit: 64,
    });
    let removed = 0;
    for (const {id, failedAt: at} of rows) {
      if (!await tx.appQueueMessages.updateIf({id}, c => c.failedAt.eq(at!), {failedAt: at})) continue;
      await tx.appQueueMessages.delete({id});
      removed++;
    }
    return removed;
  });
}

const rows = 20;
/** Expired failed rows stored newest first, so a change in storage order locks against the age order. */
async function seedExpired(now: number): Promise<void> {
  await admin.query("truncate app_queue_messages");
  await admin.query(`insert into app_queue_messages (id, operation, input, content_hash, ordering_key, max_retries,
      attempts, fence, available_at, failed_at, created_at)
    select gen_random_uuid(), 'probe.run', '{}', 'h', 'o', 0, 1, 1, $1::timestamptz, $1::timestamptz - n * interval '1 second', $1::timestamptz
    from generate_series(0, $2::int - 1) n order by n`, [new Date(now - 8 * 24 * 60 * 60_000).toISOString(), rows]);
}

const day = 24 * 60 * 60_000;
const changes = {
  delete: (target: DatabasePort) => deleteFailed(target, {all: true}),
  // A caller whose clock is behind still counts these rows as retained.
  retry: (target: DatabasePort) => retryFailed(target, {all: true}, Date.now() - 2 * day),
};

async function besidePrune(change: keyof typeof changes, prune: typeof releasedPrune, pruneFirst: boolean): Promise<void> {
  const now = Date.now();
  await seedExpired(now);
  let changed: number, pruned: number;
  if (pruneFirst) {
    // Held once it has locked the oldest row.
    const held = gate(sql => sql.startsWith("update"));
    const first = prune(await port(held.after), now);
    const other = await port();
    [pruned, changed] = await interleave(held, first, () => changes[change](other));
  } else {
    // Held once it has locked rows, whether by a locking read or by its first change.
    const held = gate((sql, found) => found.length > 0 && (/^(update|delete|with) /.test(sql) || sql.endsWith(" for update")));
    const first = changes[change](await port(held.after));
    const other = await port();
    [changed, pruned] = await interleave(held, first, () => prune(other, now));
  }
  assert.equal(changed + pruned, rows, "every row is changed once");
  const {rows: [left]} = await admin.query("select count(*)::int as total, count(failed_at)::int as failed from app_queue_messages");
  assert.deepEqual(left, {total: change === "delete" ? 0 : changed, failed: 0});
}

/**
 * A retry runs where memory and one request are small, so inputs must stay in the database. The bytes are what
 * crosses the port, which does not depend on the runtime that measures them.
 */
async function retryLeavesInputsInTheDatabase(): Promise<void> {
  await admin.query("truncate app_queue_messages");
  const count = 1000, inputBytes = 16 * 1024;
  // Stored in an order unrelated to the age of the failures, with one ordering key for every other message.
  await admin.query(`insert into app_queue_messages (id, operation, input, content_hash, ordering_key, max_retries,
      attempts, fence, available_at, failed_at, created_at)
    select gen_random_uuid(), 'probe.run', '{"v":"' || repeat('x', $3::int) || '","n":' || n || '}', 'h' || n,
      case when n % 2 = 0 then 'o' end, 0, 1, 1, $1::timestamptz, $1::timestamptz + n * interval '1 millisecond', $1::timestamptz
    from generate_series(0, $2::int - 1) n order by md5(n::text)`, [new Date(failedAt - 60_000).toISOString(), count, inputBytes]);
  const stored = "select id, md5(input) as input, fence from app_queue_messages order by id";
  const {rows: before} = await admin.query(stored);
  const target = await port();
  let largest = 0;
  const measured: DatabasePort = {
    query: target.query,
    transaction: work => target.transaction(tx => work({
      ...tx,
      query: async (sql, params) => {
        const rows = await tx.query(sql, params);
        largest = Math.max(largest, Buffer.byteLength(sql + JSON.stringify(params)), Buffer.byteLength(JSON.stringify(rows)));
        return rows;
      },
    })),
  };
  assert.equal(await retryFailed(measured, {all: true}), count);
  assert.ok(largest < 256 * 1024, `a statement or its rows took ${largest} bytes`);
  assert.deepEqual((await admin.query(stored)).rows, before, "IDs, inputs and fences survive");
  const {rows: order} = await admin.query(`select split_part(content_hash, 'h', 2)::int as n from app_queue_messages
    where ordering_key is not null order by send_seq`);
  assert.deepEqual(order.map(row => row.n), Array.from({length: count / 2}, (_, index) => index * 2), "oldest failure runs first");
}

const checks: [string, () => Promise<void>][] = [
  ["retry leaves large inputs in the database", retryLeavesInputsInTheDatabase],
  ["retry keeps a run stored while it was waiting", () => retryBesideNewGeneration(false)],
  ["retry keeps a message replaced while it was waiting", () => retryBesideNewGeneration(true)],
  ...(["delete", "retry"] as const).flatMap((change): [string, () => Promise<void>][] => [
    [`released pruneFailed, then ${change}`, () => besidePrune(change, releasedPrune, true)],
    [`pruneFailed, then ${change}`, () => besidePrune(change, (target, now) => pruneFailed(target, now), true)],
    [`${change}, then pruneFailed`, () => besidePrune(change, (target, now) => pruneFailed(target, now), false)],
  ]),
];

let failed = 0;
for (const [title, check] of checks) {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const stuck = new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error("did not finish")), 20_000); });
  try {
    await Promise.race([check(), stuck]);
    console.log("ok - " + title);
  } catch (error) {
    failed++;
    console.log("not ok - " + title + ": " + (error as Error).message.split("\n").join(" "));
    // A transaction that is still held cannot be taken back, so the remaining checks would wait on it.
    if ((error as Error).message === "did not finish") break;
  } finally { clearTimeout(timer); }
}
for (const client of clients.slice(1)) await client.end().catch(() => {});
await server.query(`drop database ${name} with (force)`).catch(() => {});
await server.end();
console.log(failed === 0 ? `QUEUE_PG_OK ${checks.length}` : "QUEUE_PG_FAILED");
process.exit(failed === 0 ? 0 : 1);
