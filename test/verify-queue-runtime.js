import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { claim, deleteFailed, enqueue, errorCodeOfResponse, errorCodeOfThrown, finish, listFailed, pendingUntil, pruneFailed, releaseClaim, retryFailed } from "@chickinfry/chickinfry/queue/runtime";

// Stores rows by primary key and answers the insert, insert-if-absent and lookup statements the ORM sends.
// The memory port assigns send_seq on insert, as the identity column does in PostgreSQL.
function memory() {
  const rows = new Map();
  let seq = 0;
  return {
    rows,
    async query(sql, params) {
      const insert = /^insert into \S+ \(([^)]*)\) values/.exec(sql);
      if (insert) {
        const row = Object.fromEntries(insert[1].split(", ").map((column, index) => [column.replaceAll('"', ""), params[index]]));
        if (rows.has(row.id)) {
          if (sql.includes("on conflict")) return [];
          throw Object.assign(new Error("duplicate key"), {code: "23505"});
        }
        if (!Object.hasOwn(row, "send_seq")) row.send_seq = ++seq;
        rows.set(row.id, row);
        return [row];
      }
      if (sql.startsWith("select")) return rows.has(params[0]) ? [rows.get(params[0])] : [];
      throw new Error(`Unexpected statement: ${sql}`);
    },
    transaction() { throw new Error("Unexpected transaction"); },
  };
}

const message = {operation: "catalog.reindex", input: {item_name: "a"}, retries: 2};

test("rejects messages the generated runtime cannot send", async () => {
  const port = memory();
  const circular = {};
  circular.self = circular;
  for (const invalid of [
    null, [], {...message, operation: ""}, {...message, operation: "catalog\0.reindex"},
    {...message, input: []}, {...message, input: new Date()}, {...message, input: {toJSON() { return "x"; }}},
    {...message, input: {toJSON() { return undefined; }}}, {...message, input: {count: 1n}}, {...message, input: circular},
    {...message, retries: 11}, {...message, retries: 1.5},
    {...message, delayMs: -1}, {...message, delayMs: 1e300},
    {...message, idempotencyKey: ""}, {...message, idempotencyKey: "k\0"},
    {...message, orderingKey: "k".repeat(256)}, {...message, orderingKey: "o\0"},
  ]) {
    assert.deepEqual(await enqueue(port, invalid), {error: "invalid_argument"});
  }
  assert.equal(port.rows.size, 0);
});

test("stores a delayed message with its retries", async () => {
  const port = memory();
  const now = Date.UTC(2026, 11, 9);
  const {id} = await enqueue(port, {...message, delayMs: 300_000, orderingKey: "o"}, now);
  const row = port.rows.get(id);
  assert.deepEqual([row.input, row.max_retries, row.available_at, row.ordering_key, row.idempotency_key, row.attempts],
    ['{"item_name":"a"}', 2, new Date(now + 300_000).toISOString(), "o", null, 0]);
});

test("a repeated idempotency key returns the first ID and refuses different content", async () => {
  const port = memory();
  const first = await enqueue(port, {operation: "catalog.reindex", input: {b: 2, a: {d: 4, c: 3}, list: [{y: 1, x: 2}]}, retries: 2, idempotencyKey: "k"});
  assert.match(first.id, /^[0-9a-f]{8}-[0-9a-f]{4}-8[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  assert.deepEqual(await enqueue(port, {operation: "catalog.reindex", input: {a: {c: 3, d: 4}, list: [{x: 2, y: 1}], b: 2}, retries: 2, idempotencyKey: "k"}), first);
  assert.deepEqual(await enqueue(port, {operation: "catalog.reindex", input: {b: 2, a: {d: 4, c: 3}, list: [{y: 1, x: 2}]}, retries: 3, idempotencyKey: "k"}), {error: "conflict"});
  assert.notEqual((await enqueue(port, {...message, idempotencyKey: "other"})).id, first.id);
  assert.equal(port.rows.size, 2);
});

test("a run's response or thrown value becomes the recorded error code", async () => {
  assert.equal(await errorCodeOfResponse(Response.json({ok: true})), null);
  assert.equal(await errorCodeOfResponse(Response.json({error: "conflict"}, {status: 409})), "conflict");
  assert.equal(await errorCodeOfResponse(Response.json({error: "bad\0code"}, {status: 500})), "http_500");
  assert.equal(await errorCodeOfResponse(new Response("upstream", {status: 502})), "http_502");
  assert.equal(await errorCodeOfResponse(Response.json(null, {status: 500})), "http_500");
  assert.equal(errorCodeOfThrown(new DOMException("deadline", "TimeoutError")), "timeout");
  assert.equal(errorCodeOfThrown(new TypeError("stopped")), "unavailable");
});

test("pendingUntil evaluates every wake source in a single query and decodes nullable timestamps", async () => {
  const now = Date.UTC(2026, 11, 9);
  const queries = [];
  let rowResult = {available: null, leased: null, failed: null};
  const port = {
    async query(sql, params) {
      queries.push({sql, params});
      return [rowResult];
    },
    transaction() { throw new Error("Unexpected transaction"); },
  };
  assert.equal(await pendingUntil(port, now), undefined);
  assert.equal(queries.length, 1);
  assert.match(queries[0].sql, /not exists/i);
  assert.deepEqual(queries[0].params, []);
  rowResult = {available: "2026-12-09 00:05:00+00", leased: "2026-12-09 00:01:00+00", failed: "2026-12-09 00:00:00+00"};
  assert.equal(await pendingUntil(port, now), now + 60_000);
  assert.equal(queries.length, 2);
  rowResult = {available: "2026-12-08 23:59:00+00", leased: null, failed: null};
  assert.equal(await pendingUntil(port, now), now);
  assert.equal(queries.length, 3);
});

const url = process.env.CHIK_TEST_DATABASE_URL;
const minute = 60_000;
const day = 24 * 60 * minute;

test("failed-message retention uses the same boundary for listing, both retry targets, and pruning", async t => {
  for (const all of [false, true]) {
    await t.test(all ? "all" : "ids", async t => {
      const sql = new DatabaseSync(":memory:");
      t.after(() => sql.close());
      sql.exec("create table app_queue_messages (send_seq integer primary key, id text unique, operation text, input text, content_hash text," +
        " idempotency_key text, ordering_key text, max_retries integer, attempts integer, fence integer, available_at text," +
        " leased_until text, failed_at text, last_error_code text, created_at text)");
      const port = {
        async query(statement, params) {
          const query = sql.prepare(statement.replaceAll('"public".', "").replace(/\$(\d+)/g, "?$1"));
          return query.all(Object.fromEntries(params.map((value, index) => [String(index + 1), value])));
        },
        async transaction(work) {
          sql.exec("begin");
          try {
            const result = await work(port);
            sql.exec("commit");
            return result;
          } catch (error) {
            sql.exec("rollback");
            throw error;
          }
        },
      };
      const now = Date.UTC(2026, 11, 9);
      const cutoff = now - 7 * day;
      const ids = [];
      for (const offset of [-1, 0, 1, ...Array(65).fill(-2)]) {
        const {id} = await enqueue(port, {...message, retries: 0}, cutoff + offset);
        await port.query("update app_queue_messages set failed_at = $1, attempts = 1, last_error_code = 'failed' where id = $2",
          [new Date(cutoff + offset).toISOString(), id]);
        ids.push(id);
      }
      assert.deepEqual((await listFailed(port, {limit: 10}, now)).map(({id}) => id), [ids[2]]);
      assert.equal(await retryFailed(port, all ? {all: true} : {ids: ids.slice(0, 3)}, now), 1);
      assert.deepEqual((await port.query("select id from app_queue_messages where failed_at is null", [])).map(({id}) => id), [ids[2]]);
      // One call removes one page; the queue stays due until the rest is gone.
      let statements = 0, transactions = 0;
      const counted = {
        query: (...args) => { statements++; return port.query(...args); },
        transaction: work => { transactions++; return port.transaction(() => work(counted)); },
      };
      assert.equal(await pruneFailed(counted, now), 64);
      assert.equal(transactions, 1);
      assert.equal(statements, 1 + 2 * 64);
      assert.equal(await pendingUntil(port, now), now);
      assert.equal(await pruneFailed(port, now), 3);
      assert.equal(await pruneFailed(port, now), 0);
      assert.deepEqual((await port.query("select id from app_queue_messages", [])).map(({id}) => id), [ids[2]]);
    });
  }
});

// The same columns, types and indexes as the queue schema the compiler owns, send_seq included.
async function queue(t) {
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url);
  await port.query("drop table if exists app_queue_messages", []);
  await port.query("create table app_queue_messages (id uuid primary key, operation text not null, input text not null, content_hash text not null," +
    " idempotency_key text unique, ordering_key text, send_seq bigint generated always as identity not null, max_retries integer not null, attempts integer not null, fence integer not null," +
    " available_at timestamptz not null, leased_until timestamptz, failed_at timestamptz, last_error_code text, created_at timestamptz not null)", []);
  for (const [name, columns] of [["app_queue_messages_available", "(available_at, id)"],
    ["app_queue_messages_ordering", "(ordering_key, send_seq, id)"], ["app_queue_messages_failed", "(failed_at, id)"]]) {
    await port.query("create index " + name + " on app_queue_messages " + columns, []);
  }
  t.after(async () => {
    await port.query("drop table if exists app_queue_messages", []);
    await port.close();
  });
  return port;
}

const row = async (port, id) => (await port.query(
  "select attempts, fence, available_at, leased_until, failed_at, last_error_code, created_at, send_seq from app_queue_messages where id = $1", [id]))[0];
const count = async port => (await port.query("select count(*)::int as count from app_queue_messages", []))[0].count;

// Counts every SQL statement issued through a port, including statements inside transactions.
function countQueries(port) {
  let count = 0;
  const wrap = target => ({
    query(sql, params) {
      count++;
      return target.query(sql, params);
    },
    transaction(work) {
      return target.transaction(tx => work(wrap(tx)));
    },
  });
  return {
    port: wrap(port),
    reset() {
      const value = count;
      count = 0;
      return value;
    },
  };
}

test("a claimed message runs once and is deleted when it completes", {skip: !url, timeout: 120000}, async t => {
  const port = await queue(t);
  const now = Date.UTC(2026, 11, 9);
  const {id} = await enqueue(port, {...message, orderingKey: "o"}, now);
  const claimed = await claim(port, now);
  assert.deepEqual(claimed, {id, operation: "catalog.reindex", input: '{"item_name":"a"}', orderingKey: "o",
    attempts: 1, maxRetries: 2, fence: 1, deadlineAt: now + 30_000});
  const stored = await row(port, id);
  assert.deepEqual([stored.attempts, stored.fence, Date.parse(stored.leased_until)], [1, 1, now + 60_000]);
  // A message holds its lease for one run.
  assert.equal(await claim(port, now), undefined);
  assert.equal(await finish(port, claimed, null, now + 1000), "completed");
  assert.equal(await count(port), 0);
  assert.equal(await pendingUntil(port, now), undefined);
});

test("a failed message waits longer before each new run and is kept after its last run", {skip: !url, timeout: 120000}, async t => {
  const port = await queue(t);
  let now = Date.UTC(2026, 11, 9);
  const {id} = await enqueue(port, {...message, input: {}}, now);
  assert.equal(await finish(port, await claim(port, now), "operation_failed", now), "retried");
  let stored = await row(port, id);
  assert.deepEqual([Date.parse(stored.available_at), stored.leased_until, stored.failed_at, stored.last_error_code],
    [now + minute, null, null, "operation_failed"]);
  // Nothing runs before the wait has passed.
  assert.equal(await claim(port, now + minute - 1), undefined);
  now += minute;
  assert.equal((await claim(port, now)).attempts, 2);
  assert.equal(await finish(port, {id, fence: 2}, "operation_failed", now), "retried");
  now += 2 * minute;
  assert.equal((await claim(port, now)).attempts, 3);
  assert.equal(await finish(port, {id, fence: 3}, "operation_failed", now), "failed");
  stored = await row(port, id);
  assert.deepEqual([stored.attempts, stored.fence, stored.leased_until, Date.parse(stored.failed_at), stored.last_error_code],
    [3, 3, null, now, "operation_failed"]);
  assert.equal(await claim(port, now + 10 * day), undefined);
  assert.equal(await pendingUntil(port, now), now + 7 * day);
  // A message that is not due yet moves the next read to its own time, not to now.
  await enqueue(port, {...message, delayMs: 3 * day}, now);
  assert.equal(await pendingUntil(port, now), now + 3 * day);
});

test("messages of one ordering key wait for the earlier one until it has failed", {skip: !url, timeout: 120000}, async t => {
  const port = await queue(t);
  let now = Date.UTC(2026, 11, 9);
  const first = await enqueue(port, {operation: "a", input: {}, retries: 1, orderingKey: "account"}, now);
  const second = await enqueue(port, {operation: "b", input: {}, retries: 0, orderingKey: "account"}, now + 1);
  const other = await enqueue(port, {operation: "c", input: {}, retries: 0, orderingKey: "other"}, now + 2);
  const at = now + 3;
  const a = await claim(port, at);
  assert.equal(a.id, first.id);
  // The next message of the key waits, so the turn takes a message of another key.
  const b = await claim(port, at);
  assert.equal(b.id, other.id);
  assert.equal(await claim(port, at), undefined);
  assert.equal(await finish(port, b, null, at), "completed");
  assert.equal(await finish(port, a, "operation_failed", at), "retried");
  // The earlier message waiting for its retry keeps the next one waiting too.
  assert.equal(await claim(port, at), undefined);
  now = at + minute;
  const again = await claim(port, now);
  assert.equal(again.id, first.id);
  assert.equal(await finish(port, again, "operation_failed", now), "failed");
  const c = await claim(port, now);
  assert.equal(c.id, second.id);
  assert.equal(await finish(port, c, null, now), "completed");
  // The earlier message is kept with its failure.
  assert.deepEqual((await listFailed(port, {limit: 10}, now)).map(({id}) => id), [first.id]);
});

test("a run whose lease has ended counts as failed and cannot settle over a later run", {skip: !url, timeout: 120000}, async t => {
  const port = await queue(t);
  let now = Date.UTC(2026, 11, 9);
  const {id} = await enqueue(port, message, now);
  const first = await claim(port, now);
  assert.equal(await finish(port, first, null, now + 60_000), "stale");
  now += 60_000;
  // The run that never settled waits like a failed run, so it is not claimed again yet.
  assert.equal(await claim(port, now), undefined);
  assert.deepEqual([Date.parse((await row(port, id)).available_at), (await row(port, id)).last_error_code], [now + minute, "lease_expired"]);
  now += minute;
  const second = await claim(port, now);
  assert.deepEqual([second.attempts, second.fence], [2, 2]);
  assert.equal(await finish(port, first, null, now), "stale");
  assert.equal(await finish(port, second, null, now), "completed");
  assert.equal(await count(port), 0);

  const {id: last} = await enqueue(port, {operation: "a", input: {}, retries: 0}, now);
  await claim(port, now);
  now += 60_000;
  // No run is left, so the unsettled message is kept as failed.
  assert.equal(await claim(port, now), undefined);
  const kept = await row(port, last);
  assert.deepEqual([kept.failed_at === null, kept.last_error_code], [false, "lease_expired"]);
});

test("two consumers never claim the same message", {skip: !url, timeout: 120000}, async t => {
  const port = await queue(t);
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const other = createPostgresPort(url);
  t.after(() => other.close());
  const now = Date.UTC(2026, 11, 9);
  for (let index = 0; index < 20; index++) await enqueue(port, message, now);
  const claims = await Promise.all([
    ...Array.from({length: 10}, () => claim(port, now)),
    ...Array.from({length: 10}, () => claim(other, now)),
  ]);
  assert.equal(new Set(claims.map(claimed => claimed.id)).size, 20);
  assert.equal(await claim(port, now), undefined);
});

test("a run that never started gives its message back without counting it", {skip: !url, timeout: 120000}, async t => {
  const port = await queue(t);
  const now = Date.UTC(2026, 11, 9);
  const {id} = await enqueue(port, {...message, retries: 0}, now);
  const first = await claim(port, now);
  await releaseClaim(port, first);
  const second = await claim(port, now);
  assert.deepEqual([second.id, second.attempts, second.fence], [id, 1, 2]);
  // The earlier claim no longer owns the message.
  await releaseClaim(port, first);
  assert.equal((await row(port, id)).attempts, 1);
  await assert.rejects(retryFailed(port, undefined), /failed-message target/);
  await assert.rejects(retryFailed(port, {ids: id}), /failed-message target/);
  await assert.rejects(retryFailed(port, {ids: [id], all: true}), /failed-message target/);
});

test("a run that settles while the queue is read keeps the queue due", {skip: !url, timeout: 120000}, async t => {
  const port = await queue(t);
  const now = Date.UTC(2026, 11, 9);
  await enqueue(port, message, now);
  const claimed = await claim(port, now);
  let reads = 0;
  // The run settles right after the first read of the queue.
  const settling = new Proxy(port, {get(target, name) {
    if (name !== "query") return Reflect.get(target, name).bind(target);
    return async (...args) => {
      const rows = await target.query(...args);
      if (reads++ === 0) assert.equal(await finish(port, claimed, "operation_failed", now), "retried");
      return rows;
    };
  }});
  assert.equal(await pendingUntil(settling, now), now + 60_000);
});

test("failed messages are removed seven days after they failed", {skip: !url, timeout: 120000}, async t => {
  const port = await queue(t);
  const now = Date.UTC(2026, 11, 9);
  const kept = [];
  for (const ago of [9, 6, 8]) {
    const at = now - ago * day;
    const {id} = await enqueue(port, {...message, input: {}, retries: 0}, at);
    assert.equal(await finish(port, await claim(port, at), "operation_failed", at), "failed");
    kept.push(id);
  }
  assert.equal(await pruneFailed(port, now - 3 * day), 0);
  assert.equal(await pruneFailed(port, now), 2);
  assert.deepEqual((await listFailed(port, {limit: 10}, now)).map(({id}) => id), [kept[1]]);
  assert.equal(await pendingUntil(port, now), now + day);
  assert.equal(await pruneFailed(port, now + day - 1), 0);
  assert.equal(await pruneFailed(port, now + day), 1);
  assert.equal(await pendingUntil(port, now + day), undefined);
});

test("failed messages can be listed, run again behind their key, and deleted", {skip: !url, timeout: 120000}, async t => {
  const port = await queue(t);
  let now = Date.UTC(2026, 11, 9);
  const sent = [];
  for (const [operation, orderingKey] of [["a", "k"], ["b", "k"], ["c", "k2"], [null, null]]) {
    const {id} = await enqueue(port, {operation: operation ?? "d", input: {}, retries: 0, orderingKey}, now);
    assert.equal(await finish(port, await claim(port, now), operation ? "operation_failed" : null, now), operation ? "failed" : "completed");
    sent.push(id);
    now += 1000;
  }
  // d completed, so only a, b and c are failed, newest first.
  const page = await listFailed(port, {limit: 2}, now);
  assert.deepEqual(page.map(({id, operation, attempts, errorCode, orderingKey}) => [id, operation, attempts, errorCode, orderingKey]),
    [[sent[2], "c", 1, "operation_failed", "k2"], [sent[1], "b", 1, "operation_failed", "k"]]);
  assert.deepEqual((await listFailed(port, {limit: 2, before: {failedAt: page[1].failedAt, id: page[1].id}}, now)).map(({id}) => id), [sent[0]]);
  // An empty list of IDs changes nothing, and a message that is not failed is not changed.
  assert.equal(await retryFailed(port, {ids: []}, now), 0);
  assert.equal(await deleteFailed(port, {ids: []}), 0);
  assert.equal(await deleteFailed(port, {ids: [crypto.randomUUID()]}), 0);
  assert.equal(await retryFailed(port, {ids: [sent[0], sent[0], sent[3]]}, now), 1);
  const retried = await row(port, sent[0]);
  assert.deepEqual([retried.attempts, retried.fence, retried.failed_at, retried.leased_until, retried.last_error_code,
    Date.parse(retried.available_at), Date.parse(retried.created_at)], [0, 1, null, null, null, now, now]);
  // pg returns bigint identity values as decimal strings; the raw row keeps that shape.
  assert.match(String(retried.send_seq), /^-?(?:0|[1-9][0-9]*)$/);
  now += 1000;
  // Running b again moves it behind a, which was set to run again earlier.
  assert.equal(await retryFailed(port, {ids: [sent[1]]}, now), 1);
  const a = await claim(port, now);
  assert.equal(a.id, sent[0]);
  assert.equal(await claim(port, now), undefined);
  assert.equal(await finish(port, a, null, now), "completed");
  const b = await claim(port, now);
  assert.equal(b.id, sent[1]);
  assert.equal(await finish(port, b, null, now), "completed");
  assert.equal(await deleteFailed(port, {all: true}), 1);
  assert.equal(await count(port), 0);
  // A target has to name up to 1000 messages, or every failed message.
  assert.equal(await deleteFailed(port, {ids: []}), 0);
  await assert.rejects(retryFailed(port, {}, now), /1000/);
  await assert.rejects(retryFailed(port, {ids: "not-a-list"}, now));
  await assert.rejects(retryFailed(port, {ids: Array.from({length: 1001}, () => crypto.randomUUID())}, now), /1000/);
  await assert.rejects(listFailed(port, {limit: 0}), /500/);
});

test("delayed ordering-key head runs even behind more than a page of followers", {skip: !url, timeout: 120000}, async t => {
  const port = await queue(t);
  const now = Date.UTC(2026, 11, 9);
  const head = await enqueue(port, {operation: "head", input: {}, retries: 1, orderingKey: "acct-1"}, now);
  assert.equal(await finish(port, await claim(port, now), "operation_failed", now), "retried");
  for (let index = 1; index <= 65; index++) {
    await enqueue(port, {operation: "follow", input: {index}, retries: 0, orderingKey: "acct-1"}, now + index);
  }
  // While the head waits for its retry, none of its 65 followers can run.
  assert.equal(await claim(port, now + 100), undefined);
  // Once the head is due, it is claimed instead of deadlocking behind its 65 followers.
  const claimed = await claim(port, now + minute);
  assert.equal(claimed?.id, head.id);
});

test("finish strips NUL from error codes without aborting settlement", {skip: !url, timeout: 120000}, async t => {
  const port = await queue(t);
  const now = Date.UTC(2026, 11, 9);
  const first = await enqueue(port, {...message, retries: 1}, now);
  assert.equal(await finish(port, await claim(port, now), "bad\0code", now), "retried");
  assert.equal((await row(port, first.id)).last_error_code, "badcode");
  const second = await enqueue(port, {...message, retries: 0}, now + 1);
  assert.equal(await finish(port, await claim(port, now + 1), "\0", now + 1), "failed");
  assert.equal((await row(port, second.id)).last_error_code, "failed");
});

test("pendingUntil sees waiting and earlier-expiring rows past 64 leased messages", {skip: !url, timeout: 120000}, async t => {
  const port = await queue(t);
  const now = Date.UTC(2026, 11, 9);
  for (let index = 0; index < 65; index++) {
    await enqueue(port, message, now);
    await claim(port, now);
  }
  const waiting = await enqueue(port, message, now + 1000);
  assert.equal(await pendingUntil(port, now + 1000), now + 1000);
  const claimed = await claim(port, now + 1000);
  assert.equal(claimed?.id, waiting.id);
  // Move the 66th lease expiry earlier than the 65 leases at now + 60_000.
  await port.query("update app_queue_messages set leased_until = $1 where id = $2", [new Date(now + 5000).toISOString(), waiting.id]);
  assert.equal(await pendingUntil(port, now + 1000), now + 5000);
});

test("256 blocked ordering keys do not starve unkeyed messages or a 257th key", {skip: !url, timeout: 120000}, async t => {
  const port = await queue(t);
  const now = Date.UTC(2026, 11, 9);
  for (let index = 0; index < 257; index++) {
    const key = `blocked-${index}`;
    await enqueue(port, {operation: "head", input: {}, retries: 0, orderingKey: key, delayMs: minute}, now);
    await enqueue(port, {operation: "follow", input: {}, retries: 0, orderingKey: key}, now + 1);
  }
  const readyKey = await enqueue(port, {operation: "ready-key", input: {}, retries: 0, orderingKey: "ready-258"}, now + 2);
  const unkeyed = await enqueue(port, {operation: "unkeyed", input: {}, retries: 0}, now + 3);
  const first = await claim(port, now + 10);
  assert.equal(first?.id, readyKey.id);
  assert.equal(await finish(port, first, null, now + 10), "completed");
  const second = await claim(port, now + 10);
  assert.equal(second?.id, unkeyed.id);
});

test("retryFailed places retried messages behind active and earlier-retried messages of the same key", {skip: !url, timeout: 120000}, async t => {
  const port = await queue(t);
  const now = Date.UTC(2026, 11, 9);
  const firstFailed = await enqueue(port, {operation: "m1", input: {}, retries: 0, orderingKey: "k"}, now);
  assert.equal(await finish(port, await claim(port, now), "err", now), "failed");
  const secondFailed = await enqueue(port, {operation: "m2", input: {}, retries: 0, orderingKey: "k"}, now + 1);
  assert.equal(await finish(port, await claim(port, now + 1), "err", now + 1), "failed");
  // Active message created slightly ahead of retry time (clock skew) must still run before retried failures.
  const active = await enqueue(port, {operation: "m3", input: {}, retries: 0, orderingKey: "k"}, now + 20);
  assert.equal(await retryFailed(port, {all: true}, now + 10), 2);
  const order = [];
  for (let index = 0; index < 3; index++) {
    const next = await claim(port, now + 25);
    assert.ok(next);
    order.push(next.id);
    assert.equal(await finish(port, next, null, now + 25), "completed");
  }
  assert.deepEqual(order, [active.id, firstFailed.id, secondFailed.id]);
});

test("pendingUntil waits for a blocked ordering-key head instead of hot-polling on its followers", {skip: !url, timeout: 120000}, async t => {
  const port = await queue(t);
  const now = Date.UTC(2026, 11, 9);
  const head = await enqueue(port, {operation: "head", input: {}, retries: 1, orderingKey: "acct"}, now);
  const claimed = await claim(port, now);
  assert.equal(claimed?.id, head.id);
  // Follower is already available, but its head holds a 60s lease.
  await enqueue(port, {operation: "follow", input: {}, retries: 0, orderingKey: "acct"}, now + 100);
  assert.equal(await pendingUntil(port, now + 500), now + minute);
  // After the head fails and backs off 1 minute, pendingUntil waits for that retry time.
  assert.equal(await finish(port, claimed, "operation_failed", now + 500), "retried");
  assert.equal(await pendingUntil(port, now + 1000), now + 500 + minute);
  // A ready message on another key still marks the queue due immediately.
  await enqueue(port, {operation: "other", input: {}, retries: 0, orderingKey: "other"}, now + 1000);
  assert.equal(await pendingUntil(port, now + 1000), now + 1000);
});

test("readyMessage and pendingUntil run in O(1) queries past 2048 blocked follower rows and 256 waiting keys", {skip: !url, timeout: 120000}, async t => {
  const port = await queue(t);
  const now = Date.UTC(2026, 11, 9);
  for (let index = 0; index < 257; index++) {
    const key = `blocked-${index}`;
    await enqueue(port, {operation: "head", input: {}, retries: 0, orderingKey: key, delayMs: 5 * minute}, now);
    await enqueue(port, {operation: "follow", input: {}, retries: 0, orderingKey: key}, now + 1);
  }
  // Push more than 2048 follower rows on the 257th blocked key so a bounded JS scan or N+1 loop would fail or blow up query count.
  await port.query(
    "insert into app_queue_messages (id, operation, input, content_hash, idempotency_key, ordering_key, max_retries, attempts, fence, available_at, leased_until, failed_at, last_error_code, created_at) " +
    "select gen_random_uuid(), 'follow', '{}', 'h', null, 'blocked-256', 0, 0, 0, $1, null, null, null, $1 from generate_series(1, 2100)",
    [new Date(now + 2).toISOString()],
  );
  const ready = await enqueue(port, {operation: "ready", input: {}, retries: 0, orderingKey: "ready-after-2048"}, now + 3);
  const metered = countQueries(port);
  const claimed = await claim(metered.port, now + 10);
  assert.equal(claimed?.id, ready.id);
  // One NOT EXISTS select plus one fenced update, independent of blocked key/follower count.
  assert.equal(metered.reset(), 2);
  assert.equal(await finish(port, claimed, null, now + 10), "completed");
  assert.equal(await pendingUntil(metered.port, now + 10), now + 5 * minute);
  assert.equal(metered.reset(), 1);
});

test("pendingUntil reads every wake source in one snapshot so a concurrent unkeyed release is never missed", {skip: !url, timeout: 120000}, async t => {
  const port = await queue(t);
  const now = Date.UTC(2026, 11, 9);
  await enqueue(port, {operation: "head", input: {}, retries: 0, orderingKey: "k1", delayMs: day}, now);
  await enqueue(port, {operation: "follow", input: {}, retries: 0, orderingKey: "k1"}, now + 1);
  const unkeyed = await enqueue(port, {operation: "unkeyed", input: {}, retries: 1}, now + 2);
  const firstClaim = await claim(port, now + 2);
  assert.equal(firstClaim?.id, unkeyed.id);
  let reads = 0;
  const releasing = new Proxy(port, {get(target, name) {
    if (name !== "query") return Reflect.get(target, name).bind(target);
    return async (...args) => {
      const rows = await target.query(...args);
      if (reads++ === 0) await releaseClaim(port, firstClaim);
      return rows;
    };
  }});
  // The single snapshot sees the lease before release instead of slipping to k1's 24h head.
  assert.equal(await pendingUntil(releasing, now + 10), now + 2 + minute);
  assert.equal(reads, 1);
  // Once released, the unkeyed message makes the queue due immediately.
  assert.equal(await pendingUntil(port, now + 10), now + 10);
  const secondClaim = await claim(port, now + 10);
  assert.equal(secondClaim?.id, unkeyed.id);
  reads = 0;
  const retrying = new Proxy(port, {get(target, name) {
    if (name !== "query") return Reflect.get(target, name).bind(target);
    return async (...args) => {
      const rows = await target.query(...args);
      if (reads++ === 0) assert.equal(await finish(port, secondClaim, "operation_failed", now + 10), "retried");
      return rows;
    };
  }});
  assert.equal(await pendingUntil(retrying, now + 10), now + 10 + minute);
  assert.equal(reads, 1);
  assert.equal(await pendingUntil(port, now + 10), now + 10 + minute);
});

test("same-key messages in one millisecond claim in send order even when IDs sort the other way", {skip: !url, timeout: 120000}, async t => {
  const port = await queue(t);
  const now = Date.UTC(2026, 11, 9);
  // Two keyed messages share one createdAt. The later send gets the smaller test ID, so [createdAt, id] order
  // would claim it first. The database assigns send_seq in insert order, so the earlier send claims first.
  const stamp = new Date(now).toISOString();
  await port.query(
    "insert into app_queue_messages (id, operation, input, content_hash, ordering_key, max_retries, attempts, fence, available_at, created_at) values " +
    "($1, 'first', '{}', 'h1', 'acct', 0, 0, 0, $2, $2), ($3, 'second', '{}', 'h2', 'acct', 0, 0, 0, $2, $2)",
    ["ffffffff-ffff-4fff-8fff-ffffffffffff", stamp, "00000000-0000-4000-8000-000000000001"]);
  const first = await claim(port, now);
  assert.equal(first?.operation, "first");
  assert.equal(await claim(port, now), undefined);
  assert.equal(await finish(port, first, null, now), "completed");
  const second = await claim(port, now);
  assert.equal(second?.operation, "second");
});

test("a retried failed message claims behind still-active same-key messages", {skip: !url, timeout: 120000}, async t => {
  const port = await queue(t);
  const now = Date.UTC(2026, 11, 9);
  const failed = await enqueue(port, {operation: "failed", input: {}, retries: 0, orderingKey: "acct"}, now);
  assert.equal(await finish(port, await claim(port, now), "operation_failed", now), "failed");
  const active = await enqueue(port, {operation: "active", input: {}, retries: 0, orderingKey: "acct"}, now + 1000);
  assert.equal(await retryFailed(port, {ids: [failed.id]}, now + 2000), 1);
  const head = await claim(port, now + 2000);
  assert.equal(head?.id, active.id);
  assert.equal(await finish(port, head, null, now + 2000), "completed");
  const tail = await claim(port, now + 2000);
  assert.equal(tail?.id, failed.id);
});
