import assert from "node:assert/strict";
import test from "node:test";
import { enqueue } from "@chickinfry/chickinfry/queue/runtime";

// Stores rows by primary key and answers the insert, insert-if-absent and lookup statements the ORM sends.
function memory() {
  const rows = new Map();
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
