import assert from "node:assert/strict";
import { test } from "node:test";
import { randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import { Auth, AuthError } from "../dist/auth/runtime.js";
import { createDatabase } from "../dist/auth/private/database.js";

const failed = work => assert.rejects(work, error => error instanceof AuthError
  && error.code === "user_creation_failed" && error.status === 500);
const expired = work => assert.rejects(work, {message: "The transaction is no longer active."});
const user = {email: "private-signup@example.test"};
const limitsSql = "select pg_catalog.set_config('lock_timeout', $1, true), pg_catalog.set_config('statement_timeout', $2, true)";
// Some hosts cannot pass on the answer to several statements sent in one query, so the fake ports fail it too.
const single = sql => { if (/;\s*\S/.test(sql)) throw new Error("Invalid database response."); };
// Names a sent statement: the frame's own reads and settings, or the hook's SQL.
const kind = ({sql}) => sql === limitsSql ? "limits" : sql.includes(" as lock_timeout") ? "opening"
  : sql.includes(" as transaction_state") ? "state" : sql;

// 'batched' gives the port a statement batch method. 'calls' holds one entry per round trip.
function fixture(t, creating, query = async () => [], attempting, batched = false) {
  const calls = [], logs = [];
  t.mock.method(console, "error", message => logs.push(JSON.parse(message)));
  const run = async (sql, parameters) => {
    if (sql.includes(" as lock_timeout")) return [{transaction_state: "stable", lock_timeout: "7s", statement_timeout: "9s"}];
    if (sql.includes(" as transaction_state")) return [{transaction_state: "stable"}];
    if (sql.startsWith("select pg_catalog.current_setting")) return [{lock_timeout: "7s", statement_timeout: "9s"}];
    return query(sql, parameters);
  };
  const port = {
    async query(sql, parameters) {
      calls.push({sql, parameters});
      single(sql);
      return run(sql, parameters);
    },
    transaction() { throw new Error("Unexpected transaction."); },
  };
  if (batched) port.batch = async statements => {
    calls.push({batch: statements.map(statement => ({...statement}))});
    const results = [];
    for (const {sql, parameters = []} of statements) { single(sql); results.push(await run(sql, parameters)); }
    return results;
  };
  const auth = new Auth(port, [], Date.now, {creating, signupAttempting: attempting});
  return {run: () => auth.creating(port, user), attempt: id => auth.signupAttempting(port, id), calls, logs};
}

// Each of these arms a budget timer and must clear it once its work is done. One left
// behind delivers the result all the same and then keeps a Node.js process alive.
// These run first, so that no earlier test has a timer that could end meanwhile.
const pendingTimers = () => process.getActiveResourcesInfo().filter(type => type === "Timeout").length;
// Each of them also records, during the work, that a timer was armed: with none there is nothing to leave behind.

test("a finished signup check leaves no timer behind", async () => {
  const armed = [];
  let before;
  const auth = new Auth({}, [], Date.now, {checkSignup: async () => { armed.push(pendingTimers() > before); }});
  before = pendingTimers();
  await auth.checkSignup(user.email);
  assert.deepEqual(armed, [true]);
  assert.equal(pendingTimers(), before);
});

test("a finished signup hook on the transaction lease leaves no timer behind", async t => {
  const armed = [];
  let before;
  const {run, logs} = fixture(t, async () => { armed.push(pendingTimers() > before); });
  before = pendingTimers();
  await run();
  assert.deepEqual(armed, [true]);
  assert.equal(pendingTimers(), before);
  assert.deepEqual(logs, []);
});

test("a finished cleanup pass leaves no timer behind", async t => {
  const logs = t.mock.method(console, "error", () => {}), scheduled = [];
  const armed = [];
  let closed = 0, before;
  const port = {async query() { return []; }, transaction() { throw new Error("Unexpected transaction."); }, async close() { closed++; }};
  const createPort = () => { armed.push(pendingTimers() > before); return port; };
  const auth = new Auth(port, [], Date.now, {}, {}, {waitUntil: work => { scheduled.push(work); }, createPort});
  before = pendingTimers();
  auth.scheduleCleanup();
  await Promise.all(scheduled);
  assert.deepEqual(armed, [true]);
  assert.equal(pendingTimers(), before);
  assert.deepEqual([scheduled.length, closed, logs.mock.callCount()], [1, 1, 0]);
});

test("signup hook deadline invalidates queued and retained statements", async t => {
  t.mock.timers.enable({apis: ["setTimeout"]});
  /** Flush Node 22 timer warnings before capturing structured hook logs. */
  await new Promise(setImmediate);
  const entered = Promise.withResolvers(), release = Promise.withResolvers();
  let lease, queued;
  const {run, calls, logs} = fixture(t, async tx => {
    lease = tx;
    const first = tx.query("first", []);
    queued = expired(tx.query("queued", []));
    await first;
  }, async sql => {
    if (sql === "first") { entered.resolve(); await release.promise; }
    return [];
  });
  const rejection = failed(run());
  await entered.promise;
  t.mock.timers.tick(5_000);
  await rejection;
  await expired(lease.query("late", []));
  release.resolve();
  await queued;
  assert.deepEqual(calls.filter(call => ["first", "queued", "late"].includes(call.sql)).map(call => call.sql), ["first"]);
  assert.equal(logs.length, 1);
  assert.deepEqual(Object.keys(logs[0]).sort(), ["cause", "elapsedMillis"]);
  assert.equal(logs[0].cause, "signup_hook_timeout");
  assert.equal(JSON.stringify(logs).includes(user.email), false);
});

test("successful signup hook restores existing limits and closes its handle", async t => {
  let lease, clock = 0;
  t.mock.method(performance, "now", () => clock);
  const {run, calls, logs} = fixture(t, async tx => {
    lease = tx;
    clock = 4_000;
    await tx.query("hook write", []);
  });
  await run();
  assert.deepEqual(calls.map(kind), ["opening", "limits", "hook write", "limits", "state"]);
  assert.deepEqual(calls[1].parameters, ["1000", "1000"]);
  assert.deepEqual(calls[3].parameters, ["7s", "9s"]);
  await expired(lease.query("late", []));
  assert.deepEqual(logs, []);
});

test("a hook statement waits once with statement batches and twice without them", async t => {
  let clock = 0;
  t.mock.method(performance, "now", () => clock);
  const writes = ["one", "two", "three", "four"];
  const hook = async tx => { for (const write of writes) { clock += 250; await tx.query(write, []); } };
  for (const batched of [true, false]) {
    clock = 0;
    const {run, calls, logs} = fixture(t, hook, async () => [{value: 1}], undefined, batched);
    await run();
    assert.deepEqual(logs, []);
    // Four hook statements: six round trips with batches and eleven without them.
    assert.equal(calls.length, batched ? 6 : 11);
    // Each hook statement follows its own limits. The opening only reads.
    const statements = calls.flatMap(call => call.batch ?? [call]);
    assert.deepEqual(statements.map(kind), ["opening", ...writes.flatMap(write => ["limits", write]), "limits", "state"]);
    // The limits carry the time left at that statement, and the restore carries the saved limits.
    assert.deepEqual(statements.filter(statement => statement.sql === limitsSql).map(statement => statement.parameters),
      [...["4750", "4500", "4250", "4000"].map(left => [left, left]), ["7s", "9s"]]);
    if (batched) {
      assert.deepEqual(calls.map(call => call.batch.map(kind)),
        [["opening"], ...writes.map(write => ["limits", write]), ["limits", "state"]]);
    }
  }
});

test("a timed-out statement inside a batch fails signup with the timeout record", async t => {
  const {run, logs, calls} = fixture(t, async tx => { await tx.query("blocked", []).catch(() => {}); },
    async sql => { if (sql === "blocked") throw Object.assign(new Error("Private query details"), {code: "57014"}); return []; }, undefined, true);
  await failed(run());
  assert.equal(logs.length, 1);
  assert.equal(logs[0].cause, "signup_hook_timeout");
  assert.equal(calls.filter(call => call.batch?.some(statement => statement.sql === "blocked")).length, 1);
});

test("a hook batch sends each statement behind the time left for it", async t => {
  let clock = 0;
  t.mock.method(performance, "now", () => clock);
  for (const batched of [true, false]) {
    clock = 0;
    let lease, rows;
    const {run, calls, logs} = fixture(t, async tx => {
      lease = tx;
      assert.deepEqual(await tx.batch([]), []);
      clock = 250;
      rows = await tx.batch([{sql: "first", parameters: [1]}, {sql: "second"}]);
    }, async sql => { if (sql === "first") clock = 1_250; return [{sql}]; }, undefined, batched);
    await run();
    assert.deepEqual(rows, [[{sql: "first"}], [{sql: "second"}]]);
    assert.deepEqual(logs, []);
    const statements = calls.flatMap(call => call.batch ?? [call]);
    assert.deepEqual(statements.map(kind), ["opening", "limits", "first", "limits", "second", "limits", "state"]);
    assert.deepEqual([statements[1].parameters, statements[3].parameters], [["4750", "4750"], ["3750", "3750"]]);
    assert.deepEqual(statements[2].parameters, [1]);
    assert.equal(calls.length, batched ? 4 : 7);
    await expired(lease.batch([{sql: "late"}]));
    await expired(lease.batch([]));
  }
});

test("a hook batch stops at the budget instead of giving each statement the whole of it", async t => {
  let clock = 0;
  t.mock.method(performance, "now", () => clock);
  for (const batched of [true, false]) {
    clock = 0;
    const {run, calls, logs} = fixture(t, async tx => {
      await tx.batch(["one", "two", "three", "four"].map(sql => ({sql})));
    }, async (sql, parameters) => { if (sql !== limitsSql) clock += 2_000; return []; }, undefined, batched);
    await failed(run());
    const statements = calls.flatMap(call => call.batch ?? [call]);
    assert.deepEqual(statements.filter(statement => statement.sql === limitsSql).map(statement => statement.parameters[0]),
      ["5000", "3000", "1000"]);
    assert.equal(statements.some(statement => statement.sql === "four"), false);
    assert.equal(logs.length, 1);
    assert.equal(logs[0].cause, "signup_hook_timeout");
  }
});

test("a statement batch that answers with the wrong number of results fails signup", async t => {
  t.mock.method(console, "error", () => {});
  for (const short of ["opening", "write", "state"]) {
    let hookFailure;
    const sent = [];
    const port = {
      async query() { throw new Error("Unexpected query."); },
      async batch(statements) {
        sent.push(...statements.map(kind));
        const results = statements.map(statement => kind(statement) === "limits" ? [] : [{transaction_state: "stable"}]);
        return statements.some(statement => kind(statement) === short) ? results.slice(1) : results;
      },
      transaction() { throw new Error("Unexpected transaction."); },
    };
    const auth = new Auth(port, [], Date.now, {creating: async tx => {
      await tx.query("write", []).catch(error => { hookFailure = error; throw error; });
    }});
    await failed(auth.creating(port, user));
    if (short === "write") assert.equal(hookFailure.message, "The statement batch returned the wrong number of results.");
    assert.equal(sent.filter(name => name === "write").length, short === "opening" ? 0 : 1);
  }
});

test("a signup hook cannot send transaction statements", async t => {
  const refused = {message: "Transaction control belongs to the host."};
  for (const batched of [true, false]) {
    const {run, calls, logs} = fixture(t, async tx => {
      for (const sql of ["commit", " /* end */ Rollback", "select 1; commit", "set transaction read only",
        "select pg_catalog.set_config('transaction_isolation', 'serializable', true)"]) {
        await assert.rejects(tx.query(sql, []), refused);
        // Nothing of a refused batch is sent, not even the statements before the refused one.
        await assert.rejects(tx.batch([{sql: "before"}, {sql}]), refused);
      }
      await assert.rejects(tx.query("select pg_catalog.set_config($1, 'on', true)", ["transaction_read_only"]), refused);
      // The check covers what is sent: a later change to the caller's array does not reach the database.
      const statements = [{sql: "kept", parameters: ["a"]}];
      const sending = tx.batch(statements);
      statements[0].sql = "commit";
      statements[0].parameters[0] = "b";
      await sending;
    }, undefined, undefined, batched);
    await run();
    const statements = calls.flatMap(call => call.batch ?? [call]);
    assert.deepEqual(statements.map(kind), ["opening", "limits", "kept", "limits", "state"]);
    assert.deepEqual(statements[2].parameters, ["a"]);
    assert.deepEqual(logs, []);
  }
});

test("a timed-out statement inside a hook batch fails signup with the timeout record", async t => {
  const {run, logs} = fixture(t, async tx => {
    await tx.batch([{sql: "write"}, {sql: "blocked"}]).catch(() => {});
  }, async sql => { if (sql === "blocked") throw Object.assign(new Error("Private query details"), {code: "55P03"}); return []; }, undefined, true);
  await failed(run());
  assert.equal(logs.length, 1);
  assert.equal(logs[0].cause, "signup_hook_timeout");
});

test("a host that refuses batch frames gets single statements, also for a hook batch", async t => {
  const calls = [], logs = [];
  t.mock.method(console, "error", message => logs.push(JSON.parse(message)));
  const port = {
    async query(sql, parameters) {
      calls.push({sql, parameters});
      single(sql);
      if (sql.includes(" as lock_timeout")) return [{transaction_state: "stable", lock_timeout: "7s", statement_timeout: "9s"}];
      if (sql.includes(" as transaction_state")) return [{transaction_state: "stable"}];
      return [{value: sql}];
    },
    // The host answers invalid_host_call before any statement runs; the port reports it as database_failed.
    async batch() { calls.push({sql: "batch"}); throw Object.assign(new Error("Database operation failed."), {code: "database_failed"}); },
    transaction() { throw new Error("Unexpected transaction."); },
  };
  let rows, batched;
  const auth = new Auth(port, [], Date.now, {creating: async tx => {
    rows = await tx.query("write", []);
    batched = await tx.batch([{sql: "batched write"}]);
  }});
  await auth.creating(port, user);
  assert.deepEqual(rows, [{value: "write"}]);
  assert.deepEqual(batched, [[{value: "batched write"}]]);
  // The refused opening is the only batch call; the request then takes the single-statement path.
  assert.deepEqual(calls.map(kind), ["batch", "opening", "limits", "write", "limits", "batched write", "limits", "state"]);
  assert.deepEqual(logs, []);
});

test("an opening batch that fails inside the database still fails signup", async t => {
  t.mock.method(console, "error", () => {});
  const calls = [];
  const port = {
    async query(sql) { calls.push(sql); return []; },
    // A statement of the opening batch failed, so the reads are not sent again.
    async batch(statements) { calls.push("batch"); throw Object.assign(new Error("Private query details"), {code: "40001"}); },
    transaction() { throw new Error("Unexpected transaction."); },
  };
  const auth = new Auth(port, [], Date.now, {creating: async tx => { await tx.query("write", []); }});
  await failed(auth.creating(port, user));
  assert.deepEqual(calls, ["batch"]);
});

test("a write that fails in a batch is never sent again", async t => {
  t.mock.method(console, "error", () => {});
  // database_failed is also how a refused frame arrives, so it is the code that could trigger a resend.
  const hooks = [
    tx => tx.query("write", []),
    tx => tx.batch([{sql: "write"}]),
  ];
  for (const hook of hooks) {
    const sent = [], unbatched = [];
    const port = {
      async query(sql) { unbatched.push(sql); return []; },
      async batch(statements) {
        sent.push(...statements.map(statement => statement.sql));
        if (statements.some(statement => statement.sql === "write")) throw Object.assign(new Error("Database operation failed."), {code: "database_failed"});
        return statements.map(statement => statement.sql.includes(" as transaction_state") ? [{transaction_state: "stable", lock_timeout: "7s", statement_timeout: "9s"}] : []);
      },
      transaction() { throw new Error("Unexpected transaction."); },
    };
    let failure;
    // The hook swallows the error, so the frame goes on to restore the limits.
    const auth = new Auth(port, [], Date.now, {creating: async tx => { await hook(tx).catch(error => { failure = error; }); }});
    await auth.creating(port, user);
    assert.equal(failure.code, "database_failed");
    assert.equal(sent.filter(sql => sql === "write").length, 1);
    // Later frames still go out as batches: nothing was sent through single statements.
    assert.deepEqual(unbatched, []);
  }
});

test("a queued hook batch is not sent after the budget is gone", async t => {
  t.mock.method(console, "error", () => {});
  let clock = 0, queued;
  t.mock.method(performance, "now", () => clock);
  const {run, calls} = fixture(t, async tx => {
    const first = tx.query("slow", []);
    queued = tx.batch([{sql: "late write"}]);
    queued.catch(() => {});
    await first;
  }, async sql => { if (sql === "slow") clock = 5000; return []; }, undefined, true);
  await failed(run());
  await assert.rejects(queued);
  assert.equal(calls.filter(call => call.batch?.some(statement => statement.sql === "late write")).length, 0);
});

test("a changed transaction state after a batched hook fails signup", async t => {
  t.mock.method(console, "error", () => {});
  let reads = 0;
  const port = {
    async query() { throw new Error("Unexpected query."); },
    transaction() { throw new Error("Unexpected transaction."); },
    async batch(statements) {
      // The transaction the hook borrowed ends before the closing batch reads its state.
      if (statements.some(statement => statement.sql.includes(" as transaction_state")) && ++reads > 1) {
        return statements.map(statement => statement.sql.includes(" as transaction_state") ? [{transaction_state: "moved"}] : []);
      }
      return statements.map(statement => statement.sql.includes(" as transaction_state") ? [{transaction_state: "stable"}]
        : []);
    },
  };
  let lease;
  const auth = new Auth(port, [], Date.now, {creating: async tx => { lease = tx; await tx.query("write", []); }});
  await failed(auth.creating(port, user));
  await expired(lease.query("late", []));
});

test("only an explicit valid hook rejection exposes a public message", async t => {
  const {run} = fixture(t, async () => ({reject: "  Registration is closed.  "}));
  await assert.rejects(run(), error => error instanceof AuthError && error.status === 422 &&
    error.code === "user_creation_rejected" && error.message === "Registration is closed.");
  const message = String.fromCodePoint(0x1f6ab).repeat(200);
  const boundary = fixture(t, async () => ({reject: message}));
  await assert.rejects(boundary.run(), error => error.code === "user_creation_rejected" && error.message === message);
  for (const result of [null, false, {}, {reject: " "}, {reject: 1}, {reject: "x".repeat(201)}]) {
    const {run} = fixture(t, async () => result);
    await failed(run());
  }
});

test("elapsed time rejects a hook even when the event loop delays the timer", async t => {
  let clock = 0;
  t.mock.method(performance, "now", () => clock);
  const {run, logs} = fixture(t, async () => { clock = 5_001; });
  await failed(run());
  assert.deepEqual(logs, [{cause: "signup_hook_timeout", elapsedMillis: 5_001}]);
});

test("SQL timeout fails signup even when the hook catches its query error", async t => {
  const {run, logs} = fixture(t, async tx => {
    await tx.query("blocked", []).catch(() => {});
  }, async sql => {
    if (sql === "blocked") throw Object.assign(new Error("Private query details"), {code: "57014"});
    return [];
  });
  await failed(run());
  assert.equal(logs.length, 1);
  assert.equal(logs[0].cause, "signup_hook_timeout");
});

const url = process.env.CHIK_TEST_DATABASE_URL;

test("signup hook deadlines isolate PostgreSQL transactions and reused connections", {skip: !url}, async t => {
  // The database adapter is internal, so the public mirror never loads it.
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url), other = createPostgresPort(url);
  const db = createDatabase(port);
  const table = `signup_hook_${randomUUID().replaceAll("-", "")}`;
  await port.query(`create table "${table}" (id uuid primary key)`, []);
  t.after(async () => {
    try { await port.query(`drop table "${table}"`, []); }
    finally { await port.close(); await other.close(); }
  });
  const logs = [];
  t.mock.method(console, "error", message => logs.push(message));
  const provider = {id: "deadline", async verify(subject) {
    return {subject, verifiedEmail: `${subject}@example.test`};
  }};
  const normal = new Auth(port, [provider]), parallel = new Auth(other, [provider]);
  const signup = (auth, subject = randomUUID()) => auth.signinIdentity("deadline", subject);
  const absent = async subject => {
    assert.equal((await db.appAuthUsers.findMany({where: c => c.email.eq(`${subject}@example.test`)})).length, 0);
    assert.equal((await port.query(`select id from "${table}" where id = $1`, [subject])).length, 0);
  };

  const observeTransaction = (base, query) => ({
    ...base,
    transaction: work => base.transaction(tx => work({...tx, query: (sql, args) => query(tx.query, sql, args)})),
  });
  const observeHookOpening = (base, opening, delaySeconds = 0) => observeTransaction(base, async (query, sql, args) => {
    if (kind({sql}) === "opening") {
      // The hook budget is already running when the runtime reads transaction state before entering the callback.
      opening.resolve(performance.now());
      if (delaySeconds) await query("select pg_sleep($1)", [delaySeconds]);
    }
    return query(sql, args);
  });
  const startOfBudget = async (attempt, opening, entered = opening) => {
    const started = await Promise.race([Promise.all([opening.promise, entered.promise]).then(([start]) => start), attempt]);
    assert.notEqual(started, undefined, "signup failed before reaching the timed hook");
    return started;
  };
  const recordStatement = (base, target, outcomes) => observeTransaction(base, async (query, sql, args) => {
    if (sql !== target) return query(sql, args);
    const index = outcomes.push(undefined) - 1;
    try {
      const rows = await query(sql, args);
      outcomes[index] = "completed";
      return rows;
    } catch (error) {
      outcomes[index] = error.code;
      throw error;
    }
  });
  const backend = async () => (await port.query("select pg_backend_pid() as pid", []))[0].pid;
  const originalBackend = await backend();

  await t.test("six-second hook rolls back writes while another email succeeds", async () => {
    const subject = randomUUID(), opening = Promise.withResolvers(), entered = Promise.withResolvers();
    const finished = Promise.withResolvers();
    const slow = new Auth(observeHookOpening(port, opening, 1), [provider], Date.now, {async creating(tx) {
      entered.resolve();
      await tx.query(`insert into "${table}" values ($1)`, [subject]);
      await delay(6_000);
      try {
        await expired(tx.query(`insert into "${table}" values ($1)`, [randomUUID()]));
        finished.resolve();
      } catch (error) { finished.reject(error); }
    }});
    const attempt = failed(slow.signup(`${subject}@example.test`, randomUUID()));
    const started = await startOfBudget(attempt, opening, entered);
    const rejection = attempt.then(() => performance.now());
    const concurrentStarted = performance.now();
    const concurrent = await parallel.signup(`${randomUUID()}@example.test`, randomUUID());
    assert.ok(performance.now() - concurrentStarted < 5_000);
    assert.equal((await parallel.session(concurrent.accessToken)).id, concurrent.userId);
    const elapsed = (await rejection) - started;
    assert.ok(elapsed >= 4_500 && elapsed < 8_000, String(elapsed));
    assert.equal(await backend(), originalBackend);
    await absent(subject);
    const email = `${randomUUID()}@example.test`, password = randomUUID();
    const continued = await normal.signup(email, password);
    assert.equal((await normal.session(continued.accessToken)).id, continued.userId);
    await finished.promise;
    await absent(subject);
    assert.equal((await port.query(`select id from "${table}"`, [])).length, 0);
    const signedIn = await normal.signin(email, password);
    assert.equal(signedIn.userId, continued.userId);
    assert.equal((await normal.session(signedIn.accessToken)).id, continued.userId);
    const record = JSON.parse(logs.at(-1));
    assert.deepEqual(Object.keys(record).sort(), ["cause", "elapsedMillis"]);
    assert.equal(record.cause, "signup_hook_timeout");
    assert.ok(record.elapsedMillis >= 4_990 && record.elapsedMillis < 6_000);
    assert.equal(logs.join("\n").includes("@example.test"), false);
  });

  await t.test("four-second hook commits and restores limits before session issuance", async () => {
    const subject = randomUUID();
    await port.query("set lock_timeout = '7s'; set statement_timeout = '9s'", []);
    let settings;
    const observed = {
      query: (sql, args) => port.query(sql, args),
      transaction: work => port.transaction(tx => work({
        transaction: tx.transaction,
        async query(sql, args) {
          if (sql.startsWith('insert into "public"."app_auth_sessions"')) {
            [settings] = await tx.query("select current_setting('lock_timeout') as lock_timeout, current_setting('statement_timeout') as statement_timeout", []);
          }
          return tx.query(sql, args);
        },
      })),
    };
    const runtime = new Auth(observed, [provider], Date.now, {async creating(tx) {
      await delay(4_000);
      await tx.query(`insert into "${table}" values ($1)`, [subject]);
    }});
    const result = await runtime.signup(`${subject}@example.test`, randomUUID());
    assert.equal((await runtime.session(result.accessToken)).id, result.userId);
    assert.deepEqual(settings, {lock_timeout: "7s", statement_timeout: "9s"});
    assert.equal((await port.query(`select id from "${table}" where id = $1`, [subject])).length, 1);
  });

  await t.test("late SQL and lock waits use the remaining hook budget", async () => {
    for (const locked of [false, true]) {
      const subject = randomUUID(), opening = Promise.withResolvers();
      const release = Promise.withResolvers(), ready = Promise.withResolvers();
      const held = locked ? other.transaction(async tx => {
        await tx.query(`lock table "${table}" in access exclusive mode`, []);
        ready.resolve();
        await release.promise;
      }) : Promise.resolve();
      const lateSql = locked ? `insert into "${table}" values ($1)` : "select pg_sleep(6)";
      const outcomes = [];
      const observed = recordStatement(port, lateSql, outcomes);
      const runtime = new Auth(observeHookOpening(observed, opening, 1), [provider], Date.now, {async creating(tx) {
        if (!locked) await tx.query(`insert into "${table}" values ($1)`, [subject]);
        const elapsed = performance.now() - await opening.promise;
        await delay(Math.max(0, 4_000 - elapsed));
        await tx.query(lateSql, locked ? [subject] : []);
      }});
      let elapsed;
      try {
        if (locked) await Promise.race([ready.promise, held]);
        const attempt = failed(signup(runtime, subject));
        const started = await startOfBudget(attempt, opening);
        elapsed = await attempt.then(() => performance.now() - started);
      } finally { release.resolve(); await held; }
      t.diagnostic(`${locked ? "lock wait" : "late SQL"}: ${Math.round(elapsed)}ms, PostgreSQL ${outcomes.join(", ")}`);
      assert.ok(elapsed < 6_000, String(elapsed));
      assert.equal(outcomes.length, 1);
      // The lock and statement timeouts are equal, so either PostgreSQL timeout can fire first.
      assert.ok((locked ? ["55P03", "57014"] : ["57014"]).includes(outcomes[0]), String(outcomes[0]));
      assert.equal(await backend(), originalBackend);
      await absent(subject);
      const result = await signup(normal);
      assert.equal((await normal.session(result.accessToken)).id, result.userId);
    }
  });

  // A host in front of the adapter. It answers one statement per query, and takes, refuses or lacks statement batches.
  const hosted = (base, batches) => {
    const one = query => async (sql, parameters) => {
      // The adapter has no rows to return for several statements in one query.
      const rows = await query(sql, parameters);
      if (rows === undefined) throw new Error("Invalid database response.");
      return rows;
    };
    const wrap = lease => ({...lease, query: one(lease.query), ...(batches === "lacks" ? {} : {async batch(statements) {
      if (batches === "refuses") throw Object.assign(new Error("Database operation failed."), {code: "database_failed"});
      const results = [];
      for (const {sql, parameters = []} of statements) results.push(await one(lease.query)(sql, parameters));
      return results;
    }})});
    return {...wrap(base), transaction: work => base.transaction(tx => work(wrap(tx)))};
  };

  for (const batches of ["takes", "refuses", "lacks"]) {
    await t.test(`hook statements and batches commit through a host that ${batches} statement batches`, async () => {
      const first = randomUUID(), second = randomUUID();
      const runtime = new Auth(hosted(port, batches), [provider], Date.now, {async creating(tx) {
        await tx.query(`insert into "${table}" values ($1)`, [first]);
        const [, rows] = await tx.batch([{sql: `insert into "${table}" values ($1)`, parameters: [second]},
          {sql: `select id from "${table}" where id = $1`, parameters: [second]}]);
        assert.deepEqual(rows, [{id: second}]);
      }});
      const result = await signup(runtime);
      assert.equal((await normal.session(result.accessToken)).id, result.userId);
      assert.equal((await port.query(`select id from "${table}" where id in ($1, $2)`, [first, second])).length, 2);
    });

    await t.test(`slow hook batch ends at the budget and frees the signup row through a host that ${batches} statement batches`, async () => {
      const email = `${randomUUID()}@example.test`, opening = Promise.withResolvers(), entered = Promise.withResolvers();
      const sql = "select pg_sleep(3)", outcomes = [];
      const observed = recordStatement(port, sql, outcomes);
      const runtime = new Auth(hosted(observeHookOpening(observed, opening, 1), batches), [provider], Date.now, {async creating(tx) {
        entered.resolve();
        await tx.batch(Array.from({length: 4}, () => ({sql})));
      }});
      const attempt = failed(runtime.signup(email, randomUUID()));
      const started = await startOfBudget(attempt, opening, entered);
      const rejection = attempt.then(() => performance.now() - started);
      // The same email waits on the unique index for as long as the failed signup holds its row.
      const rival = parallel.signup(email, randomUUID()).then(result => ({result, elapsed: performance.now() - started}));
      const [elapsed, waited] = await Promise.all([rejection, rival]);
      t.diagnostic(`host that ${batches} batches: failed after ${Math.round(elapsed)}ms, row free after ${Math.round(waited.elapsed)}ms`);
      assert.ok(elapsed >= 4_500 && elapsed < 6_500, String(elapsed));
      assert.ok(waited.elapsed >= 4_500 && waited.elapsed < 6_500, String(waited.elapsed));
      assert.deepEqual(outcomes, ["completed", "57014"]);
      assert.equal(await backend(), originalBackend);
      assert.equal((await normal.session(waited.result.accessToken)).id, waited.result.userId);
    });
  }
});

test("signup attempt hook runs on the transaction lease with the signup hook budget", async t => {
  const id = "00000000-0000-4000-8000-000000000001";
  let lease, received;
  const {attempt, calls} = fixture(t, undefined, async () => [], async (tx, value) => {
    lease = tx;
    received = value;
    await tx.query("attempt write", []);
  });
  await attempt(id);
  assert.equal(received, id);
  assert.ok(calls.some(call => call.sql === "attempt write"));
  await expired(lease.query("late", []));
  assert.equal(calls.some(call => call.sql === "late"), false);
});

test("signup attempt hook failures and rejections stop the request", async t => {
  const id = "00000000-0000-4000-8000-000000000002";
  await failed(fixture(t, undefined, undefined, async () => { throw new Error("storage unavailable"); }).attempt(id));
  await assert.rejects(fixture(t, undefined, undefined, async () => ({reject: "Signup is not available."})).attempt(id),
    error => error instanceof AuthError && error.status === 422);
  // Without a hook nothing runs.
  await fixture(t, undefined, undefined, undefined).attempt(id);
});
