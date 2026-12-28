import {strict as assert} from "node:assert";
import {spawnSync} from "node:child_process";
import {createRequire} from "node:module";
import {Repository, and, defineTable, not, or} from "../src/orm.js";
import type {DatabasePort, Filter, Order} from "../src/orm.js";
import {waitForPostgres} from "./postgres-startup.js";

// Runs the findFirst, text search and bulk change behavior against a real PostgreSQL 17.
// Needs Docker and the pg driver from internal/database; starts one throwaway container and
// removes it. Build with esbuild --bundle --platform=node --format=esm, then run with node.
// The rows and expected values here are the same ones server/database/orm_many_pg_test.go
// runs in chickinfry-go, so both runtimes are checked against one set of results.
// eslint-disable-next-line @typescript-eslint/no-require-imports
const pg = createRequire(new URL("../internal/database/package.json", import.meta.url))("pg") as {
  Client: new (options: {connectionString: string; connectionTimeoutMillis?: number}) => PgClient;
};
interface PgClient {
  query(text: string, values?: readonly unknown[]): Promise<{rows: Record<string, unknown>[]}>;
  connect(): Promise<void>;
  end(): Promise<void>;
}

if (spawnSync("docker", ["info"], {encoding: "utf8"}).status !== 0) {
  if (process.env.CI && process.env.CI !== "false" && process.env.CI !== "0") {
    console.error("ORM_PG_FAILED docker is not available in CI");
    process.exit(1);
  }
  console.log("ORM_PG_SKIPPED docker is not available");
  process.exit(0);
}

interface Organization {id:string; name:string; note:string|null; weight:number}
interface Member {id:string; organizationId:string; email:string; nickname:string|null}

const text = <Value>(kind: "string" | "id" | "integer", nullable = false) => ({
  kind,
  encode: (value: Value) => {
    if (value === null) return null;
    if (typeof value !== "string" || value.includes("\0")) throw new Error("text required");
    return value;
  },
  decode: (value: unknown) => value as Value,
});
const id = (value: unknown) => {
  if (typeof value !== "string") throw new Error("id required");
  return value;
};
const organizationsTable = defineTable<Organization>({
  name: "organizations", primaryKey: ["id"],
  columns: {
    id: {databaseName: "id", kind: "id", encode: id, decode: (value) => value as string},
    name: {databaseName: "name", ...text<string>("string")},
    note: {databaseName: "note", ...text<string | null>("string", true)},
    weight: {databaseName: "weight", kind: "integer", encode: (value: number) => value, decode: (value) => value as number},
  },
});
const membersTable = defineTable<Member>({
  name: "members", primaryKey: ["id"],
  columns: {
    id: {databaseName: "id", kind: "id", encode: id, decode: (value) => value as string},
    organizationId: {databaseName: "organization_id", kind: "id", encode: id, decode: (value) => value as string},
    email: {databaseName: "email", ...text<string>("string")},
    nickname: {databaseName: "nickname", ...text<string | null>("string", true)},
  },
});

// Shared data. Each id ends in the number the expected lists below use.
const organizationRows: Organization[] = [
  {id: "11111111-1111-4111-8111-111111111111", name: "Acme", note: null, weight: 3},
  {id: "22222222-2222-4222-8222-222222222222", name: "acme corp", note: "100%_done", weight: 1},
  {id: "33333333-3333-4333-8333-333333333333", name: "Bob's Bar", note: "back\\slash", weight: 2},
  {id: "44444444-4444-4444-8444-444444444444", name: "\uac00\uac8c", note: "\uc774\ubaa8\uc9c0 \u{1f414}", weight: 5},
  {id: "55555555-5555-4555-8555-555555555555", name: "Zoo", note: null, weight: 4},
  {id: "66666666-6666-4666-8666-666666666666", name: "50_off", note: "", weight: 1},
];
const memberRows: Member[] = [
  {id: "aaaaaaaa-0000-4000-8000-000000000001", organizationId: organizationRows[0]!.id, email: "lee@example.com", nickname: "chickinfry"},
  {id: "aaaaaaaa-0000-4000-8000-000000000002", organizationId: organizationRows[0]!.id, email: "kim@example.com", nickname: null},
  {id: "aaaaaaaa-0000-4000-8000-000000000003", organizationId: organizationRows[1]!.id, email: "LEE@example.com", nickname: "hen"},
  {id: "aaaaaaaa-0000-4000-8000-000000000004", organizationId: organizationRows[2]!.id, email: "park@example.com", nickname: ""},
  {id: "aaaaaaaa-0000-4000-8000-000000000005", organizationId: organizationRows[2]!.id, email: "choi@example.com", nickname: "50%pig"},
  {id: "aaaaaaaa-0000-4000-8000-000000000006", organizationId: organizationRows[3]!.id, email: "\ud55c\uae00@\uc608\uc2dc.\ud55c\uad6d", nickname: "\ub2ed\u{1f414}"},
];
const number = (id: string) => Number(id.slice(-2)) % 10;

// Shared search cases: [name, column, operator, search text, expected ids as numbers].
const searchCases: readonly [string, "name" | "note" | "email" | "nickname", "contains" | "startsWith" | "endsWith", string, readonly number[]][] = [
  ["case matters", "name", "contains", "acme", [2]],
  ["case matters upper", "name", "contains", "Acme", [1]],
  ["starts with", "name", "startsWith", "Acme", [1]],
  ["starts with lower", "name", "startsWith", "acme", [2]],
  ["ends with", "name", "endsWith", "corp", [2]],
  ["percent inside", "note", "contains", "%", [2]],
  ["underscore inside", "note", "contains", "_", [2]],
  ["percent and underscore", "note", "contains", "100%_done", [2]],
  ["percent at the start", "note", "startsWith", "100%", [2]],
  ["underscore at the end", "note", "endsWith", "_done", [2]],
  ["percent that is not at the end", "note", "endsWith", "%done", []],
  ["underscore in a name", "name", "contains", "0_o", [6]],
  ["underscore prefix", "name", "startsWith", "_", []],
  ["underscore suffix", "name", "endsWith", "_off", [6]],
  ["backslash inside", "note", "contains", "\\", [3]],
  ["backslash before a letter", "note", "contains", "k\\s", [3]],
  ["backslash at the start", "note", "startsWith", "back\\", [3]],
  ["empty text skips null", "note", "contains", "", [2, 3, 4, 6]],
  ["empty text at the end", "note", "endsWith", "", [2, 3, 4, 6]],
  ["empty text on members", "nickname", "contains", "", [1, 3, 4, 5, 6]],
  ["hangul", "name", "contains", "\uac00\uac8c", [4]],
  ["hangul and emoji", "note", "contains", "\uc774\ubaa8\uc9c0 \u{1f414}", [4]],
  ["emoji at the end", "nickname", "endsWith", "\u{1f414}", [6]],
  ["hangul email", "email", "contains", "\uc608\uc2dc", [6]],
  ["email suffix", "email", "endsWith", "@example.com", [1, 2, 3, 4, 5]],
  ["email case", "email", "contains", "EXAMPLE", []],
  ["quote in text", "name", "contains", "Bob's", [3]],
  ["sql injection", "name", "contains", "' or 1=1 --", []],
  ["sql injection at the start", "name", "startsWith", "'; drop table organizations; --", []],
  ["sql injection at the end", "name", "endsWith", "' or ''='", []],
  ["nothing matches", "name", "contains", "zzz", []],
  ["not", "name", "contains", "o", [2, 3, 5, 6]],
];

// Shared composed cases, checked on organizations.name.
const composedCases: readonly [string, () => Filter, readonly number[]][] = [
  ["not", () => not(organizationsTable.columns.name.contains("o")), [1, 4]],
  ["and", () => and(organizationsTable.columns.name.contains("c"), organizationsTable.columns.name.endsWith("e")), [1]],
  ["or", () => or(organizationsTable.columns.name.startsWith("\uac00"), organizationsTable.columns.name.contains("Zoo")), [4, 5]],
  ["not of or", () => not(or(organizationsTable.columns.name.contains("o"), organizationsTable.columns.name.contains("c"))), [4]],
  ["with a comparison", () => and(organizationsTable.columns.name.contains("a"), organizationsTable.columns.weight.lte(2)), [2, 3]],
  ["null stays out", () => and(organizationsTable.columns.note.contains(""), organizationsTable.columns.name.contains("o")), [2, 3, 6]],
];

class PgPort implements DatabasePort {
  constructor(readonly client: InstanceType<typeof pg.Client>, readonly supportsShareLock?: true, readonly statements: string[] = []) {}
  async query(sql: string, parameters: readonly unknown[]) {
    this.statements.push(sql);
    return (await this.client.query(sql, parameters as never[])).rows as Record<string, unknown>[];
  }
  async transaction<T>(work: (tx: DatabasePort) => Promise<T>) {
    await this.client.query("begin");
    try {
      const result = await work(new PgPort(this.client, true, this.statements));
      await this.client.query("commit");
      return result;
    } catch (error) {
      await this.client.query("rollback");
      throw error;
    }
  }
}

const container = "chik-909-orm-" + process.pid;
function docker(args: string[]): string {
  const result = spawnSync("docker", args, {encoding: "utf8", maxBuffer: 1 << 24});
  if (result.status !== 0) throw new Error("docker " + args.join(" ") + " failed: " + result.stderr);
  return result.stdout;
}

const clients: InstanceType<typeof pg.Client>[] = [];
try {
  docker(["run", "-d", "--name", container, "--tmpfs", "/var/lib/postgresql/data", "-e", "POSTGRES_PASSWORD=disposable",
    "-p", "127.0.0.1::5432", "postgres:17-alpine"]);
  let url = "";
  let client!: InstanceType<typeof pg.Client>;
  await waitForPostgres(container, "disposable", async (timeoutMillis) => {
    try {
      url = "postgresql://postgres:disposable@" + docker(["port", container, "5432/tcp"]).trim() + "/postgres?sslmode=disable";
      client = new pg.Client({connectionString: url, connectionTimeoutMillis: timeoutMillis});
      await client.connect();
      return true;
    } catch {
      await client?.end().catch(() => {});
      return false;
    }
  });
  clients.push(client);
  console.log((await client.query("select version()")).rows[0]!.version);

  await client.query(`
    drop table if exists members; drop table if exists organizations;
    create table organizations (id uuid primary key, name text not null, note text null, weight integer not null);
    create table members (id uuid primary key, organization_id uuid not null references organizations(id), email text not null, nickname text null);
  `);
  const port = new PgPort(client);
  const organizations = new Repository<Organization, Organization, Partial<Organization>, Pick<Organization, "id">>(port, organizationsTable);
  const members = new Repository<Member, Member, Partial<Member>, Pick<Member, "id">>(port, membersTable);
  const o = organizationsTable.columns;
  const m = membersTable.columns;
  const columns = {name: o.name, note: o.note, email: m.email, nickname: m.nickname};
  const seed = async () => {
    await client.query("truncate members, organizations");
    await organizations.insertMany(organizationRows);
    await members.insertMany(memberRows);
    port.statements.length = 0;
  };
  const ids = (rows: readonly {id:string}[]) => rows.map((row) => number(row.id)).sort((a, b) => a - b);
  await seed();

  // 1. Text search against PostgreSQL.
  const search = async <Row extends {id: string}>(
    repository: Repository<Row, Row, Partial<Row>, Pick<Row, "id">>,
    column: {contains(value: string): Filter; startsWith(value: string): Filter; endsWith(value: string): Filter},
    order: Order,
    reverse: Order,
    operator: "contains" | "startsWith" | "endsWith",
    value: string,
  ) => {
    const filter: Filter = column[operator](value);
    const rows = await repository.findMany({where: filter, orderBy: order});
    assert.deepEqual(await repository.findMany({where: () => filter, orderBy: order}), rows, "through a function");
    assert.equal(await repository.count(() => filter), rows.length, "count");
    assert.equal((await repository.findMany({where: filter, orderBy: reverse})).length, rows.length, "reversed order");
    const first = await repository.findFirst({where: filter, orderBy: order});
    assert.equal(first?.id ?? null, rows[0]?.id ?? null, "first");
    return ids(rows);
  };
  let searched = 0;
  for (const [name, column, operator, value, expected] of searchCases) {
    const found = column === "email" || column === "nickname"
      ? await search(members, m[column], m.id.asc(), m.id.desc(), operator, value)
      : await search(organizations, o[column], o.id.asc(), o.id.desc(), operator, value);
    assert.deepEqual(found, expected, name);
    searched += 1;
  }
  for (const [name, make, expected] of composedCases) {
    assert.deepEqual(ids(await organizations.findMany({where: make(), orderBy: o.id.asc()})), expected, name);
    assert.equal(await organizations.count(make()), expected.length, name + " count");
    searched += 1;
  }
  console.log(`text search: ${searched} cases match PostgreSQL`);

  // 2. findFirst.
  port.statements.length = 0;
  const first = await organizations.findFirst();
  assert.ok(first && organizationRows.some((row) => row.id === first!.id), "a row without a condition");
  assert.equal(port.statements.length, 1);
  assert.equal(port.statements[0], 'select "id", "name", "note", "weight" from "public"."organizations" limit $1');
  assert.deepEqual((await organizations.findFirst({orderBy: c => [c.weight.asc(), c.id.asc()]}))?.id, organizationRows[1]!.id);
  assert.deepEqual((await organizations.findFirst({orderBy: c => [c.weight.asc(), c.id.asc()], offset: 1}))?.id, organizationRows[5]!.id);
  assert.deepEqual((await organizations.findFirst({orderBy: c => [c.weight.asc(), c.id.asc()], offset: 2}))?.id, organizationRows[2]!.id);
  assert.equal(await organizations.findFirst({orderBy: c => [c.weight.asc(), c.id.asc()], offset: 6}), null);
  assert.deepEqual((await organizations.findFirst({orderBy: c => c.weight.desc()}))?.id, organizationRows[3]!.id);
  assert.equal(await organizations.findFirst({where: o.name.contains("zzz")}), null);
  assert.deepEqual(await organizations.findFirst({where: o.name.contains("acme"), select: {name: true}}), {name: "acme corp"});
  assert.deepEqual(await organizations.findFirst({where: o.name.eq("Acme")}), organizationRows[0]);
  assert.equal(port.statements.length, 9);
  assert.deepEqual(port.statements.filter((statement) => statement.endsWith(`order by "weight" desc limit $1`)), [`select "id", "name", "note", "weight" from "public"."organizations" order by "weight" desc limit $1`]);
  assert.deepEqual(await port.transaction((tx) => new Repository<Organization>(tx, organizationsTable).findFirst({where: o.name.contains("acme"), lock: "share"})), organizationRows[1]);
  assert.match(port.statements.at(-1)!, / limit \$2 for share$/);
  assert.equal(port.statements.length, 10, "begin and commit are not statements of the read");
  const beforeLock = port.statements.length;
  await assert.rejects(organizations.findFirst({lock: "share"}), /shared read locks/);
  await assert.rejects(members.findFirst({where: m.id.contains("aaaa")}), /string column/);
  await assert.rejects(async () => members.findFirst({where: m.email.contains("a\0b")}), /NUL/);
  assert.equal(port.statements.length, beforeLock, "rejected reads must not reach PostgreSQL");
  console.log("findFirst: order, offset, lock, empty result and NULL columns match");

  // 3. updateMany and deleteMany.
  const statementsBefore = () => port.statements.length;
  const nicknames = async () => (await members.findMany({orderBy: m.id.asc()})).map((row) => row.nickname);
  const original = ["chickinfry", null, "hen", "", "50%pig", "\ub2ed\u{1f414}"];
  assert.deepEqual(await nicknames(), original);

  // A missing condition is refused before any SQL, so it cannot change the whole table.
  for (const missing of [undefined, null, () => undefined, () => null]) {
    const before = statementsBefore();
    await assert.rejects(members.updateMany(missing as never, {nickname: "x"}), /requires a where condition/);
    await assert.rejects(members.deleteMany(missing as never), /requires a where condition/);
    assert.equal(port.statements.length, before);
  }
  for (const patch of [{}, {unknown: "x"} as never, {id: "bbbbbbbb-0000-4000-8000-000000000001"}]) {
    const before = statementsBefore();
    await assert.rejects(members.updateMany(m => m.email.contains("lee"), patch), /No columns to update|Unknown update column/);
    assert.equal(port.statements.length, before);
  }
  for (const make of [() => m.id.contains("aaaa"), () => m.email.contains("a\0b")]) {
    const before = statementsBefore();
    await assert.rejects(async () => members.updateMany(make(), {nickname: "x"}), /string column|NUL/);
    await assert.rejects(async () => members.deleteMany(make()), /string column|NUL/);
    assert.equal(port.statements.length, before);
  }
  assert.deepEqual(await nicknames(), original, "refused changes leave the rows alone");

  assert.equal(await members.updateMany(m.nickname.contains("50%pig"), {nickname: "percent"}), 1);
  let before = statementsBefore();
  assert.equal(await members.updateMany(m.email.endsWith("@example.com"), {nickname: "bulk"}), 5);
  assert.equal(port.statements.length - before, 1, "updateMany is one statement");
  assert.deepEqual(await nicknames(), ["bulk", "bulk", "bulk", "bulk", "bulk", "\ub2ed\u{1f414}"]);
  before = statementsBefore();
  assert.equal(await members.updateMany(c => c.email.startsWith("LEE"), {nickname: "upper"}), 1);
  assert.equal(port.statements.length - before, 1);
  assert.equal((await members.findMany({where: m.email.eq("lee@example.com")}))[0]!.nickname, "bulk");
  assert.equal(await members.updateMany(m.email.contains("nobody"), {nickname: "x"}), 0);
  assert.equal(await members.updateMany(m.email.contains("' or 1=1 --"), {nickname: "pwned"}), 0);
  assert.equal(await members.count(m.nickname.contains("pwned")), 0);
  assert.equal(await members.updateMany(c => and(c.email.contains("example.com"), c.nickname.contains("upper")), {nickname: "third"}), 1);
  assert.deepEqual(await nicknames(), ["bulk", "bulk", "third", "bulk", "bulk", "\ub2ed\u{1f414}"]);

  await seed();
  // Inside a transaction the change runs on that transaction and disappears when it rolls back.
  await assert.rejects(port.transaction(async (tx) => {
    const inTransaction = new Repository<Member>(tx, membersTable);
    assert.equal(await inTransaction.updateMany(inTransaction.table.columns.email.endsWith("@example.com"), {nickname: "rolled back"}), 5);
    assert.match(port.statements.at(-1)!, /^with updated as \(update "public"\."members" set "nickname" = \$1 where "email" like \$2 escape '\\' returning 1\)/);
    throw new Error("roll it back");
  }), /roll it back/);
  assert.deepEqual(await nicknames(), original, "a rolled back change is not stored");
  const peek = new pg.Client({connectionString: url});
  await peek.connect();
  clients.push(peek);
  const peekNicknames = async () => (await peek.query("select json_agg(nickname order by id) as nicknames from members")).rows[0]!.nicknames;
  assert.deepEqual(await peekNicknames(), original);
  await port.transaction(async (tx) => {
    assert.equal(await new Repository<Member>(tx, membersTable).updateMany(m.email.endsWith("@example.com"), {nickname: "committed"}), 5);
    assert.deepEqual(await nicknames(), ["committed", "committed", "committed", "committed", "committed", "\ub2ed\u{1f414}"], "the transaction reads its own change");
    assert.deepEqual(await peekNicknames(), original, "another connection does not read an uncommitted change");
  });
  assert.deepEqual(await peekNicknames(), ["committed", "committed", "committed", "committed", "committed", "\ub2ed\u{1f414}"]);
  assert.deepEqual(await nicknames(), ["committed", "committed", "committed", "committed", "committed", "\ub2ed\u{1f414}"]);
  await seed();

  before = statementsBefore();
  assert.equal(await members.deleteMany(m.email.contains("example.com")), 5);
  assert.equal(port.statements.length - before, 1, "deleteMany is one statement");
  assert.deepEqual(await nicknames(), ["\ub2ed\u{1f414}"]);
  assert.equal(await members.deleteMany(m.email.contains("\uc5c6\uc74c")), 0);
  assert.equal(await members.deleteMany(m.email.contains("'; drop table members; --")), 0);
  assert.equal(await members.count(), 1);
  await seed();
  await assert.rejects(port.transaction(async (tx) => {
    assert.equal(await new Repository<Member>(tx, membersTable).deleteMany(m.email.endsWith("@example.com")), 5);
    throw new Error("roll it back");
  }), /roll it back/);
  assert.equal(await members.count(), 6, "a rolled back delete keeps every row");
  assert.deepEqual(await nicknames(), original);
  console.log("updateMany and deleteMany: counts, one statement each, transactions and refused input match");

  // 4. incrementIf without set columns and under concurrent contention.
  await seed();
  const target = organizationRows[0]!;
  assert.equal(await organizations.incrementIf({id: target.id}, c => c.weight.lt(3), {weight: 1}, {}), undefined);
  assert.deepEqual(await organizations.findById({id: target.id}), target);

  const emptyPatch = await organizations.incrementIf({id: target.id}, c => c.weight.lt(5), {weight: 1}, {});
  assert.deepEqual(emptyPatch, {...target, weight: 4});
  assert.equal(
    port.statements.at(-1),
    'update "public"."organizations" set "weight" = "weight" + $1 where ("id" = $2 and "weight" < $3) returning "id", "name", "note", "weight"',
  );

  const omittedPatch = await organizations.incrementIf({id: target.id}, c => c.weight.lt(5), {weight: 1});
  assert.deepEqual(omittedPatch, {...target, weight: 5});
  assert.equal(
    port.statements.at(-1),
    'update "public"."organizations" set "weight" = "weight" + $1 where ("id" = $2 and "weight" < $3) returning "id", "name", "note", "weight"',
  );
  assert.equal(await organizations.incrementIf({id: target.id}, c => c.weight.lt(5), {weight: 1}), undefined);
  assert.equal((await organizations.findById({id: target.id}))?.weight, 5);

  const undefinedPatchField = await organizations.incrementIf({id: target.id}, c => c.weight.lte(5), {weight: 2}, {note: undefined});
  assert.deepEqual(undefinedPatchField, {...target, weight: 7});
  const withPatch = await organizations.incrementIf({id: target.id}, c => c.weight.eq(7), {weight: 1}, {note: "capped"});
  assert.deepEqual(withPatch, {...target, weight: 8, note: "capped"});
  assert.equal(
    port.statements.at(-1),
    'update "public"."organizations" set "weight" = "weight" + $1, "note" = $2 where ("id" = $3 and "weight" = $4) returning "id", "name", "note", "weight"',
  );

  const beforeBadIncrement = statementsBefore();
  await assert.rejects(organizations.incrementIf({id: target.id}, c => c.weight.lt(10), {}), /^Error: No columns to increment\.$/);
  await assert.rejects(organizations.incrementIf({id: target.id}, c => c.weight.lt(10), {}, {note: "x"}), /^Error: No columns to increment\.$/);
  await assert.rejects(
    organizations.incrementIf({id: target.id}, c => c.weight.lt(10), {weight: 1}, {weight: 9}),
    /^Error: A column cannot be incremented and set together\.$/,
  );
  assert.equal(port.statements.length, beforeBadIncrement, "rejected incrementIf calls must not reach PostgreSQL");

  const limit = 5;
  const attempts = 20;
  await organizations.update({id: target.id}, {weight: 0, note: null});
  const concurrentRepos = await Promise.all(Array.from({length: attempts}, async () => {
    const conn = new pg.Client({connectionString: url});
    await conn.connect();
    clients.push(conn);
    return new Repository<Organization, Organization, Partial<Organization>, Pick<Organization, "id">>(new PgPort(conn), organizationsTable);
  }));
  const results = await Promise.all(concurrentRepos.map((repo, index) => (
    index % 2 === 0
      ? repo.incrementIf({id: target.id}, c => c.weight.lt(limit), {weight: 1})
      : repo.incrementIf({id: target.id}, c => c.weight.lt(limit), {weight: 1}, {})
  )));
  const updated = results.filter((row): row is Organization => row !== undefined);
  assert.equal(updated.length, limit, "concurrent incrementIf must stop at the limit");
  assert.deepEqual(updated.map((row) => row.weight).sort((a, b) => a - b), [1, 2, 3, 4, 5]);
  assert.equal(results.filter((row) => row === undefined).length, attempts - limit);
  assert.deepEqual(await organizations.findById({id: target.id}), {...target, weight: limit, note: null});
  console.log("incrementIf: empty patch, omitted patch, set patch and concurrent limit match");

  // Keyset row-comparison soundness and next-page pagination against real PostgreSQL 17.
  interface KeysetRow {id:number; a:number; b:number; c:number; d:number}
  const intCol = (databaseName: string) => ({
    databaseName,
    kind: "integer" as const,
    encode: (value: number) => value,
    decode: (value: unknown) => value as number,
  });
  const keysetTable = defineTable<KeysetRow>({
    name: "keyset_probe", primaryKey: ["id"], updateColumns: [],
    columns: {id: intCol("id"), a: intCol("a"), b: intCol("b"), c: intCol("c"), d: intCol("d")},
  });
  await client.query(`
    drop table if exists keyset_probe;
    create table keyset_probe (id int primary key, a int not null, b int not null, c int not null, d int not null);
    insert into keyset_probe values
      (1, 1, 3, 0, 0),
      (2, 1, 2, 4, 0),
      (3, 2, 0, 0, 0),
      (4, 1, 2, 3, 0),
      (5, 1, 2, 3, 5),
      (6, 9, 7, 0, 0),
      (7, 9, 8, 6, 0),
      (8, 8, 9, 9, 9),
      (9, 1, 2, 4, 1),
      (10, 1, 3, 2, 2);
  `);
  const keysetRepo = new Repository<KeysetRow, KeysetRow, KeysetRow, Pick<KeysetRow, "id">>(port, keysetTable);
  const {a, b, c, d} = keysetTable.columns;
  const soundnessCases: readonly [string, Filter, string, readonly number[]][] = [
    [
      "nested invalid conjunction ascending",
      or(a.gt(1), and(a.eq(1), b.gt(2), b.eq(2), c.gt(3))),
      "select id from keyset_probe where (a > 1 or (a = 1 and b > 2 and b = 2 and c > 3)) order by id",
      [3, 6, 7, 8],
    ],
    [
      "nested invalid conjunction descending",
      or(a.lt(9), and(a.eq(9), b.lt(8), b.eq(8), c.lt(7))),
      "select id from keyset_probe where (a < 9 or (a = 9 and b < 8 and b = 8 and c < 7)) order by id",
      [1, 2, 3, 4, 5, 8, 9, 10],
    ],
    [
      "nested invalid conjunction inclusive",
      or(a.gt(1), and(a.eq(1), b.gt(2), b.eq(2), c.gte(3))),
      "select id from keyset_probe where (a > 1 or (a = 1 and b > 2 and b = 2 and c >= 3)) order by id",
      [3, 6, 7, 8],
    ],
    [
      "deeply nested invalid conjunction",
      or(a.gt(1), and(a.eq(1), or(b.gt(2), and(b.eq(2), c.gt(3), c.eq(3), d.gt(4))))),
      "select id from keyset_probe where (a > 1 or (a = 1 and (b > 2 or (b = 2 and c > 3 and c = 3 and d > 4)))) order by id",
      [1, 3, 6, 7, 8, 10],
    ],
  ];
  for (const [label, filter, rawSql, expectedIds] of soundnessCases) {
    const rawIds = (await client.query(rawSql)).rows.map(row => row.id as number);
    assert.deepEqual(rawIds, expectedIds, `raw SQL baseline mismatch for ${label}`);
    const ormIds = (await keysetRepo.findMany({where: filter, orderBy: k => k.id.asc()})).map(row => row.id);
    assert.deepEqual(ormIds, rawIds, `${label}: ORM returned different rows than original SQL`);
    assert.doesNotMatch(port.statements.at(-1)!, /\("a", "b"/, `${label} must not rewrite into a row comparison`);
  }

  // Valid keyset pagination across tied keys must still rewrite to row comparison and preserve exact order.
  const pageSize = 3;
  const pagedIds: number[] = [];
  let cursor: KeysetRow | undefined;
  for (;;) {
    const last = cursor;
    const page = await keysetRepo.findMany({
      where: last
        ? or(a.gt(last.a), and(a.eq(last.a), or(b.gt(last.b), and(b.eq(last.b), or(c.gt(last.c), and(c.eq(last.c), d.gt(last.d)))))))
        : undefined,
      orderBy: [a.asc(), b.asc(), c.asc(), d.asc()],
      limit: pageSize,
    });
    if (last) {
      assert.match(port.statements.at(-1)!, /where \("a", "b", "c", "d"\) > \(\$1, \$2, \$3, \$4\)/);
    }
    pagedIds.push(...page.map(row => row.id));
    if (page.length < pageSize) break;
    cursor = page.at(-1);
  }
  const allOrderedIds = (await client.query("select id from keyset_probe order by a asc, b asc, c asc, d asc")).rows.map(row => row.id as number);
  assert.deepEqual(pagedIds, allOrderedIds, "valid nested keyset pagination must match full ordered scan");

  // Confirm PostgreSQL uses the composite B-tree index condition for valid keyset next-page reads.
  await client.query(`
    drop table if exists keyset_index_probe;
    create table keyset_index_probe (id int primary key, a int not null, b int not null, c int not null, d int not null);
    insert into keyset_index_probe select g, g / 50, g % 50, g, 0 from generate_series(1, 50000) g;
    create index keyset_index_probe_ab on keyset_index_probe (a, b, id);
    analyze keyset_index_probe;
  `);
  const indexTable = defineTable<KeysetRow>({
    name: "keyset_index_probe", primaryKey: ["id"], updateColumns: [],
    columns: {id: intCol("id"), a: intCol("a"), b: intCol("b"), c: intCol("c"), d: intCol("d")},
  });
  const indexRepo = new Repository<KeysetRow, KeysetRow, KeysetRow, Pick<KeysetRow, "id">>(port, indexTable);
  const {a: ia, b: ib} = indexTable.columns;
  const pageRows = await indexRepo.findMany({
    where: or(ia.gt(500), and(ia.eq(500), ib.gt(20))),
    orderBy: [ia.asc(), ib.asc()],
    limit: 20,
  });
  const nextSql = port.statements.at(-1)!;
  assert.match(nextSql, /where \("a", "b"\) > \(\$1, \$2\)/);
  assert.equal(pageRows.length, 20);
  const explainRows = (await client.query(`explain (format text, costs off) ${nextSql}`, [500, 20, 20])).rows;
  const explainPlan = explainRows.map(row => String(Object.values(row)[0])).join("\n");
  assert.match(explainPlan, /Index Cond: \(ROW\(a, b\) > ROW\(500, 20\)\)/, `expected row-comparison Index Cond:\n${explainPlan}`);
  console.log("keyset soundness and next-page index condition: verified on PostgreSQL 17");
  console.log("ORM_PG_OK");
} finally {
  await Promise.all(clients.map((open) => open.end().catch(() => {})));
  spawnSync("docker", ["rm", "-f", "-v", container]);
}
