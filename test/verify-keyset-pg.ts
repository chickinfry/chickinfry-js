import {strict as assert} from "node:assert";
import {spawnSync} from "node:child_process";
import {Repository, and, defineTable, or} from "../src/orm.js";
import type {DatabasePort, Filter, GeneratedColumn} from "../src/orm.js";

// Needs Docker with a local postgres:17-alpine image. Starts one throwaway container and
// removes it. Build with esbuild --bundle --platform=node --format=esm, then run with node.
interface Row {a:number; b:number; c:number; id:number}
const relation = "t_keyset";
const table = defineTable<Row>({name:relation,primaryKey:["id"],updateColumns:[],columns:{a:"a",b:"b",c:"c",id:"id"}});
let captured = {sql:"", params:[] as readonly unknown[]};
const port:DatabasePort = {
  async query(sql, values) { captured = {sql, params: values}; return []; },
  async transaction(work) { return work(this); },
};
const repo = new Repository<Row,Row,Row,Pick<Row,"id">>(port,table);
const c = table.columns;
const names = ["a","b","c"];

async function compiledWhere(filter: Filter): Promise<string> {
  await repo.findMany({where: filter as never});
  let sql = captured.sql.slice(captured.sql.indexOf(" where ") + 7);
  const order = sql.indexOf(" order by ");
  if (order > 0) sql = sql.slice(0, order);
  for (const [index, value] of captured.params.entries()) {
    assert.equal(typeof value, "number");
    sql = sql.replace("$" + (index + 1), String(value));
  }
  return sql;
}

// The generic tree the runtime produced before this change, written out by hand.
function genericWhere(ops: readonly string[], values: readonly number[], form: "nested" | "flat"): string {
  const leaf = (index: number) => `"${names[index]}" ${ops[index]} ${values[index]}`;
  const tied = (index: number) => `"${names[index]}" = ${values[index]}`;
  if (form === "flat") {
    const alternatives = ops.map((_, index) => {
      const terms = [0, 1, 2].slice(0, index).map(tied).concat(leaf(index));
      return terms.length === 1 ? terms[0]! : "(" + terms.join(" and ") + ")";
    });
    return "(" + alternatives.join(" or ") + ")";
  }
  let inner = leaf(ops.length - 1);
  for (let index = ops.length - 2; index >= 0; index -= 1) inner = `${leaf(index)} or (${tied(index)} and (${inner}))`;
  return "(" + inner + ")";
}

type Op = ">" | ">=" | "<" | "<=";
function compare(column: GeneratedColumn<number>, op: Op, value: number): Filter {
  return op === ">" ? column.gt(value) : op === ">=" ? column.gte(value) : op === "<" ? column.lt(value) : column.lte(value);
}
// One page condition per direction and shape: the first column is strict, the last may
// include equality. Two columns use the first and last direction entry.
function pageFilter(ops: readonly Op[], values: readonly number[], form: "nested" | "flat"): Filter {
  const column = [c.a, c.b, c.c];
  const tie = (index: number) => column[index]!.eq(values[index]!);
  const step = (index: number) => compare(column[index]!, ops[index]!, values[index]!);
  if (values.length === 2) return or(step(0), and(tie(0), step(1)));
  return form === "nested"
    ? or(step(0), and(tie(0), or(step(1), and(tie(1), step(2)))))
    : or(step(0), and(tie(0), step(1)), and(tie(0), tie(1), step(2)));
}

const name = "chik-790-keyset-" + process.pid;
function docker(args: string[], input?: string): string {
  const result = spawnSync("docker", args, {input, encoding: "utf8", maxBuffer: 1 << 28});
  if (result.status !== 0) throw new Error("docker " + args.join(" ") + " failed: " + result.stderr);
  return result.stdout;
}
if (spawnSync("docker", ["info"], {encoding: "utf8"}).status !== 0) {
  if (process.env.CI && process.env.CI !== "false" && process.env.CI !== "0") {
    console.error("KEYSET_PG_FAILED docker is not available in CI");
    process.exit(1);
  }
  console.log("KEYSET_PG_SKIPPED docker is not available");
  process.exit(0);
}
const psql = (sql: string) => docker(["exec", "-i", name, "psql", "-U", "postgres", "-At", "-v", "ON_ERROR_STOP=1"], sql);
const lines = (sql: string) => psql(sql).split("\n").filter((line) => line !== "");

docker(["run", "-d", "--rm", "--name", name, "--tmpfs", "/var/lib/postgresql/data", "-e", "POSTGRES_PASSWORD=keyset", "postgres:17-alpine"]);
try {
  for (let attempt = 0; ; attempt += 1) {
    const ready = spawnSync("docker", ["exec", name, "pg_isready", "-U", "postgres"], {encoding: "utf8"});
    if (ready.status === 0) break;
    if (attempt > 60) throw new Error("postgres did not start");
    spawnSync("sleep", ["0.5"]);
  }
  // The entrypoint restarts the server once after init, so wait for the final one.
  for (let attempt = 0; ; attempt += 1) {
    const probe = spawnSync("docker", ["exec", "-i", name, "psql", "-U", "postgres", "-At", "-c", "select 1"], {encoding: "utf8"});
    if (probe.status === 0 && probe.stdout.trim() === "1") break;
    if (attempt > 60) throw new Error("postgres did not accept connections");
    spawnSync("sleep", ["0.5"]);
  }
  console.log(psql("select version()").trim());

  // Ties on the first two columns and NULLs in every sorted column.
  psql(`
    create table ${relation} (id bigint generated always as identity primary key, a int, b int, c int);
    insert into ${relation} (a, b, c)
    select case when i % 97 = 0 then null else i % 50 end,
           case when i % 89 = 0 then null else (i / 50) % 40 end,
           case when i % 83 = 0 then null else i % 7 end
    from generate_series(1, 200000) as i;
    create index ${relation}_abc on ${relation} (a, b, c, id);
    create index ${relation}_abc_desc on ${relation} (a desc, b desc, c desc, id desc);
    analyze ${relation};
  `);
  const total = Number(lines(`select count(*) from ${relation}`)[0]);
  console.log(`rows ${total}, null a ${lines(`select count(*) from ${relation} where a is null`)[0]}, null b ${lines(`select count(*) from ${relation} where b is null`)[0]}, null c ${lines(`select count(*) from ${relation} where c is null`)[0]}`);

  const cursors = [[0,0,0],[1,2,3],[10,20,2],[49,39,6],[50,0,0],[25,10,4],[3,0,0],[-1,0,0],[25,15,3],[48,20,3]] as const;
  const directions = [[">",">",">"],[">",">",">="],["<","<","<"],["<","<","<="]] as const;
  const orders = {asc: 'a, b, c, id', desc: 'a desc, b desc, c desc, id desc'} as const;
  // One digest per query keeps every row and its position; all queries go in one psql call.
  const digestSql = (where: string, order: string) => `select md5(string_agg(id::text, ',' order by ${order})), count(*) from ${relation} where ${where};`;
  const digests = (queries: string[]) => psql(queries.join("\n")).split("\n").filter((line) => line !== "");
  let compared = 0, nonEmpty = 0, partial = 0;
  for (const order of Object.values(orders)) {
    const queries: string[] = [], cases: string[] = [];
    for (const arity of [2, 3]) {
      for (const direction of directions) {
        const ops = arity === 2 ? [direction[0], direction[2]] : direction;
        for (const cursor of cursors) {
          const values = cursor.slice(0, arity);
          for (const form of ["nested", "flat"] as const) {
            const after = await compiledWhere(pageFilter(ops, values, form));
            assert.equal(after, `(${names.slice(0, arity).map(n => `"${n}"`).join(", ")}) ${ops[arity - 1]} (${values.join(", ")})`);
            const label = `arity ${arity} ops ${ops} cursor ${values} form ${form} order ${order}`;
            queries.push(digestSql(genericWhere(ops, values, form), order), digestSql(after, order));
            cases.push(label, label);
          }
        }
      }
    }
    const results = digests(queries);
    assert.equal(results.length, queries.length);
    for (let index = 0; index < cases.length; index += 2) {
      assert.equal(results[index + 1], results[index], "rows or order differ: " + cases[index]);
      compared += 1;
      if (!results[index]!.endsWith("|0")) nonEmpty += 1;
    }
  }

  console.log(`row sets and order identical for ${compared} comparisons, ${nonEmpty} of them non-empty, 6 cursors select a strict part`);

  const plan = (where: string, tail: string) => psql(`explain (analyze, buffers) select id from ${relation} where ${where} order by ${tail}\n`).trim();
  const deep = [48, 20, 3] as const;
  const afterDeep = await compiledWhere(pageFilter([">",">",">"], deep, "nested"));
  const beforeDeep = genericWhere([">",">",">"], deep, "nested");
  const whole = {before: plan(beforeDeep, orders.asc), after: plan(afterDeep, orders.asc)};
  console.log("\n== before, whole table ==\n" + whole.before + "\n\n== after, whole table ==\n" + whole.after);
  assert.match(whole.after, /Index Cond: \(ROW\(a, b, c\) > ROW\(48, 20, 3\)\)/);
  assert.doesNotMatch(whole.before, /Index Cond: \(ROW\(/);
  const page = {before: plan(beforeDeep, orders.asc + " limit 50"), after: plan(afterDeep, orders.asc + " limit 50")};
  console.log("\n== before, page of 50 ==\n" + page.before + "\n\n== after, page of 50 ==\n" + page.after);
  console.log("KEYSET_PG_OK");
} finally {
  spawnSync("docker", ["rm", "-f", "-v", name]);
}
