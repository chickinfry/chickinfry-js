import {strict as assert} from "node:assert";
import {MissingMutationTargetError, Repository, decodeBigIntValue, decodeValue, defineTable, encodeBigIntValue, encodeValue, and, not, or} from "../src/orm.js";
import type {DatabasePort, Filter, FindByIdOptions, FindFirstOptions, FindManyOptions} from "../src/orm.js";
import {insertIfAbsent} from "../src/auth/host.js";
import {updateManyIf} from "../src/orm.js";
import {findFirstPartitionHead, findFirstValues} from "../src/orm-internal.js";

interface Row {id:string; quantity:number; note:string|null}
const table=defineTable<Row>({name:"items",primaryKey:["id"],updateColumns:["quantity","note"],columns:{id:"id",quantity:"quantity",note:{databaseName:"note",encode:value=>encodeValue("string",true,value)}}});
let rows: readonly Record<string,unknown>[]=[];
let calls=0;
let sql="";
let parameters: readonly unknown[]=[];
let failure: Error|undefined;
const port:DatabasePort={async query(query,values){calls++;sql=query;parameters=values;if(failure)throw failure;return rows;},async transaction(work){return work(this);}};
const repo=new Repository<Row,Partial<Row>,Partial<Row>,Pick<Row,"id">>(port,table);
assert.equal(await repo.findById({id:"missing"}),null,"missing findById must return null");
assert.equal(await repo.delete({id:"missing"}),null,"missing delete must return null");
const notFound = (message: string) => (error: unknown) =>
  error instanceof MissingMutationTargetError && error.name === "MissingMutationTargetError" &&
  error.code === "not_found" && error.message === message;
await assert.rejects(repo.update({id:"missing"},{note:"new"}), notFound("Update target was not found."));
await assert.rejects(repo.increment({id:"missing"},{quantity:1}), notFound("Increment target was not found."));
assert.equal(await repo.updateIf({id:"missing"},table.columns.quantity.eq(1),{quantity:2}),undefined);
await assert.rejects(insertIfAbsent(repo, {quantity:2} as Row), /Insert-if-absent requires every primary key value\./);
await assert.rejects(repo.upsert({quantity:2} as Row), /Upsert requires every primary key value\./);
const item = {id:"one",quantity:2,note:null};
assert.equal(await insertIfAbsent(repo, item), false);
assert.match(sql, /^insert into "public"\."items" .* on conflict \("id"\) do nothing returning /);
assert.deepEqual(parameters, ["one", 2, null]);
rows=[{id:"one",quantity:2,note:null}];
assert.equal(await insertIfAbsent(repo, item), true);
assert.deepEqual(await repo.findById({id:"one"}),{id:"one",quantity:2,note:null});
assert.deepEqual(await repo.delete({id:"one"}),{id:"one",quantity:2,note:null});
assert.match(sql,/^delete from "public"\."items" where "id" = \$1 returning /);
assert.deepEqual(parameters,["one"]);
const privateTable = defineTable<Row>({
  schema: "chik_delivery", name: "items", primaryKey: ["id"],
  columns: {id: "id", quantity: "quantity", note: "note"},
});
const privateRepo = new Repository<Row>(port, privateTable);
await privateRepo.findById({id: item.id});
assert.match(sql, / from "chik_delivery"\."items" where /);
await insertIfAbsent(privateRepo, item);
assert.match(sql, /^insert into "chik_delivery"\."items" .* on conflict /);
await privateRepo.update({id: item.id}, {quantity: 3});
assert.match(sql, /^update "chik_delivery"\."items" set /);
await privateRepo.delete({id: item.id});
assert.match(sql, /^delete from "chik_delivery"\."items" where /);
for(const [filter,operator,value] of [
 [table.columns.quantity.eq(1),"=",1],[table.columns.quantity.ne(2),"<>",2],
 [table.columns.quantity.gt(3),">",3],[table.columns.quantity.gte(4),">=",4],
 [table.columns.quantity.lt(5),"<",5],[table.columns.quantity.lte(6),"<=",6],
] as const){await repo.findMany({where:filter});assert.match(sql,new RegExp('where "quantity" '+operator+' \\$1$'));assert.deepEqual(parameters,[value]);}
await repo.findMany({where:table.columns.quantity.isIn([1,2])});
assert.ok(sql.endsWith('where "quantity" in ($1, $2)'));assert.deepEqual(parameters,[1,2]);
await repo.findMany({where:table.columns.quantity.isIn([])});assert.ok(sql.endsWith("where 1 = 0"));
await repo.findMany({where:or(table.columns.note.isIn(["x"]),table.columns.note.isNull())});
assert.ok(sql.endsWith('where ("note" in ($1) or "note" is null)'));assert.deepEqual(parameters,["x"]);
await repo.findMany({where:table.columns.note.isNotNull()});assert.ok(sql.endsWith('where "note" is not null'));
const before=calls;
for(const make of [()=>table.columns.note.eq(null as never),()=>table.columns.note.ne(null as never),()=>table.columns.note.isIn(["x",null] as never)]){
 await assert.rejects(async()=>repo.findMany({where:make()}),/null|NULL/);
}
for(const filter of [{kind:"comparison",column:table.columns.note,operator:"=",value:null},{kind:"in",column:table.columns.note,values:[null]}]){
 await assert.rejects(repo.findMany({where:filter as Filter}),/null|NULL/);
}
assert.equal(calls,before,"null comparisons must never reach the database");
rows = [{id: "one", quantity: 2, note: null}];
const selected = await repo.findMany({select: {id: true, quantity: true}});
assert.deepEqual(selected, [{id: "one", quantity: 2}]);
assert.match(sql, /^select "id", "quantity" from "public"\."items"$/);
rows = [{id: "one"}];
assert.deepEqual(await repo.findById({id: "one"}, {select: {id: true}}), {id: "one"});
assert.match(sql, /select "id" from "public"\."items" where "id" = \$1 limit \$2$/);
const beforeSelect = calls;
await assert.rejects(repo.findMany({select: {unknown: true} as never}), /Unknown select column: unknown/);
await assert.rejects(repo.findMany({select: {id: false}}), /Select requires at least one declared column/);
await assert.rejects(repo.findMany({select: {id: "yes"} as never}), /Select values must be booleans: id/);
for (const select of [null, ["id"], true, "id", 1]) {
  await assert.rejects(repo.findMany({select: select as never}), /select input must be an object/);
  await assert.rejects(repo.findById({id: "one"}, {select: select as never}), /select input must be an object/);
}
assert.equal(calls, beforeSelect, "invalid selections must never reach the database");
rows = [{}];
await assert.rejects(repo.findMany({select: {id: true}}), /Database result column is missing: id/);

rows = [{count: "2"}];
assert.equal(await privateRepo.count(columns => columns.quantity.gte(2)), 2);
assert.match(sql, /^select count\(\*\)::text as count from "chik_delivery"\."items" where "quantity" >= \$1$/);
assert.deepEqual(parameters, [2]);
rows = [{count: "0"}];
assert.equal(await repo.count(), 0);
rows = [{count: "9007199254740992"}];
await assert.rejects(repo.count(), /Invalid row count/);

// A bulk change without a condition is refused before any SQL, so a whole table cannot change by omission.
const beforeGuard = calls;
for (const missing of [undefined, null, () => undefined, () => null]) {
  await assert.rejects(repo.updateMany(missing as never, {note: "x"}), /updateMany requires a where condition/);
  await assert.rejects(repo.deleteMany(missing as never), /deleteMany requires a where condition/);
  await assert.rejects(updateManyIf(repo, missing as never, {note: "x"}), /updateMany requires a where condition/);
}
assert.equal(calls, beforeGuard, "a missing condition must never reach the database");
rows = [{count: "2"}];
assert.equal(await repo.updateMany(() => table.columns.id.isIn(["one", "two"]), {note: null}), 2);
assert.equal(calls, beforeGuard + 1);
assert.equal(sql, 'with updated as (update "public"."items" set "note" = $1 where "id" in ($2, $3) returning 1) select count(*)::text as count from updated');
assert.deepEqual(parameters, [null, "one", "two"]);
rows = [{count: "0"}];
assert.equal(await repo.deleteMany(c => c.id.isIn([])), 0);
assert.equal(sql, 'with deleted as (delete from "public"."items" where 1 = 0 returning 1) select count(*)::text as count from deleted');
assert.equal(await repo.deleteMany(c => c.id.eq("missing")), 0);
assert.equal(sql, 'with deleted as (delete from "public"."items" where "id" = $1 returning 1) select count(*)::text as count from deleted');
const beforePatchGuard = calls;
for (const patch of [{}, {unknown: "x"}, {id: "other"}]) {
  await assert.rejects(repo.updateMany(c => c.id.eq("one"), patch as never), /No columns to update|Unknown update column/);
}
assert.equal(calls, beforePatchGuard, "an invalid patch must never reach the database");
rows = [{count: "2"}];
assert.equal(await updateManyIf(repo, columns => columns.id.isIn(["one", "two"]), {note: null}), 2);
assert.equal(calls, beforePatchGuard + 1);
assert.equal(sql, 'with updated as (update "public"."items" set "note" = $1 where "id" in ($2, $3) returning 1) select count(*)::text as count from updated');
assert.deepEqual(parameters, [null, "one", "two"]);
rows = [{count: "0"}];
assert.equal(await updateManyIf(repo, columns => columns.id.isIn([]), {note: null}), 0);
await assert.rejects(updateManyIf(repo, columns => columns.id.eq("one"), {id: "wrong"}), /Unknown update column/);
rows = [{count: "9007199254740992"}];
await assert.rejects(repo.updateMany(c => c.id.eq("one"), {note: "x"}), /Invalid row count/);
await assert.rejects(repo.deleteMany(c => c.id.eq("one")), /Invalid row count/);

const beforeBulk = calls;
await repo.insertMany([]);
assert.equal(calls, beforeBulk);
await privateRepo.insertMany([{id: "one", quantity: 1}, {id: "two", note: null}]);
assert.equal(calls, beforeBulk + 1);
assert.match(sql, /^insert into "chik_delivery"\."items" \("id", "quantity", "note"\) values \(\$1, \$2, default\), \(\$3, default, \$4\)$/);
assert.deepEqual(parameters, ["one", 1, "two", null]);
const beforeLock = calls;
await assert.rejects(repo.findById({id: "one"}, {lock: "share"}), /shared read locks/);
assert.equal(calls, beforeLock);
const transactionRepo = new Repository<Row>({...port, supportsShareLock: true}, table);
rows = [];
assert.equal(await transactionRepo.findById({id: "missing"}, {lock: "share"}), null);
assert.match(sql, /limit \$2 for share$/);
assert.deepEqual(await transactionRepo.findMany({lock: "share"}), []);
assert.match(sql, /from "public"\."items" for share$/);
rows = [{id: "one"}];
assert.deepEqual(await transactionRepo.findById({id: "one"}, {select: {id: true}, lock: "share"}), {id: "one"});
assert.match(sql, /^select "id".* for share$/);

failure=Object.assign(new Error("database unavailable"),{code:"database_failed"});
await assert.rejects(repo.update({id:"one"},{quantity:1}),error=>error === failure);
await assert.rejects(repo.increment({id:"one"},{quantity:1}),error=>error === failure);
failure=undefined;
const strictTable = defineTable<Row>({
  name: "items",
  primaryKey: ["id"],
  columns: {
    id: {databaseName: "id", encode: value => encodeValue("string", false, value), decode: value => encodeValue("string", false, value) as string},
    quantity: {databaseName: "quantity", encode: value => encodeValue("integer", false, value), decode: value => encodeValue("integer", false, value) as number},
    note: {databaseName: "note", encode: value => encodeValue("string", true, value), decode: value => encodeValue("string", true, value) as string | null},
  },
});
const strictRepo = new Repository<Row>(port, strictTable);
rows = [{id: "one", quantity: 2, note: "acct"}];
const headRow = await findFirstPartitionHead(strictRepo, {
  where: c => c.quantity.lte(5),
  head: {partitionKey: "note", partitionOrder: ["quantity", "id"], siblingWhere: c => c.quantity.gt(0)},
  orderBy: c => [c.quantity.asc(), c.id.asc()],
});
assert.deepEqual(headRow, {id: "one", quantity: 2, note: "acct"});
// One uncorrelated subquery ranks the matching rows of every partition and selects the first row in the order.
assert.equal(
  sql,
  'select m."id", m."quantity", m."note" from "public"."items" m where m."id" = (select "id" from (select "id", "sort_0", "sort_1" from (select m."id" as "id", m."quantity" as "sort_0", m."id" as "sort_1" from (select e."id", e."quantity", e."note", rank() over (partition by e."note" order by e."quantity" asc, e."id" asc) as "head_rank" from "public"."items" e where e."note" is not null and (e."quantity" > $1)) m where m."head_rank" = 1 and ("quantity" <= $2) order by "sort_0" asc, "sort_1" asc) heads union all select "id", "sort_0", "sort_1" from (select m."id" as "id", m."quantity" as "sort_0", m."id" as "sort_1" from "public"."items" m where m."note" is null and ("quantity" <= $2) order by "sort_0" asc, "sort_1" asc) unkeyed order by "sort_0" asc, "sort_1" asc limit 1) first) order by m."quantity" asc, m."id" asc limit 1',
);
assert.deepEqual(parameters, [0, 5]);
rows = [];
assert.equal(await findFirstPartitionHead(strictRepo, {
  head: {partitionKey: "note", partitionOrder: ["id"]},
  orderBy: c => c.id.asc(),
}), undefined);
assert.equal(
  sql,
  'select m."id", m."quantity", m."note" from "public"."items" m where m."id" = (select "id" from (select "id", "sort_0" from (select m."id" as "id", m."id" as "sort_0" from (select e."id", e."note", rank() over (partition by e."note" order by e."id" asc) as "head_rank" from "public"."items" e where e."note" is not null) m where m."head_rank" = 1 order by "sort_0" asc) heads union all select "id", "sort_0" from (select m."id" as "id", m."id" as "sort_0" from "public"."items" m where m."note" is null order by "sort_0" asc) unkeyed order by "sort_0" asc limit 1) first) order by m."id" asc limit 1',
);
// Without a filter the filter's parameters are gone, and without a single-column primary key nothing is sent.
assert.deepEqual(parameters, []);
const paired = defineTable<{left: string; right: string}>({name: "pairs", primaryKey: ["left", "right"], columns: {left: "left", right: "right"}});
await assert.rejects(findFirstPartitionHead(new Repository(port, paired), {
  head: {partitionKey: "left", partitionOrder: ["right"]}, orderBy: c => c.right.asc(),
}), /single-column primary key/);
await assert.rejects(findFirstValues(new Repository(port, paired), {
  first: {column: "right", head: {partitionKey: "left", partitionOrder: ["right"]}, orderBy: c => c.right.asc()},
}), /single-column primary key/);
rows = [{firstQty: null, maxNote: "z"}];
const firstValues = await findFirstValues(strictRepo, {
  firstQty: {
    column: "quantity",
    where: c => c.quantity.gte(1),
    head: {partitionKey: "note", partitionOrder: ["id"]},
    orderBy: c => c.quantity.asc(),
  },
  maxNote: {
    column: "note",
    where: c => c.note.isNotNull(),
    orderBy: c => c.note.desc(),
  },
});
assert.deepEqual(firstValues, {firstQty: null, maxNote: "z"});
assert.equal(
  sql,
  'select (select m."quantity" from "public"."items" m where m."id" = (select "id" from (select "id", "sort_0" from (select m."id" as "id", m."quantity" as "sort_0" from (select e."id", e."quantity", e."note", rank() over (partition by e."note" order by e."id" asc) as "head_rank" from "public"."items" e where e."note" is not null) m where m."head_rank" = 1 and ("quantity" >= $1) order by "sort_0" asc) heads union all select "id", "sort_0" from (select m."id" as "id", m."quantity" as "sort_0" from "public"."items" m where m."note" is null and ("quantity" >= $1) order by "sort_0" asc) unkeyed order by "sort_0" asc limit 1) first) order by m."quantity" asc limit 1) as "firstQty", (select m."note" from "public"."items" m where (m."note" is not null) order by m."note" desc limit 1) as "maxNote"',
);
assert.deepEqual(parameters, [1]);
rows = [];
await findFirstPartitionHead(strictRepo, {
  head: {partitionKey: "note", partitionOrder: [{column: "quantity", direction: "desc"}, "id"]}, orderBy: c => c.id.asc(),
});
assert.match(sql, /order by e\."quantity" desc nulls last, e\."id" asc\) as "head_rank"/);
await assert.rejects(findFirstPartitionHead(strictRepo, {
  head: {partitionKey: "note", partitionOrder: [{column: "id", direction: "up" as never}]}, orderBy: c => c.id.asc(),
}), /Unsupported sort direction: up/);
await assert.rejects(findFirstPartitionHead(strictRepo, {head: undefined as never, orderBy: c => c.id.asc()}), /Partition head condition must be an object\./);
await assert.rejects(findFirstPartitionHead(strictRepo, {head: {partitionKey: "note", partitionOrder: []}, orderBy: c => c.id.asc()}), /partition order/);
await assert.rejects(findFirstValues(strictRepo, {}), /at least one query/);
assert.equal(decodeBigIntValue(1), 1);
assert.equal(decodeBigIntValue("1"), 1);
assert.equal(decodeBigIntValue("-1"), -1);
assert.equal(decodeBigIntValue("9007199254740991"), 9007199254740991);
assert.equal(decodeValue("bigint", false, "42"), 42);
assert.equal(decodeValue("bigint", true, null), null);
assert.equal(encodeBigIntValue(42), 42);
for (const bad of ["1.5", "01", "9007199254740992", "", " 1", "+1", "1e3", null, undefined, 1.5] as const) {
  assert.throws(() => decodeBigIntValue(bad), /safe integers/);
}
assert.throws(() => decodeValue("bigint", false, null), /non-null/);
await assert.rejects(findFirstValues(strictRepo, {bad: {column: "missing" as never, orderBy: c => c.id.asc()}}), /Unknown first-value column/);

function verifySelectTypes(manyOptions: FindManyOptions<Row>, byIdOptions: FindByIdOptions<Row>, alternate: boolean) {
  const key = {id: "one"};
  const invalid = {id: true, unknown: true} as const;
  // @ts-expect-error Select keys must be declared columns.
  void repo.findMany({select: {id: true, unknown: true}});
  // @ts-expect-error Select keys must be declared columns.
  void repo.findById(key, {select: {id: true, unknown: true}});
  // @ts-expect-error Extra keys are also rejected on selection variables.
  void repo.findMany({select: invalid});
  // @ts-expect-error Extra keys are also rejected on optional selections.
  void repo.findById(key, {select: manyOptions.select && invalid});

  const union = alternate ? {id: true, quantity: true} as const : {id: true, note: true} as const;
  // @ts-expect-error Only columns selected in every branch are guaranteed.
  void (repo.findMany({select: union}) satisfies Promise<Pick<Row, "id" | "quantity">[]>);
  void (repo.findMany({select: {id: true}}) satisfies Promise<Pick<Row, "id">[]>);
  void (repo.findById(key, {select: {id: true}}) satisfies Promise<Pick<Row, "id"> | null>);
  void (repo.findMany({select: undefined}) satisfies Promise<Row[]>);
  void (repo.findById(key, {lock: "share"}) satisfies Promise<Row | null>);
  // @ts-expect-error findFirst has no limit.
  void repo.findFirst({limit: 1});
  // @ts-expect-error Select keys must be declared columns.
  void repo.findFirst({select: {id: true, unknown: true}});
  void (repo.findFirst({select: {id: true}}) satisfies Promise<Pick<Row, "id"> | null>);
  void (repo.findFirst(byIdOptions) satisfies Promise<Partial<Row> | null>);
  // @ts-expect-error Extra keys are also rejected on optional selections.
  void repo.findFirst({select: manyOptions.select && invalid});
  // @ts-expect-error A bulk change needs a condition.
  void repo.updateMany(undefined, {note: "x"});
  // @ts-expect-error A bulk delete needs a condition.
  void repo.deleteMany(undefined);
  void (repo.updateMany(c => c.id.eq("one"), {note: "x"}) satisfies Promise<number>);
  void (repo.deleteMany(c => c.id.eq("one")) satisfies Promise<number>);
  void (repo.incrementIf(key, c => c.quantity.lt(5), {quantity: 1}) satisfies Promise<Row | undefined>);
  void (repo.incrementIf(key, c => c.quantity.lt(5), {quantity: 1}, {}) satisfies Promise<Row | undefined>);
  void (repo.incrementIf(key, c => c.quantity.lt(5), {quantity: 1}, undefined) satisfies Promise<Row | undefined>);
  void (repo.incrementIf(key, c => c.quantity.lt(5), {quantity: 1}, {note: "used"}) satisfies Promise<Row | undefined>);
  // @ts-expect-error Text search accepts text columns only.
  void repo.findMany({where: table.columns.quantity.contains("1")});
  // @ts-expect-error Text search accepts text columns only.
  void repo.findMany({where: table.columns.quantity.startsWith("1")});
  // @ts-expect-error Text search accepts text columns only.
  void repo.findMany({where: table.columns.quantity.endsWith("1")});
  void repo.findMany({where: table.columns.note.contains("1")});
  const partialRows = repo.findMany(manyOptions);
  const partialRow = repo.findById(key, byIdOptions);
  void (partialRows satisfies Promise<Partial<Row>[]>);
  void (partialRow satisfies Promise<Partial<Row> | null>);
  // @ts-expect-error Optional selection can omit fields.
  void (partialRows satisfies Promise<Row[]>);
  // @ts-expect-error Optional selection can omit fields.
  void (partialRow satisfies Promise<Row | null>);
}

// Keyset page conditions compile to a row comparison only when the shape matches exactly.
{
  interface Page {a:number; b:number; c:number; id:number}
  const pageTable = defineTable<Page>({name:"pages",primaryKey:["id"],updateColumns:[],columns:{a:"a",b:"b",c:"c",id:"id"}});
  const pagePort:DatabasePort={async query(query,values){sql=query;parameters=values;return [];},async transaction(work){return work(this);}};
  const pages = new Repository<Page,Page,Page,Pick<Page,"id">>(pagePort,pageTable);
  const where = async (filter: Filter) => { await pages.findMany({where: filter as never}); return sql.slice(sql.indexOf(" where ") + 1); };
  const {a,b,c,id} = pageTable.columns;
  await pages.findMany({where: or(a.gt(1), and(a.eq(1), b.gt(2)))});
  assert.equal(sql, 'select "a", "b", "c", "id" from "public"."pages" where ("a", "b") > ($1, $2)');
  assert.deepEqual(parameters,[1,2]);
  assert.equal(await where(or(a.gt(1), and(a.eq(1), b.gt(2)), and(a.eq(1), b.eq(2), c.gt(3)))), 'where ("a", "b", "c") > ($1, $2, $3)');
  assert.equal(await where(or(a.gt(1), and(a.eq(1), or(b.gt(2), and(b.eq(2), c.gt(3)))))), 'where ("a", "b", "c") > ($1, $2, $3)');
  assert.equal(await where(or(a.lt(9), and(a.eq(9), b.lt(8)), and(a.eq(9), b.eq(8), c.lte(7)))), 'where ("a", "b", "c") <= ($1, $2, $3)');
  assert.equal(await where(or(a.lt(9), and(a.eq(9), or(b.lt(8), and(b.eq(8), c.lte(7)))))), 'where ("a", "b", "c") <= ($1, $2, $3)');
  // Values pair after encoding, so two spellings of one value still match.
  interface Key {k:number; u:string; id:number}
  const keyTable = defineTable<Key>({name:"keys",primaryKey:["id"],updateColumns:[],columns:{k:"k",u:{databaseName:"u",encode:value=>encodeValue("id",false,value)},id:"id"}});
  const keys = new Repository<Key,Key,Key,Pick<Key,"id">>(pagePort,keyTable);
  await keys.findMany({where: or(keyTable.columns.k.gt(1), and(keyTable.columns.k.eq(1), keyTable.columns.u.gt("0AF1C2D3-E4F5-4678-9A0B-1C2D3E4F5A6B")))});
  assert.ok(String(sql).includes('where ("k", "u") > ($1, $2)'), sql);
  assert.deepEqual(parameters,[1,"0af1c2d3-e4f5-4678-9a0b-1c2d3e4f5a6b"]); 
  // Anything below keeps the generic tree.
  const kept = [
    'where ("a" > $1 or ("a" = $2 and "b" < $3))',
    'where ("a" >= $1 or ("a" = $2 and "b" > $3))',
    'where ("a" > $1 or ("a" = $2 and "b" > $3 and "b" = $4 and "c" > $5))',
    'where ("a" < $1 or ("a" = $2 and "b" < $3 and "b" = $4 and "c" < $5))',
    'where ("a" > $1 or ("a" = $2 and "b" > $3 and "b" = $4 and "c" >= $5))',
    'where ("a" > $1 or ("a" = $2 and ("b" > $3 or ("b" = $4 and "c" > $5 and "c" = $6 and "id" > $7))))',
    'where ("a" > $1 or ("a" = $2 and "b" > $3))',
    'where ("a" > $1 or ("b" = $2 and "c" > $3))',
    'where ("a" > $1 or ("a" >= $2 and "b" > $3))',
    'where ("a" > $1 or ("a" = $2 and "b" = $3) or ("a" = $4 and "b" = $5 and "c" > $6))',
    'where ("a" > $1 or ("a" = $2 and "a" > $3))',
    'where ("a" = $1 or "b" = $2)',
    'where ("a" > $1 and "b" > $2)',
    'where ("a" > $1 or ("a" = $2))',
    'where ("a" > $1 or "b" > $2)',
    'where ("a" > $1 or not (("a" = $2 and "b" > $3)))',
    'where (not ("a" > $1) or ("a" = $2 and "b" > $3))',
  ];
  const mixed = [
    or(a.gt(1), and(a.eq(1), b.lt(2))),
    or(a.gte(1), and(a.eq(1), b.gt(2))),
    or(a.gt(1), and(a.eq(1), b.gt(2), b.eq(2), c.gt(3))),
    or(a.lt(9), and(a.eq(9), b.lt(8), b.eq(8), c.lt(7))),
    or(a.gt(1), and(a.eq(1), b.gt(2), b.eq(2), c.gte(3))),
    or(a.gt(1), and(a.eq(1), or(b.gt(2), and(b.eq(2), c.gt(3), c.eq(3), id.gt(4))))),
    or(a.gt(1), and(a.eq(2), b.gt(3))),
    or(a.gt(1), and(b.eq(2), c.gt(3))),
    or(a.gt(1), and(a.gte(1), b.gt(2))),
    or(a.gt(1), and(a.eq(1), b.eq(2)), and(a.eq(1), b.eq(2), c.gt(3))),
    or(a.gt(1), and(a.eq(1), a.gt(2))),
    or(a.eq(1), b.eq(2)),
    and(a.gt(1), b.gt(2)),
    or(a.gt(1), and(a.eq(1))),
    or(a.gt(1), b.gt(2)),
    or(a.gt(1), not(and(a.eq(1), b.gt(2)))),
    or(not(a.gt(1)), and(a.eq(1), b.gt(2))),
  ];
  assert.equal(kept.length, mixed.length);
  // A different value on the tied column is not a pair.
  await keys.findMany({where: or(keyTable.columns.k.gt(1), and(keyTable.columns.k.eq(2), keyTable.columns.u.gt("0af1c2d3-e4f5-4678-9a0b-1c2d3e4f5a6b")))});
  assert.ok(String(sql).endsWith('where ("k" > $1 or ("k" = $2 and "u" > $3))'), sql);
  for (const [index, filter] of mixed.entries()) assert.equal(await where(filter as Filter), kept[index], "filter " + index + " must stay as written");
  await where(or(a.gt(1), and(a.eq(1), b.gt(2)), and(a.eq(1), b.eq(2), c.gt(3))));
  assert.deepEqual(parameters,[1,2,3]);
  // count() shares the same compilation path.
  pagePort.query = async (query, values) => {sql = query; parameters = values; return [{count: "1"}];};
  await pages.count(or(a.gt(1), and(a.eq(1), b.gt(2))));
  assert.equal(sql, 'select count(*)::text as count from "public"."pages" where ("a", "b") > ($1, $2)');
  // A cyclic tree still fails instead of looping.
  const cyclic: {kind:"or"; filters:Filter[]} = {kind:"or", filters:[]};
  cyclic.filters.push(or(a.gt(1), and(a.eq(1), b.gt(2))), cyclic as Filter);
  await assert.rejects(pages.findMany({where: cyclic as never}), /Cyclic filter/);
  sql = ""; parameters = [];
}


// Text search matches %, _ and backslash as written, binds the pattern, and checks the column kind before I/O.
{
  interface Note {id:string; body:string|null; weight:number; madeOn:string; madeAt:string; payload:string; active:boolean}
  const scalar = <Value,>(kind: Parameters<typeof encodeValue>[0], nullable = false) => ({
    kind: kind as "string" | "id" | "date" | "timestamp" | "integer",
    encode: (value: Value) => encodeValue(kind, nullable, value),
    decode: (value: unknown) => decodeValue(kind, nullable, value) as Value,
  });
  const textTable = defineTable<Note>({name:"notes",primaryKey:["id"],updateColumns:["body","weight"],columns:{
    id: {databaseName: "id", ...scalar<string>("id")},
    body: {databaseName: "body", ...scalar<string | null>("string", true)},
    weight: {databaseName: "weight", ...scalar<number>("integer")},
    madeOn: {databaseName: "made_on", ...scalar<string>("date")},
    madeAt: {databaseName: "made_at", ...scalar<string>("timestamp")},
    payload: {databaseName: "payload", kind: "jsonb"},
    active: {databaseName: "active", kind: "boolean"},
  }});
  const textPort:DatabasePort={...port, supportsShareLock: true};
  rows = [];
  const notes = new Repository<Note,Partial<Note>,Partial<Note>,Pick<Note,"id">>(textPort,textTable);
  const {body,id,weight,madeOn,madeAt,payload,active} = textTable.columns;
  const like = async (filter: Filter) => {
    await notes.findMany({where: filter});
    return [sql.slice(sql.indexOf(" where ") + 1), parameters] as const;
  };
  const escape = "escape '\\'";
  assert.deepEqual(await like(body.contains("50%_off\\x")), [`where "body" like $1 ${escape}`, ["%50\\%\\_off\\\\x%"]]);
  assert.deepEqual(await like(body.startsWith("a_b")), [`where "body" like $1 ${escape}`, ["a\\_b%"]]);
  assert.deepEqual(await like(body.endsWith("a%b")), [`where "body" like $1 ${escape}`, ["%a\\%b"]]);
  assert.deepEqual(await like(body.contains("")), [`where "body" like $1 ${escape}`, ["%%"]]);
  assert.deepEqual(await like(body.contains("\uac00\uac8c\u{1f414}")), [`where "body" like $1 ${escape}`, ["%\uac00\uac8c\u{1f414}%"]]);
  assert.deepEqual(await like(body.contains("' or 1=1 --")), [`where "body" like $1 ${escape}`, ["%' or 1=1 --%"]]);
  assert.deepEqual(await like(and(body.contains("x"), or(not(body.endsWith("y")), weight.gt(1)))),
    [`where ("body" like $1 ${escape} and (not ("body" like $2 ${escape}) or "weight" > $3))`, ["%x%", "%y", 1]]);
  assert.deepEqual(await like(and(id.eq("0AF1C2D3-E4F5-4678-9A0B-1C2D3E4F5A6B"), body.contains("c"))),
    [`where ("id" = $1 and "body" like $2 ${escape})`, ["0af1c2d3-e4f5-4678-9a0b-1c2d3e4f5a6b", "%c%"]]);
  rows = [{count: "1"}];
  await notes.count(body.contains("x"));
  assert.equal(sql, `select count(*)::text as count from "public"."notes" where "body" like $1 ${escape}`);
  rows = [{count: "0"}];
  await notes.deleteMany(body.contains("x"));
  assert.equal(sql, `with deleted as (delete from "public"."notes" where "body" like $1 ${escape} returning 1) select count(*)::text as count from deleted`);
  rows = [];
  const beforeTextGuard = calls;
  for (const make of [() => body.contains("a\0b"), () => body.contains(null as never), () => body.contains(undefined as never)]) {
    assert.throws(make, /NUL|string/);
  }
  // id, date, timestamp, jsonb, boolean and integer columns are not string columns.
  for (const filter of [
    id.contains("0af1c2d3"), madeOn.contains("2026-01-01"), madeAt.contains("2026"), payload.contains("a"), active.contains("true" as never), weight.contains("1" as never),
    madeOn.startsWith("2026"), madeAt.startsWith("2026"), payload.startsWith("a"), active.startsWith("t" as never), id.endsWith("1"), payload.endsWith("a"), active.endsWith("e" as never), weight.startsWith("1" as never), weight.endsWith("1" as never),
  ]) {
    await assert.rejects(notes.findMany({where: filter}), /is not a string column/);
    await assert.rejects(notes.count(filter), /is not a string column/);
    await assert.rejects(notes.updateMany(filter, {body: "x"}), /is not a string column/);
    await assert.rejects(notes.deleteMany(filter), /is not a string column/);
    await assert.rejects(notes.findFirst({where: filter}), /is not a string column/);
  }
  await assert.rejects(notes.findMany({where: {kind: "contains", column: body, value: "a\0b"}}), /NUL/);
  const laxTable = defineTable<{id:string; body:string}>({name:"lax",primaryKey:["id"],columns:{id:"id",body:{databaseName:"body",kind:"string"}}});
  await assert.rejects(new Repository(textPort, laxTable).findMany({where: {kind: "contains", column: laxTable.columns.body, value: "a\0b"}}), /NUL/);
  await assert.rejects(notes.findMany({where: or(body.contains("a"), {kind: "endsWith", column: id, value: "b"} as Filter)}), /is not a string column/);
  await assert.rejects(notes.findMany({where: {kind: "contains", column: body, value: 1} as unknown as Filter}), /string/);
  const untyped = defineTable<{id:string; body:string}>({name:"plain",primaryKey:["id"],columns:{id:"id",body:"body"}});
  const plain = new Repository(textPort, untyped);
  await assert.rejects(plain.findMany({where: untyped.columns.body.contains("a")}), /has no column kind.*regenerate/);
  await assert.rejects(plain.findMany({where: or(body.contains("a"), untyped.columns.body.contains("b"))}), /Undeclared table columns/);
  assert.equal(calls, beforeTextGuard, "invalid text search must never reach the database");
}

// findFirst reads one row with limit 1 and returns null when nothing matches.
{
  interface Item {id:string; name:string}
  const one = defineTable<Item>({name:"first",primaryKey:["id"],columns:{id:"id",name:"name"}});
  const firstPort:DatabasePort={...port, supportsShareLock: true};
  const firsts = new Repository<Item,Item,Item,Pick<Item,"id">>(firstPort,one);
  const beforeFirst = calls;
  assert.equal(await firsts.findFirst(), null);
  assert.equal(sql, 'select "id", "name" from "public"."first" limit $1');
  assert.deepEqual(parameters, [1]);
  assert.equal(await firsts.findFirst({where: c => c.name.eq("x"), orderBy: c => [c.name.desc(), c.id.asc()], offset: 3, lock: "share"}), null);
  assert.equal(sql, 'select "id", "name" from "public"."first" where "name" = $1 order by "name" desc, "id" asc limit $2 offset $3 for share');
  assert.deepEqual(parameters, ["x", 1, 3]);
  rows = [{id: "a"}];
  assert.deepEqual(await firsts.findFirst({select: {id: true}}), {id: "a"});
  assert.equal(sql, 'select "id" from "public"."first" limit $1');
  rows = [{id: "a", name: "n"}];
  assert.deepEqual(await firsts.findFirst({orderBy: c => c.id.asc()}), {id: "a", name: "n"});
  assert.equal(sql, 'select "id", "name" from "public"."first" order by "id" asc limit $1');
  assert.equal(calls - beforeFirst, 4, "findFirst must send one statement per call");
}

// Every statement enforces the 65,535 bound parameter limit before calling the database.
{
  interface Limited {id: number; name: string; count: number}
  const limitedTable = defineTable<Limited>({
    name: "limited",
    primaryKey: ["id"],
    updateColumns: ["name", "count"],
    columns: {id: "id", name: "name", count: "count"},
  });
  let sent = 0;
  let reply: Record<string, unknown>[] = [];
  const limitedPort: DatabasePort = {
    async query() { sent += 1; return reply; },
    async transaction(work) { return work(this); },
  };
  const limited = new Repository<Limited, Limited, Partial<Limited>, Pick<Limited, "id">>(limitedPort, limitedTable);
  const ids = (size: number) => Array.from({length: size}, (_, index) => index);
  const over = /database parameter limit/;

  reply = [];
  await limited.findMany({where: c => c.id.isIn(ids(65_535))});
  await assert.rejects(limited.findMany({where: c => c.id.isIn(ids(65_536))}), over);
  await assert.rejects(limited.findMany({where: c => c.id.isIn(ids(65_535)), limit: 1}), over);
  await limited.findFirst({where: c => c.id.isIn(ids(65_534))});
  await assert.rejects(limited.findFirst({where: c => c.id.isIn(ids(65_535))}), over);
  reply = [{count: "0"}];
  await limited.count(c => c.id.isIn(ids(65_535)));
  await assert.rejects(limited.count(c => c.id.isIn(ids(65_536))), over);
  await limited.updateMany(c => c.id.isIn(ids(65_534)), {name: "x"});
  await assert.rejects(limited.updateMany(c => c.id.isIn(ids(65_535)), {name: "x"}), over);
  await limited.deleteMany(c => c.id.isIn(ids(65_535)));
  await assert.rejects(limited.deleteMany(c => c.id.isIn(ids(65_536))), over);
  reply = [];
  await limited.updateIf({id: 1}, c => c.id.isIn(ids(65_533)), {name: "x"});
  await assert.rejects(limited.updateIf({id: 1}, c => c.id.isIn(ids(65_534)), {name: "x"}), over);
  await limited.incrementIf({id: 1}, c => c.id.isIn(ids(65_532)), {count: 1}, {name: "x"});
  await assert.rejects(limited.incrementIf({id: 1}, c => c.id.isIn(ids(65_533)), {count: 1}, {name: "x"}), over);
  await limited.incrementIf({id: 1}, c => c.id.isIn(ids(65_533)), {count: 1});
  await assert.rejects(limited.incrementIf({id: 1}, c => c.id.isIn(ids(65_534)), {count: 1}), over);
  assert.equal(sent, 8, "only statements within 65,535 parameters may reach the database");
}

// incrementIf allows omitting or emptying set columns while keeping increment and overlap checks.
{
  const expectedSql = 'update "public"."items" set "quantity" = "quantity" + $1 where ("id" = $2 and "quantity" < $3) returning "id", "quantity", "note"';
  rows = [{id: "one", quantity: 3, note: null}];
  for (const call of [
    () => repo.incrementIf({id: "one"}, c => c.quantity.lt(5), {quantity: 1}, {}),
    () => repo.incrementIf({id: "one"}, c => c.quantity.lt(5), {quantity: 1}),
    () => repo.incrementIf({id: "one"}, c => c.quantity.lt(5), {quantity: 1}, undefined),
    () => repo.incrementIf({id: "one"}, c => c.quantity.lt(5), {quantity: 1}, {note: undefined}),
    () => repo.incrementIf({id: "one"}, c => c.quantity.lt(5), {quantity: 1}, {quantity: undefined}),
  ]) {
    assert.deepEqual(await call(), {id: "one", quantity: 3, note: null});
    assert.equal(sql, expectedSql);
    assert.deepEqual(parameters, [1, "one", 5]);
  }
  rows = [{id: "one", quantity: 3, note: "used"}];
  assert.deepEqual(
    await repo.incrementIf({id: "one"}, c => c.quantity.lt(5), {quantity: 1}, {note: "used"}),
    {id: "one", quantity: 3, note: "used"},
  );
  assert.equal(sql, 'update "public"."items" set "quantity" = "quantity" + $1, "note" = $2 where ("id" = $3 and "quantity" < $4) returning "id", "quantity", "note"');
  assert.deepEqual(parameters, [1, "used", "one", 5]);
  rows = [];
  assert.equal(await repo.incrementIf({id: "one"}, c => c.quantity.lt(5), {quantity: 1}), undefined);
  assert.equal(await repo.incrementIf({id: "one"}, c => c.quantity.lt(5), {quantity: 1}, {}), undefined);
  assert.equal(await repo.incrementIf({id: "one"}, c => c.quantity.lt(5), {quantity: 1}, {note: "used"}), undefined);

  const beforeIncrementGuard = calls;
  for (const [increments, patch] of [
    [{}, undefined],
    [{}, {}],
    [{}, {note: "used"}],
    [{quantity: undefined}, {}],
    [{quantity: undefined}, {note: "used"}],
  ] as const) {
    await assert.rejects(
      repo.incrementIf({id: "one"}, c => c.quantity.lt(5), increments as never, patch as never),
      /^Error: No columns to increment\.$/,
    );
  }
  await assert.rejects(
    repo.incrementIf({id: "one"}, c => c.quantity.lt(5), {quantity: 1}, {quantity: 2}),
    /^Error: A column cannot be incremented and set together\.$/,
  );
  for (const badPatch of [null, [], "x", 1]) {
    await assert.rejects(
      repo.incrementIf({id: "one"}, c => c.quantity.lt(5), {quantity: 1}, badPatch as never),
      /update input must be an object/,
    );
  }
  for (const badPatch of [{id: "other"}, {unknown: "x"}]) {
    await assert.rejects(
      repo.incrementIf({id: "one"}, c => c.quantity.lt(5), {quantity: 1}, badPatch as never),
      /Unknown update column/,
    );
  }
  for (const amount of [0, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
    await assert.rejects(
      repo.incrementIf({id: "one"}, c => c.quantity.lt(5), {quantity: amount}),
      /Increment amounts must be non-zero safe integers/,
    );
  }
  assert.equal(calls, beforeIncrementGuard, "invalid incrementIf calls must never reach the database");
}
