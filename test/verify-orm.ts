import {strict as assert} from "node:assert";
import {MissingMutationTargetError, Repository, decodeBigIntValue, decodeValue, defineTable, encodeBigIntValue, encodeValue, or} from "../src/orm.js";
import type {DatabasePort, Filter, FindByIdOptions, FindManyOptions} from "../src/orm.js";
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

rows = [{count: "2"}];
const beforeUpdateBatch = calls;
assert.equal(await updateManyIf(repo, columns => columns.id.isIn(["one", "two"]), {note: null}), 2);
assert.equal(calls, beforeUpdateBatch + 1);
assert.equal(sql, 'with updated as (update "public"."items" set "note" = $1 where "id" in ($2, $3) returning 1) select count(*)::text as count from updated');
assert.deepEqual(parameters, [null, "one", "two"]);
rows = [{count: "0"}];
assert.equal(await updateManyIf(repo, columns => columns.id.isIn([]), {note: null}), 0);
await assert.rejects(updateManyIf(repo, columns => columns.id.eq("one"), {id: "wrong"}), /Unknown update column/);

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
assert.equal(
  sql,
  'select m."id", m."quantity", m."note" from "public"."items" m where (m."quantity" <= $1) and (m."note" is null or not exists (select 1 from "public"."items" e where e."note" = m."note" and (e."quantity" > $2) and (e."quantity", e."id") < (m."quantity", m."id"))) order by m."quantity" asc, m."id" asc limit 1',
);
assert.deepEqual(parameters, [5, 0]);
rows = [];
assert.equal(await findFirstPartitionHead(strictRepo, {
  head: {partitionKey: "note", partitionOrder: ["id"]},
  orderBy: c => c.id.asc(),
}), undefined);
assert.match(sql, /e\."id" < m\."id"\)\) order by m\."id" asc limit 1$/);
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
  'select (select m."quantity" from "public"."items" m where (m."quantity" >= $1) and (m."note" is null or not exists (select 1 from "public"."items" e where e."note" = m."note" and e."id" < m."id")) order by m."quantity" asc limit 1) as "firstQty", (select m."note" from "public"."items" m where (m."note" is not null) order by m."note" desc limit 1) as "maxNote"',
);
assert.deepEqual(parameters, [1]);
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
  const partialRows = repo.findMany(manyOptions);
  const partialRow = repo.findById(key, byIdOptions);
  void (partialRows satisfies Promise<Partial<Row>[]>);
  void (partialRow satisfies Promise<Partial<Row> | null>);
  // @ts-expect-error Optional selection can omit fields.
  void (partialRows satisfies Promise<Row[]>);
  // @ts-expect-error Optional selection can omit fields.
  void (partialRow satisfies Promise<Row | null>);
}
