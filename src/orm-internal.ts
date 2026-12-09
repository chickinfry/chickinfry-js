import type { Filter, Order, Repository, TableDefinition } from "./orm.js";

export const insertIfAbsentKey: unique symbol = /* @__PURE__ */ Symbol("insertIfAbsent");
export const findFirstPartitionHeadKey: unique symbol = /* @__PURE__ */ Symbol("findFirstPartitionHead");
export const findFirstValuesKey: unique symbol = /* @__PURE__ */ Symbol("findFirstValues");

type StringKey<Row> = Extract<keyof Row, string>;
type FilterInput<Row extends object> = Filter | ((columns: TableDefinition<Row>["columns"]) => Filter);
type OrderInput<Row extends object> = Order | readonly Order[] | ((columns: TableDefinition<Row>["columns"]) => Order | readonly Order[]);

/** Requires rows with a non-null partition key to have no earlier matching sibling in that partition. */
export interface PartitionHeadCondition<Row extends object> {
  readonly partitionKey: StringKey<Row>;
  readonly partitionOrder: readonly StringKey<Row>[];
  readonly siblingWhere?: FilterInput<Row> | undefined;
}

export interface FindFirstPartitionHeadOptions<Row extends object> {
  readonly where?: FilterInput<Row> | undefined;
  readonly head: PartitionHeadCondition<Row>;
  readonly orderBy: OrderInput<Row>;
}

export interface FirstValueQuery<Row extends object, Column extends StringKey<Row> = StringKey<Row>> {
  readonly column: Column;
  readonly where?: FilterInput<Row> | undefined;
  readonly head?: PartitionHeadCondition<Row> | undefined;
  readonly orderBy: OrderInput<Row>;
}

export type FirstValueQueries<Row extends object> = {
  readonly [Alias in string]: FirstValueQuery<Row>;
};

export type FirstValueResults<Row extends object, Queries extends FirstValueQueries<Row>> = {
  readonly [Alias in keyof Queries]: Queries[Alias] extends FirstValueQuery<Row, infer Column> ? Row[Column] | null : never;
};

export function insertIfAbsent<Row extends object, Insert extends object, Update extends object, Key extends object>(
  repository: Repository<Row, Insert, Update, Key>,
  row: NoInfer<Insert & Key>,
): Promise<boolean> {
  return repository[insertIfAbsentKey](row);
}

/** Returns the first row matching the filter that is unpartitioned or the earliest row of its partition. */
export function findFirstPartitionHead<Row extends object, Insert extends object, Update extends object, Key extends object>(
  repository: Repository<Row, Insert, Update, Key>,
  options: FindFirstPartitionHeadOptions<Row>,
): Promise<Row | undefined> {
  return repository[findFirstPartitionHeadKey](options);
}

/** Evaluates multiple ordered first-value lookups in one statement and snapshot. */
export function findFirstValues<
  Row extends object,
  Insert extends object,
  Update extends object,
  Key extends object,
  const Queries extends FirstValueQueries<Row>,
>(
  repository: Repository<Row, Insert, Update, Key>,
  queries: Queries,
): Promise<FirstValueResults<Row, Queries>> {
  return repository[findFirstValuesKey](queries) as Promise<FirstValueResults<Row, Queries>>;
}
