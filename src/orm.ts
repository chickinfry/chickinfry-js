import {
  findFirstPartitionHeadKey,
  findFirstValuesKey,
  insertIfAbsentKey,
  lockFirstKey,
  reinsertKey,
  type FindFirstPartitionHeadOptions,
  type FirstValueQueries,
  type LockFirstOptions,
  type PartitionHeadCondition,
  type ReinsertOptions,
} from "./orm-internal.js";

export class MissingMutationTargetError extends Error {
  override name = "MissingMutationTargetError";
  readonly code = "not_found";
}

export interface DatabasePort {
  readonly supportsShareLock?: true;
  query(sql: string, parameters: readonly unknown[]): Promise<readonly Record<string, unknown>[]>;
  transaction<T>(work: (tx: DatabasePort) => Promise<T>): Promise<T>;
}

type StringKey<Row> = Extract<keyof Row, string>;
type ComparisonOperator = "=" | "<>" | ">" | ">=" | "<" | "<=";
const maxParameters = 65_535;

function checkParameterLimit(parameters: readonly unknown[]): void {
  if (parameters.length > maxParameters) {
    throw new Error("Statement exceeds the database parameter limit.");
  }
}

function pushParameter(parameters: unknown[], value: unknown): number {
  if (parameters.length >= maxParameters) {
    throw new Error("Statement exceeds the database parameter limit.");
  }
  parameters.push(value);
  return parameters.length;
}

function queryDatabase(
  database: DatabasePort,
  sql: string,
  parameters: readonly unknown[],
): Promise<readonly Record<string, unknown>[]> {
  checkParameterLimit(parameters);
  return database.query(sql, parameters);
}

const comparisonOperators = new Set<string>(["=", "<>", ">", ">=", "<", "<="]);

interface AnyColumn {
  readonly propertyName: string;
  readonly databaseName: string;
  readonly kind: ColumnKind | undefined;
  encodeDatabaseValue(value: unknown): unknown;
  decodeDatabaseValue(value: unknown): unknown;
}

interface ComparisonFilter {
  readonly kind: "comparison";
  readonly column: AnyColumn;
  readonly operator: ComparisonOperator;
  readonly value: unknown;
}

interface InFilter {
  readonly kind: "in";
  readonly column: AnyColumn;
  readonly values: readonly unknown[];
}

interface NullFilter {
  readonly kind: "null";
  readonly column: AnyColumn;
  readonly negate: boolean;
}

interface LogicalFilter {
  readonly kind: "and" | "or";
  readonly filters: readonly Filter[];
}

interface NotFilter {
  readonly kind: "not";
  readonly filter: Filter;
}

interface KeysetStep {
  readonly column: AnyColumn;
  readonly operator: ComparisonOperator;
  readonly value: unknown;
}

export type TextSearch = "contains" | "startsWith" | "endsWith";

interface TextFilter {
  readonly kind: TextSearch;
  readonly column: AnyColumn;
  readonly value: string;
}

export type Filter = ComparisonFilter | InFilter | NullFilter | TextFilter | LogicalFilter | NotFilter;

/** Scalar kinds a generated column can declare; text search needs `string`. */
export type ColumnKind = "string" | "id" | "integer" | "bigint" | "date" | "timestamp" | "jsonb" | "boolean";

type TextValue<Value> = NonNullable<Value> extends string ? NonNullable<Value> : never;

export interface Order {
  readonly column: AnyColumn;
  readonly direction: "asc" | "desc";
}

/** An {@link Order} whose column belongs to the table it is used with. */
interface ResolvedOrder {
  readonly column: AnyColumn;
  readonly direction: "asc" | "desc";
}

/** The output names of the derived tables a partition-head lookup selects from. */
const headRank = "head_rank";
const sortColumn = (index: number) => quoteIdentifier(`sort_${index}`, "column");

export class GeneratedColumn<Value> implements AnyColumn {
  constructor(
    readonly propertyName: string,
    readonly databaseName: string,
    readonly kind: ColumnKind | undefined,
    private readonly encodeValue: (value: Value) => unknown,
    private readonly decodeValue: (value: unknown) => Value,
  ) {}

  eq(value: NonNullable<Value>): Filter {
    return comparison(this, "=", value);
  }

  ne(value: NonNullable<Value>): Filter {
    return comparison(this, "<>", value);
  }

  gt(value: NonNullable<Value>): Filter {
    return comparison(this, ">", value);
  }

  gte(value: NonNullable<Value>): Filter {
    return comparison(this, ">=", value);
  }

  lt(value: NonNullable<Value>): Filter {
    return comparison(this, "<", value);
  }

  lte(value: NonNullable<Value>): Filter {
    return comparison(this, "<=", value);
  }

  isIn(values: readonly NonNullable<Value>[]): Filter {
    if (!Array.isArray(values)) throw new Error("in filter values must be an array.");
    const copy = [...values];
    if (copy.some((value) => value === undefined || value === null)) throw new Error("Filter values cannot be null or undefined; use isNull or isNotNull.");
    return { kind: "in", column: this, values: copy };
  }

  contains(value: TextValue<Value>): Filter {
    return textSearch(this, "contains", value);
  }

  startsWith(value: TextValue<Value>): Filter {
    return textSearch(this, "startsWith", value);
  }

  endsWith(value: TextValue<Value>): Filter {
    return textSearch(this, "endsWith", value);
  }

  isNull(): Filter {
    return { kind: "null", column: this, negate: false };
  }

  isNotNull(): Filter {
    return { kind: "null", column: this, negate: true };
  }

  asc(): Order {
    return { column: this, direction: "asc" };
  }

  desc(): Order {
    return { column: this, direction: "desc" };
  }

  encodeDatabaseValue(value: unknown): unknown {
    try {
      return this.encodeValue(value as Value);
    } catch (error) {
      throw columnCodecError(this, "input encoding", error);
    }
  }

  decodeDatabaseValue(value: unknown): Value {
    try {
      return this.decodeValue(value);
    } catch (error) {
      throw columnCodecError(this, "result decoding", error);
    }
  }
}

export interface ColumnCodec<Value> {
  readonly databaseName: string;
  /** The column's scalar kind. Text search requires `string`; a column without a kind rejects it. */
  readonly kind?: ColumnKind | undefined;
  readonly encode?: ((value: Value) => unknown) | undefined;
  readonly decode?: ((value: unknown) => Value) | undefined;
}

export interface TableDefinitionInput<Row extends object> {
  readonly name: string;
  readonly schema?: string | undefined;
  readonly primaryKey: readonly StringKey<Row>[];
  readonly insertColumns?: readonly StringKey<Row>[] | undefined;
  readonly requiredInsertColumns?: readonly StringKey<Row>[] | undefined;
  readonly updateColumns?: readonly StringKey<Row>[] | undefined;
  readonly columns: { readonly [Key in StringKey<Row>]: string | ColumnCodec<Row[Key]> };
  readonly constraints?: Readonly<Partial<Record<StringKey<Row>, ColumnConstraint>>>;
}

export interface ColumnConstraint {
  readonly unique: boolean;
  readonly references: string;
}

export interface TableDefinition<Row extends object> {
  readonly name: string;
  readonly schema?: string | undefined;
  readonly primaryKey: readonly StringKey<Row>[];
  readonly insertColumns: readonly StringKey<Row>[];
  readonly requiredInsertColumns: readonly StringKey<Row>[];
  readonly updateColumns: readonly StringKey<Row>[];
  readonly columnOrder: readonly StringKey<Row>[];
  readonly columns: { readonly [Key in StringKey<Row>]: GeneratedColumn<Row[Key]> };
  readonly constraints: Readonly<Partial<Record<StringKey<Row>, ColumnConstraint>>>;
}

const declaredColumnsByTable = new WeakMap<object, ReadonlySet<AnyColumn>>();

export function defineTable<Row extends object>(input: TableDefinitionInput<Row>): TableDefinition<Row> {
  assertIdentifier(input.name, "table");
  if (input.schema !== undefined) assertIdentifier(input.schema, "schema");
  const columnOrder = Object.keys(input.columns) as StringKey<Row>[];
  const databaseNames = new Set<string>();
  const columns = {} as { [Key in StringKey<Row>]: GeneratedColumn<Row[Key]> };
  for (const key of columnOrder) {
    const definition = input.columns[key];
    if (typeof definition !== "string"
      && (typeof definition !== "object" || definition === null || Array.isArray(definition))) {
      throw new Error(`Column ${String(key)} definition must be a database name or codec object.`);
    }
    const databaseName = typeof definition === "string" ? definition : definition.databaseName;
    assertIdentifier(databaseName, `column ${String(key)}`);
    if (databaseNames.has(databaseName)) {
      throw new Error(`Duplicate database column: ${databaseName}`);
    }
    databaseNames.add(databaseName);
    const codec = typeof definition === "string" ? { databaseName: definition } : definition;
    columns[key] = new GeneratedColumn<Row[StringKey<Row>]>(
      String(key),
      databaseName,
      codec.kind,
      codec.encode ?? ((value: Row[StringKey<Row>]) => value),
      codec.decode ?? ((value: unknown) => value as Row[StringKey<Row>]),
    );
  }
  if (columnOrder.length === 0) throw new Error("A table requires at least one column.");
  if (input.primaryKey.length === 0 || input.primaryKey.some((key) => !Object.hasOwn(columns, key))) {
    throw new Error("The primary key must reference at least one generated column.");
  }
  const primaryKey = [...input.primaryKey];
  if (new Set(primaryKey).size !== primaryKey.length) {
    throw new Error("The primary key cannot contain duplicate columns.");
  }
  const primaryKeySet = new Set<StringKey<Row>>(primaryKey);
  const insertColumns = input.insertColumns === undefined ? [...columnOrder] : [...input.insertColumns];
  checkColumnList(insertColumns, columns, "insert", false);
  const insertColumnSet = new Set<StringKey<Row>>(insertColumns);
  const requiredInsertColumns = input.requiredInsertColumns === undefined ? [] : [...input.requiredInsertColumns];
  checkColumnList(requiredInsertColumns, columns, "required insert", false);
  if (requiredInsertColumns.some((column) => !insertColumnSet.has(column))) {
    throw new Error("A required insert column must be an insert column.");
  }
  const updateColumns = input.updateColumns === undefined
    ? columnOrder.filter((column) => !primaryKeySet.has(column))
    : [...input.updateColumns];
  checkColumnList(updateColumns, columns, "update", false);
  if (updateColumns.some((column) => primaryKeySet.has(column))) {
    throw new Error("A primary key column cannot be updated.");
  }
  const definition: TableDefinition<Row> = {
    name: input.name,
    ...(input.schema === undefined ? {} : {schema: input.schema}),
    primaryKey,
    insertColumns,
    requiredInsertColumns,
    updateColumns,
    columnOrder,
    columns,
    constraints: input.constraints ?? ({} as TableDefinition<Row>["constraints"]),
  };
  declaredColumnsByTable.set(definition, new Set(Object.values(columns as Record<string, AnyColumn>)));
  return definition;
}

function checkColumnList<Row extends object>(
  list: readonly StringKey<Row>[],
  columns: TableDefinition<Row>["columns"],
  label: string,
  allowDuplicates: boolean,
): void {
  if (!allowDuplicates && new Set(list).size !== list.length) {
    throw new Error(`${label} columns cannot contain duplicates.`);
  }
  for (const column of list) {
    if (!Object.hasOwn(columns, column)) throw new Error(`Unknown ${label} column: ${String(column)}`);
  }
}

export function and(...filters: readonly Filter[]): Filter {
  if (filters.length === 0) throw new Error("An and filter requires at least one condition.");
  return { kind: "and", filters };
}

export function or(...filters: readonly Filter[]): Filter {
  if (filters.length === 0) throw new Error("An or filter requires at least one condition.");
  return { kind: "or", filters };
}

export function not(filter: Filter): Filter {
  return { kind: "not", filter };
}

export interface FindManyOptions<Row extends object> {
  readonly where?: Filter | ((columns: TableDefinition<Row>["columns"]) => Filter) | undefined;
  readonly orderBy?: Order | readonly Order[] | ((columns: TableDefinition<Row>["columns"]) => Order | readonly Order[]) | undefined;
  readonly limit?: number | undefined;
  readonly offset?: number | undefined;
  readonly lock?: "share" | undefined;
  readonly select?: Select<Row> | undefined;
}

/**
 * Declared fields a read returns when selected. Each entry is a boolean; the
 * fields marked true are the only ones read and decoded.
 */
export type Select<Row extends object> = { readonly [Key in StringKey<Row>]?: boolean | undefined };

export type FindByIdOptions<Row extends object = object> = Pick<FindManyOptions<Row>, "lock" | "select">;

/** The options of findMany without `limit`; one row is always read. */
export type FindFirstOptions<Row extends object> = Omit<FindManyOptions<Row>, "limit">;

/** A condition that must be supplied, so omitting it cannot change a whole table. */
export type RequiredFilter<Row extends object> =
  | Filter
  | ((columns: TableDefinition<Row>["columns"]) => Filter);

type SelectionKeys<Selection> = Selection extends object ? keyof Selection : never;
type ExactSelection<Row extends object, Selection> = Selection & {
  readonly [Key in Exclude<SelectionKeys<Selection>, StringKey<Row>>]: never;
};

type SelectedKeys<Row extends object, Selection extends object> = {
  [Key in StringKey<Row>]: [Selection] extends [Record<Key, true>] ? Key : never;
}[StringKey<Row>];
type SelectedRow<Row extends object, Selection extends object> = Pick<Row, SelectedKeys<Row, Selection>>;

type NumericIncrementFields<Update extends object> = {
  [Key in StringKey<Update> as NonNullable<Update[Key]> extends number ? Key : never]: number;
};
export type IncrementValues<Update extends object> =
  keyof NumericIncrementFields<Update> extends never ? never : Partial<NumericIncrementFields<Update>>;

export class Repository<
  Row extends object,
  Insert extends object = Partial<Row>,
  Update extends object = Partial<Row>,
  PrimaryKey extends object = Partial<Row>,
> {
  private readonly relation: string;

  constructor(
    private readonly database: DatabasePort,
    readonly table: TableDefinition<Row>,
  ) {
    this.relation = quoteIdentifier(table.schema ?? "public", "schema") + "." + quoteIdentifier(table.name, "table");
  }

  async findMany<Selection extends Select<Row>>(options: FindManyOptions<Row> & { readonly select: ExactSelection<Row, Selection> }): Promise<SelectedRow<Row, Selection>[]>;
  async findMany(options?: FindManyOptions<Row> & { readonly select?: undefined }): Promise<Row[]>;
  async findMany<Selection extends Select<Row>>(options?: FindManyOptions<Row> & { readonly select?: ExactSelection<Row, Selection> | undefined }): Promise<Partial<Row>[]>;
  async findMany(options: FindManyOptions<Row> = {}): Promise<object[]> {
    return this.readRows(options);
  }

  private async readRows(options: FindManyOptions<Row>): Promise<object[]> {
    const keys = this.selectColumns(options.select);
    const parameters: unknown[] = [];
    let sql = `select ${this.selectList(undefined, keys)} from ${this.relation}`;
    const where = typeof options.where === "function" ? options.where(this.table.columns) : options.where;
    if (options.where !== undefined) sql += ` where ${compileFilter(where as Filter, this.table, parameters)}`;
    const orderBy = this.compileOrderBy(options.orderBy);
    if (orderBy !== "") {
      sql += ` order by ${orderBy}`;
    }
    if (options.limit !== undefined) {
      assertNonNegativeInteger(options.limit, "limit");
      parameters.push(options.limit);
      sql += ` limit $${parameters.length}`;
    }
    if (options.offset !== undefined) {
      assertNonNegativeInteger(options.offset, "offset");
      parameters.push(options.offset);
      sql += ` offset $${parameters.length}`;
    }
    if (options.lock !== undefined) {
      if (options.lock !== "share") throw new Error("Unsupported read lock.");
      if (this.database.supportsShareLock !== true) {
        throw new Error("This connection does not support shared read locks in an active transaction.");
      }
      sql += " for share";
    }
    return this.decodeRows(await queryDatabase(this.database, sql, parameters), keys);
  }

  async findById<Selection extends Select<Row>>(key: PrimaryKey, options: FindByIdOptions<Row> & { readonly select: ExactSelection<Row, Selection> }): Promise<SelectedRow<Row, Selection> | null>;
  async findById(key: PrimaryKey, options?: FindByIdOptions<Row> & { readonly select?: undefined }): Promise<Row | null>;
  async findById<Selection extends Select<Row>>(key: PrimaryKey, options?: FindByIdOptions<Row> & { readonly select?: ExactSelection<Row, Selection> | undefined }): Promise<Partial<Row> | null>;
  async findById(key: PrimaryKey, options: FindByIdOptions<Row> = {}): Promise<object | null> {
    return (await this.readRows({ where: this.primaryKeyFilter(key), limit: 1, lock: options.lock, select: options.select }))[0] ?? null;
  }

  /**
   * Returns the first row matching the condition, or null when there is none. Without
   * `orderBy` the database chooses the row, so which matching row arrives is not defined.
   */
  async findFirst<Selection extends Select<Row>>(options: FindFirstOptions<Row> & { readonly select: ExactSelection<Row, Selection> }): Promise<SelectedRow<Row, Selection> | null>;
  async findFirst(options?: FindFirstOptions<Row> & { readonly select?: undefined }): Promise<Row | null>;
  async findFirst<Selection extends Select<Row>>(options?: FindFirstOptions<Row> & { readonly select?: ExactSelection<Row, Selection> | undefined }): Promise<Partial<Row> | null>;
  async findFirst(options: FindFirstOptions<Row> = {}): Promise<object | null> {
    return (await this.readRows({...options, limit: 1}))[0] ?? null;
  }

  async count(where?: FindManyOptions<Row>["where"]): Promise<number> {
    const parameters: unknown[] = [];
    let sql = `select count(*)::text as count from ${this.relation}`;
    if (where !== undefined) {
      const filter = typeof where === "function" ? where(this.table.columns) : where;
      sql += ` where ${compileFilter(filter, this.table, parameters)}`;
    }
    const [row] = await queryDatabase(this.database, sql, parameters);
    const count = typeof row?.count === "string" && /^\d+$/.test(row.count) ? Number(row.count) : NaN;
    if (!Number.isSafeInteger(count)) throw new Error("Invalid row count.");
    return count;
  }

  async insert(row: Insert): Promise<Row> {
    return this.requireRow(await this.insertRow(row), "insert");
  }

  async insertMany(rows: readonly Insert[]): Promise<void> {
    if (rows.length === 0) return;
    const keys = this.table.insertColumns.length ? this.table.insertColumns : this.table.primaryKey.slice(0, 1);
    const columns = keys.map((key) => quoteIdentifier(this.table.columns[key].databaseName, "column"));
    const parameters: unknown[] = [];
    const values = rows.map((row) => {
      const record = this.insertRecord(row);
      const placeholders = keys.map((key) => {
        if (!Object.hasOwn(record, key) || record[key] === undefined) return "default";
        if (parameters.length === 65_535) throw new Error("Batch insert exceeds the database parameter limit.");
        parameters.push(this.table.columns[key].encodeDatabaseValue(record[key]));
        return `$${parameters.length}`;
      });
      return `(${placeholders.join(", ")})`;
    });
    await queryDatabase(
      this.database,
      `insert into ${this.relation} (${columns.join(", ")}) values ${values.join(", ")}`,
      parameters,
    );
  }

  async upsert(row: Insert & PrimaryKey): Promise<Row> {
    return this.requireRow(await this.insertRow(row, "update"), "insert");
  }

  /** @internal */
  async [insertIfAbsentKey](row: Insert & PrimaryKey): Promise<boolean> {
    return (await this.insertRow(row, "ignore")).length !== 0;
  }

  /** @internal */
  async [lockFirstKey](options: LockFirstOptions<Row>): Promise<object[]> {
    const parameters: unknown[] = [];
    const where = this.compileWhere(options.where, parameters);
    const order = this.compileOrderBy(options.orderBy);
    if (where === "" || order === "") throw new Error("A row lock requires a condition and an order.");
    assertNonNegativeInteger(options.limit, "limit");
    parameters.push(options.limit);
    const keys = this.table.primaryKey;
    const sql = `select ${this.selectList(undefined, keys)} from ${this.relation}${where}` +
      ` order by ${order} limit $${parameters.length} for update`;
    return this.decodeRows(await queryDatabase(this.database, sql, parameters), keys);
  }

  /** @internal */
  async [reinsertKey](options: ReinsertOptions<Row, PrimaryKey>): Promise<number> {
    if (options.keys.length === 0) return 0;
    const primary = this.singlePrimaryKey();
    const column = this.table.columns[primary];
    const parameters = options.keys.map((key) => column.encodeDatabaseValue((key as Record<string, unknown>)[primary]));
    const placeholders = parameters.map((_, index) => `$${index + 1}`).join(", ");
    const name = quoteIdentifier(column.databaseName, "column");
    const kept = this.selectList(undefined, this.table.columnOrder.filter((key) => !options.renew.includes(key)));
    // Identity and default values are assigned after the sort, so they follow the order of the keys.
    const sql = `with removed as (delete from ${this.relation} where ${name} in (${placeholders}) returning ${kept}),` +
      ` inserted as (insert into ${this.relation} (${kept}) select ${kept} from removed` +
      ` order by array_position(array[${placeholders}], ${name}) returning 1) select count(*)::text as count from inserted`;
    const [row] = await queryDatabase(this.database, sql, parameters);
    const count = typeof row?.count === "string" && /^\d+$/.test(row.count) ? Number(row.count) : NaN;
    if (!Number.isSafeInteger(count)) throw new Error("Invalid row count.");
    return count;
  }

  /** @internal */
  async [findFirstPartitionHeadKey](options: FindFirstPartitionHeadOptions<Row>): Promise<Row | undefined> {
    if (typeof options !== "object" || options === null || Array.isArray(options)) {
      throw new Error("Partition head lookup options must be an object.");
    }
    if (options.head === undefined) {
      throw new Error("Partition head condition must be an object.");
    }
    const parameters: unknown[] = [];
    const order = this.resolveOrder(options.orderBy);
    if (order.length === 0) throw new Error("Partition head lookup requires an order.");
    const first = this.compileHeadFirst(options.where, options.head, order, parameters);
    const sql = `select ${this.selectList("m")} from ${this.relation} m where ${this.primaryKeyIs(first)}` +
      ` order by ${this.formatOrder(order, "m")} limit 1`;
    return this.mapRows(await queryDatabase(this.database, sql, parameters))[0];
  }

  /** @internal */
  async [findFirstValuesKey](queries: FirstValueQueries<Row>): Promise<Record<string, unknown>> {
    if (typeof queries !== "object" || queries === null || Array.isArray(queries)) {
      throw new Error("First-value lookup requires a query map.");
    }
    const entries = Object.entries(queries);
    if (entries.length === 0) throw new Error("First-value lookup requires at least one query.");
    const parameters: unknown[] = [];
    const projections: string[] = [];
    const columns: { alias: string; column: AnyColumn }[] = [];
    for (const [alias, query] of entries) {
      const quotedAlias = quoteIdentifier(alias, "column");
      if (typeof query !== "object" || query === null || Array.isArray(query)) {
        throw new Error(`First-value query ${alias} must be an object.`);
      }
      if (!Object.hasOwn(this.table.columns, query.column)) {
        throw new Error(`Unknown first-value column: ${String(query.column)}`);
      }
      const column = this.table.columns[query.column];
      const order = this.resolveOrder(query.orderBy);
      if (order.length === 0) throw new Error("First-value lookup requires an order.");
      let source: string;
      if (query.head === undefined) {
        source = this.compileWhere(query.where, parameters, "m");
      } else {
        source = ` where ${this.primaryKeyIs(this.compileHeadFirst(query.where, query.head, order, parameters))}`;
      }
      projections.push(`(select ${columnReference(column.databaseName, "m")} from ${this.relation} m${source} order by ${this.formatOrder(order, "m")} limit 1) as ${quotedAlias}`);
      columns.push({ alias, column });
    }
    const sql = `select ${projections.join(", ")}`;
    const databaseRow = (await queryDatabase(this.database, sql, parameters))[0];
    if (typeof databaseRow !== "object" || databaseRow === null || Array.isArray(databaseRow)) {
      throw new TypeError(`${this.table.name} database row must be an object.`);
    }
    const result: Record<string, unknown> = {};
    for (const { alias, column } of columns) {
      if (!Object.hasOwn(databaseRow, alias)) throw new Error(`Database result column is missing: ${alias}`);
      const value = databaseRow[alias];
      result[alias] = value === null ? null : column.decodeDatabaseValue(value);
    }
    return result;
  }

  private insertRecord(row: Insert) {
    const record = inputRecord(row, "insert");
    assertKnownInputColumns(record, this.table.insertColumns, "insert");
    for (const column of this.table.requiredInsertColumns) {
      if (!Object.hasOwn(record, column) || record[column] === undefined) {
        throw new Error(`Missing required insert column value: ${String(column)}`);
      }
    }
    return record;
  }

  private async insertRow(row: Insert, conflict?: "update" | "ignore"): Promise<readonly Record<string, unknown>[]> {
    const record = this.insertRecord(row);
    const keys = this.table.insertColumns.filter((key) => Object.hasOwn(record, key) && record[key] !== undefined);
    let sql = keys.length === 0
      ? `insert into ${this.relation} default values`
      : `insert into ${this.relation} (${keys.map((key) => quoteIdentifier(this.table.columns[key].databaseName, "column")).join(", ")}) values (${keys.map((key, index) => `$${index + 1}`).join(", ")})`;
    if (conflict) {
      for (const key of this.table.primaryKey) {
        if (!keys.includes(key)) {
          const operation = conflict === "ignore" ? "Insert-if-absent" : "Upsert";
          throw new Error(`${operation} requires every primary key value.`);
        }
      }
      const primary = this.table.primaryKey.map(key => quoteIdentifier(this.table.columns[key].databaseName,"column"));
      sql += ` on conflict (${primary.join(", ")}) do `;
      if (conflict === "ignore") {
        sql += "nothing";
      } else {
        const mutable = keys.filter(key => !this.table.primaryKey.includes(key));
        if (mutable.length === 0) throw new Error("Upsert requires mutable values.");
        const assignments = mutable.map(key => {
          const column = quoteIdentifier(this.table.columns[key].databaseName,"column");
          return `${column} = excluded.${column}`;
        });
        sql += `update set ${assignments.join(", ")}`;
      }
    }
    sql += ` returning ${this.selectList()}`;
    const parameters = keys.map((key) => this.table.columns[key].encodeDatabaseValue(record[key]));
    return queryDatabase(this.database, sql, parameters);
  }

  async update(key: PrimaryKey, patch: Update): Promise<Row> {
    const row = await this.updateMatching(this.primaryKeyFilter(key), patch);
    if (row === undefined) {
      throw new MissingMutationTargetError("Update target was not found.");
    }
    return row;
  }

  async updateIf(
    key: PrimaryKey,
    condition: Filter | ((columns: TableDefinition<Row>["columns"]) => Filter),
    patch: Update,
  ): Promise<Row | undefined> {
    const filter = typeof condition === "function" ? condition(this.table.columns) : condition;
    return this.updateMatching(and(this.primaryKeyFilter(key), filter), patch);
  }

  /** Changes every row matching the required condition with one statement and returns how many rows changed. */
  async updateMany(where: RequiredFilter<Row>, patch: Update): Promise<number> {
    const filter = this.requiredFilter(where, "updateMany");
    const record = inputRecord(patch, "update");
    assertKnownInputColumns(record, this.table.updateColumns, "update");
    const keys = this.table.updateColumns.filter((column) => Object.hasOwn(record, column) && record[column] !== undefined);
    if (keys.length === 0) throw new Error("No columns to update.");
    const parameters: unknown[] = [];
    const assignments = keys.map((column) => {
      const tableColumn = this.table.columns[column];
      parameters.push(tableColumn.encodeDatabaseValue(record[column]));
      return `${quoteIdentifier(tableColumn.databaseName, "column")} = ${'$'}${parameters.length}`;
    });
    const sql = `update ${this.relation} set ${assignments.join(", ")} where ${compileFilter(filter, this.table, parameters)}`;
    return this.changedRowCount(sql, parameters, "updated");
  }

  /** Deletes every row matching the required condition with one statement and returns how many rows were deleted. */
  async deleteMany(where: RequiredFilter<Row>): Promise<number> {
    const parameters: unknown[] = [];
    const sql = `delete from ${this.relation} where ${compileFilter(this.requiredFilter(where, "deleteMany"), this.table, parameters)}`;
    return this.changedRowCount(sql, parameters, "deleted");
  }

  private requiredFilter(where: RequiredFilter<Row>, operation: string): Filter {
    if (where === undefined || where === null) {
      throw new Error(`${operation} requires a where condition; without one it would change every row.`);
    }
    const filter = typeof where === "function" ? where(this.table.columns) : where;
    if (filter === undefined || filter === null) {
      throw new Error(`${operation} requires a where condition; without one it would change every row.`);
    }
    return filter;
  }

  private async changedRowCount(change: string, parameters: unknown[], changed: "updated" | "deleted"): Promise<number> {
    const [row] = await queryDatabase(
      this.database,
      `with ${changed} as (${change} returning 1) select count(*)::text as count from ${changed}`,
      parameters,
    );
    const count = typeof row?.count === "string" && /^\d+$/.test(row.count) ? Number(row.count) : NaN;
    if (!Number.isSafeInteger(count)) throw new Error("Invalid row count.");
    return count;
  }

  async increment(key: PrimaryKey, columns: IncrementValues<Update>): Promise<Row> {
    const record = inputRecord(columns, "increment");
    assertKnownInputColumns(record, this.table.updateColumns, "increment");
    const keys = this.table.updateColumns.filter((column) => Object.hasOwn(record, column) && record[column] !== undefined);
    if (keys.length === 0) throw new Error("No columns to increment.");
    const parameters: unknown[] = [];
    const assignments = keys.map((column) => {
      const amount = record[column];
      if (typeof amount !== "number" || !Number.isSafeInteger(amount) || amount === 0) {
        throw new Error("Increment amounts must be non-zero safe integers.");
      }
      parameters.push(amount);
      const name = quoteIdentifier(this.table.columns[column].databaseName, "column");
      return `${name} = ${name} + $${parameters.length}`;
    });
    const where = compileFilter(this.primaryKeyFilter(key), this.table, parameters);
    const sql = `update ${this.relation} set ${assignments.join(", ")} where ${where} returning ${this.selectList()}`;
    return this.requireRow(await queryDatabase(this.database, sql, parameters), "increment");
  }

  /**
   * Atomically increments one or more columns and optionally sets disjoint columns when the row matches.
   * Returns `undefined` when the row is missing or does not match the condition.
   * Example: `await ctx.db.organizations.incrementIf({id}, c => c.weight.lt(limit), {weight: 1});`
   */
  async incrementIf(
    key: PrimaryKey,
    condition: Filter | ((columns: TableDefinition<Row>["columns"]) => Filter),
    columns: IncrementValues<Update>,
    patch?: Update,
  ): Promise<Row | undefined> {
    const incrementRecord = inputRecord(columns, "increment");
    const updateRecord = patch === undefined ? {} : inputRecord(patch, "update");
    assertKnownInputColumns(incrementRecord, this.table.updateColumns, "increment");
    assertKnownInputColumns(updateRecord, this.table.updateColumns, "update");
    const incrementKeys = this.table.updateColumns.filter((column) => Object.hasOwn(incrementRecord, column) && incrementRecord[column] !== undefined);
    const updateKeys = this.table.updateColumns.filter((column) => Object.hasOwn(updateRecord, column) && updateRecord[column] !== undefined);
    if (incrementKeys.length === 0) throw new Error("No columns to increment.");
    if (incrementKeys.some((column) => updateKeys.includes(column))) throw new Error("A column cannot be incremented and set together.");
    const parameters: unknown[] = [];
    const assignments = incrementKeys.map((column) => {
      const amount = incrementRecord[column];
      if (typeof amount !== "number" || !Number.isSafeInteger(amount) || amount === 0) {
        throw new Error("Increment amounts must be non-zero safe integers.");
      }
      parameters.push(amount);
      const name = quoteIdentifier(this.table.columns[column].databaseName, "column");
      return `${name} = ${name} + $${parameters.length}`;
    });
    assignments.push(...updateKeys.map((column) => {
      const tableColumn = this.table.columns[column];
      parameters.push(tableColumn.encodeDatabaseValue(updateRecord[column]));
      return `${quoteIdentifier(tableColumn.databaseName, "column")} = $${parameters.length}`;
    }));
    const filter = typeof condition === "function" ? condition(this.table.columns) : condition;
    const where = compileFilter(and(this.primaryKeyFilter(key), filter), this.table, parameters);
    const sql = `update ${this.relation} set ${assignments.join(", ")} where ${where} returning ${this.selectList()}`;
    return this.mapRows(await queryDatabase(this.database, sql, parameters))[0];
  }

  private async updateMatching(filter: Filter, patch: Update): Promise<Row | undefined> {
    const record = inputRecord(patch, "update");
    assertKnownInputColumns(record, this.table.updateColumns, "update");
    const keys = this.table.updateColumns.filter((column) => Object.hasOwn(record, column) && record[column] !== undefined);
    if (keys.length === 0) throw new Error("No columns to update.");
    const parameters: unknown[] = [];
    const assignments = keys.map((column) => {
      const tableColumn = this.table.columns[column];
      parameters.push(tableColumn.encodeDatabaseValue(record[column]));
      return `${quoteIdentifier(tableColumn.databaseName, "column")} = $${parameters.length}`;
    });
    const where = compileFilter(filter, this.table, parameters);
    const sql = `update ${this.relation} set ${assignments.join(", ")} where ${where} returning ${this.selectList()}`;
    return this.mapRows(await queryDatabase(this.database, sql, parameters))[0];
  }

  async delete(key: PrimaryKey): Promise<Row | null> {
    const parameters: unknown[] = [];
    const where = compileFilter(this.primaryKeyFilter(key), this.table, parameters);
    const sql = `delete from ${this.relation} where ${where} returning ${this.selectList()}`;
    return this.mapRows(await queryDatabase(this.database, sql, parameters))[0] ?? null;
  }

  private primaryKeyFilter(key: PrimaryKey): Filter {
    const record = inputRecord(key, "primary key");
    assertKnownInputColumns(record, this.table.primaryKey, "primary key");
    const filters = this.table.primaryKey.map((column) => {
      if (!Object.hasOwn(record, column) || record[column] === undefined) {
        throw new Error(`Missing primary key value: ${String(column)}`);
      }
      return comparison(this.table.columns[column], "=", record[column]);
    });
    return filters.length === 1 ? filters[0]! : and(...filters);
  }

  private selectColumns(selection: Select<Row> | undefined): readonly StringKey<Row>[] {
    if (selection === undefined) return this.table.columnOrder;
    const record = inputRecord(selection, "select");
    const selected = new Set<StringKey<Row>>();
    for (const key of Object.keys(record) as StringKey<Row>[]) {
      if (!Object.hasOwn(this.table.columns, key)) throw new Error(`Unknown select column: ${String(key)}`);
      const value = record[key];
      if (value === true) selected.add(key);
      else if (value !== false && value !== undefined) throw new Error(`Select values must be booleans: ${String(key)}`);
    }
    if (selected.size === 0) throw new Error("Select requires at least one declared column.");
    return this.table.columnOrder.filter((key) => selected.has(key));
  }

  private selectList(alias?: string, keys: readonly StringKey<Row>[] = this.table.columnOrder): string {
    return keys
      .map((key) => columnReference(this.table.columns[key].databaseName, alias))
      .join(", ");
  }

  private compileOrderBy(orderInput: FindManyOptions<Row>["orderBy"], alias?: string): string {
    const order = this.resolveOrder(orderInput);
    return order.length === 0 ? "" : this.formatOrder(order, alias);
  }

  // Resolves an order input to validated columns and directions, outermost sort first.
  private resolveOrder(orderInput: FindManyOptions<Row>["orderBy"]): ResolvedOrder[] {
    const requestedOrder = typeof orderInput === "function" ? orderInput(this.table.columns) : orderInput;
    if (orderInput !== undefined && requestedOrder === undefined) throw new Error("Order callback must return a declared order.");
    const orderBy = requestedOrder === undefined ? [] : Array.isArray(requestedOrder) ? requestedOrder : [requestedOrder];
    return orderBy.map(({ column, direction }) => {
      const validatedColumn = validateTableColumn(column, this.table);
      if (direction !== "asc" && direction !== "desc") {
        throw new Error(`Unsupported sort direction: ${String(direction)}`);
      }
      return { column: validatedColumn, direction };
    });
  }

  private formatOrder(order: readonly ResolvedOrder[], alias?: string): string {
    return order.map(({ column, direction }) => `${columnReference(column.databaseName, alias)} ${direction}`).join(", ");
  }

  // The WHERE clause of a filter, or an empty string without a filter.
  private compileWhere(
    where: FindManyOptions<Row>["where"],
    parameters: unknown[],
    alias?: string,
  ): string {
    if (where !== undefined) {
      const resolved = typeof where === "function" ? where(this.table.columns) : where;
      return ` where (${compileFilter(resolved as Filter, this.table, parameters, new Set(), alias)})`;
    }
    return "";
  }

  // An uncorrelated subquery that selects the primary key of the first row, in the given order, that
  // has no partition key or is the earliest matching row of its partition.
  //
  // The partition heads come from one pass over the matching rows: a window function ranks the rows
  // of each partition, and the heads are the rows of rank one. The subquery is not correlated with
  // the statement around it, so a database evaluates it once whatever plan it picks. A join to the
  // heads instead lets the planner rerun that pass for every examined row, and the search for an
  // earlier sibling per examined row that this replaces lets it rescan the relation for every row
  // once a partition holds many rows, the table has no statistics, or many partitions are blocked.
  private compileHeadFirst(
    where: FindManyOptions<Row>["where"],
    head: PartitionHeadCondition<Row>,
    order: readonly ResolvedOrder[],
    parameters: unknown[],
  ): string {
    const primaryKey = this.singlePrimaryKey();
    const { key, partitionOrder } = this.partitionColumns(head);
    const siblingFilter = typeof head.siblingWhere === "function"
      ? head.siblingWhere(this.table.columns)
      : head.siblingWhere;
    const siblingClause = head.siblingWhere !== undefined
      ? ` and (${compileFilter(siblingFilter as Filter, this.table, parameters, new Set(), "e")})`
      : "";
    const resolved = typeof where === "function" ? where(this.table.columns) : where;
    // Without an alias the filter reads the one relation of either branch. The same text serves both,
    // so each of its parameters is bound once and referenced twice.
    const filter = resolved === undefined ? "" : ` and (${compileFilter(resolved as Filter, this.table, parameters)})`;
    // The pass ranks narrow rows: it reads only the columns the head test, the filter and the order need.
    const needed = new Set<StringKey<Row>>([primaryKey, head.partitionKey, ...partitionOrder.map((step) => step.name)]);
    for (const column of [...(resolved === undefined ? [] : filterColumns(resolved)), ...order.map((step) => step.column)]) {
      const keyOfColumn = this.table.columnOrder.find((name) => this.table.columns[name] === column);
      if (keyOfColumn !== undefined) needed.add(keyOfColumn);
    }
    const pass = this.table.columnOrder.filter((name) => needed.has(name))
      .map((name) => columnReference(this.table.columns[name].databaseName, "e"));
    pass.push(`rank() over (partition by ${columnReference(key.databaseName, "e")}` +
      ` order by ${partitionOrder.map((step) => `${columnReference(this.table.columns[step.name].databaseName, "e")} ${step.sort}`).join(", ")}) as ${quoteIdentifier(headRank, "column")}`);
    const keyColumn = this.table.columns[primaryKey].databaseName;
    // A UNION orders by its output columns, so each order column gets an output name of its own.
    const outputs = [keyColumn, ...order.map((step) => step.column.databaseName)]
      .map((name, index) => `${columnReference(name, "m")} as ${index === 0 ? quoteIdentifier(name, "column") : sortColumn(index - 1)}`)
      .join(", ");
    const sorted = order.map((step, index) => `${sortColumn(index)} ${step.direction}`).join(", ");
    // Each branch stops at its first row, so the rows without a partition key come from an index in the
    // requested order instead of a sort of every matching row.
    const carried = [quoteIdentifier(keyColumn, "column"), ...order.map((_, index) => sortColumn(index))].join(", ");
    const firstOf = (source: string, alias: string) =>
      `select ${carried} from (select ${outputs} from ${source} order by ${sorted}) ${alias}`;
    const branches = [
      firstOf(`(select ${pass.join(", ")} from ${this.relation} e` +
        ` where ${columnReference(key.databaseName, "e")} is not null${siblingClause}) m` +
        ` where ${columnReference(headRank, "m")} = 1${filter}`, "heads"),
      firstOf(`${this.relation} m where ${columnReference(key.databaseName, "m")} is null${filter}`, "unkeyed"),
    ];
    return `select ${quoteIdentifier(keyColumn, "column")} from (${branches.join(" union all ")} order by ${sorted} limit 1) first`;
  }

  // The comparison of the primary key column with a subquery that selects it.
  private primaryKeyIs(subquery: string): string {
    return `${columnReference(this.table.columns[this.singlePrimaryKey()].databaseName, "m")} = (${subquery})`;
  }

  // The one primary key column a partition head lookup selects by.
  private singlePrimaryKey(): StringKey<Row> {
    const [primaryKey, ...furtherKeys] = this.table.primaryKey;
    if (primaryKey === undefined || furtherKeys.length > 0) {
      throw new Error("A partition head lookup requires a single-column primary key.");
    }
    return primaryKey;
  }

  // Validates a partition head condition and returns its key and order columns.
  private partitionColumns(head: PartitionHeadCondition<Row>): { key: AnyColumn; partitionOrder: { name: StringKey<Row>; sort: string }[] } {
    if (typeof head !== "object" || head === null || Array.isArray(head)) {
      throw new Error("Partition head condition must be an object.");
    }
    if (!Object.hasOwn(this.table.columns, head.partitionKey)) {
      throw new Error(`Unknown partition key column: ${String(head.partitionKey)}`);
    }
    if (!Array.isArray(head.partitionOrder) || head.partitionOrder.length === 0) {
      throw new Error("Partition head requires at least one partition order column.");
    }
    const partitionOrder = head.partitionOrder.map((step) => {
      if (typeof step === "string") return { name: step, sort: "asc" };
      if (step?.direction !== "asc" && step?.direction !== "desc") {
        throw new Error(`Unsupported sort direction: ${String(step?.direction)}`);
      }
      return { name: step.column, sort: `${step.direction} nulls last` };
    });
    checkColumnList(partitionOrder.map((step) => step.name), this.table.columns, "partition order", false);
    return {
      key: this.table.columns[head.partitionKey],
      partitionOrder,
    };
  }

  private mapRows(rows: readonly Record<string, unknown>[]): Row[] {
    return this.decodeRows(rows, this.table.columnOrder) as Row[];
  }

  private decodeRows(rows: readonly Record<string, unknown>[], keys: readonly StringKey<Row>[]): object[] {
    return rows.map((databaseRow) => {
      if (typeof databaseRow !== "object" || databaseRow === null || Array.isArray(databaseRow)) {
        throw new TypeError(`${this.table.name} database row must be an object.`);
      }
      const row: Record<string, unknown> = {};
      for (const key of keys) {
        const databaseName = this.table.columns[key].databaseName;
        if (!Object.hasOwn(databaseRow, databaseName)) throw new Error(`Database result column is missing: ${databaseName}`);
        row[key] = this.table.columns[key].decodeDatabaseValue(databaseRow[databaseName]);
      }
      return row;
    });
  }

  private requireRow(rows: readonly Record<string, unknown>[], operation: string): Row {
    const row = this.mapRows(rows)[0];
    if (!row && operation === "increment") {
      throw new MissingMutationTargetError("Increment target was not found.");
    }
    if (!row) throw new Error(`${operation} result row is missing.`);
    return row;
  }
}

function comparison(column: AnyColumn, operator: ComparisonOperator, value: unknown): Filter {
  if (value === undefined || value === null) throw new Error("Filter values cannot be null or undefined; use isNull or isNotNull.");
  return { kind: "comparison", column, operator, value };
}

function textSearch(column: AnyColumn, kind: TextSearch, value: unknown): Filter {
  if (typeof value !== "string") throw new Error("A text search value must be a string.");
  if (value.includes("\0")) throw new Error("A text search value cannot contain NUL.");
  return { kind, column, value };
}

/** Escapes the LIKE metacharacters so %, _ and \ match as written; the statement names \ as the escape character. */
function escapeLikePattern(value: string): string {
  return value.replaceAll("\\", "\\\\").replaceAll("%", "\\%").replaceAll("_", "\\_");
}

const textSearchPatterns: Record<TextSearch, (escaped: string) => string> = {
  contains: (escaped) => `%${escaped}%`,
  startsWith: (escaped) => `${escaped}%`,
  endsWith: (escaped) => `%${escaped}`,
};

function compileFilter(
  filter: Filter,
  table: object,
  parameters: unknown[],
  ancestors = new Set<object>(),
  alias?: string,
): string {
  if (typeof filter !== "object" || filter === null || Array.isArray(filter)) {
    throw new Error("Filter must be an object.");
  }
  if (ancestors.has(filter)) throw new Error("Cyclic filter structures are not supported.");
  ancestors.add(filter);
  try {
    switch (filter.kind) {
      case "comparison": {
        const column = validateTableColumn(filter.column, table);
        const operator = validateComparisonOperator(filter.operator);
        if (filter.value === undefined || filter.value === null) throw new Error("Filter values cannot be null or undefined; use isNull or isNotNull.");
        const encodedValue = column.encodeDatabaseValue(filter.value);
        if (encodedValue === null) throw new Error("Use isNull or isNotNull for SQL NULL.");
        const index = pushParameter(parameters, encodedValue);
        return `${columnReference(column.databaseName, alias)} ${operator} $${index}`;
      }
      case "in": {
        const column = validateTableColumn(filter.column, table);
        if (!Array.isArray(filter.values)) throw new Error("in filter values must be an array.");
        if (filter.values.some((value) => value === undefined || value === null)) {
          throw new Error("Filter values cannot be null or undefined; use isNull or isNotNull.");
        }
        if (filter.values.length === 0) return "1 = 0";
        if (parameters.length + filter.values.length > maxParameters) {
          throw new Error("Statement exceeds the database parameter limit.");
        }
        const encoded = filter.values.map((value) => column.encodeDatabaseValue(value));
        if (encoded.some((value) => value === null)) throw new Error("Use isNull or isNotNull for SQL NULL.");
        const placeholders = encoded.map((value) => `$${pushParameter(parameters, value)}`);
        return `${columnReference(column.databaseName, alias)} in (${placeholders.join(", ")})`;
      }
      case "null": {
        const column = validateTableColumn(filter.column, table);
        if (typeof filter.negate !== "boolean") {
          throw new Error("Null filter negate must be a boolean.");
        }
        return `${columnReference(column.databaseName, alias)} is ${filter.negate ? "not " : ""}null`;
      }
      case "contains":
      case "startsWith":
      case "endsWith": {
        const column = validateTableColumn(filter.column, table);
        if (column.kind === undefined) {
          throw new Error(`${column.propertyName} has no column kind; regenerate the table definition to use contains, startsWith and endsWith.`);
        }
        if (column.kind !== "string") {
          throw new Error(`${column.propertyName} is not a string column; contains, startsWith and endsWith need one.`);
        }
        if (typeof filter.value !== "string") throw new Error("A text search value must be a string.");
        if (filter.value.includes("\0")) throw new Error("A text search value cannot contain NUL.");
        // Encoding the raw value applies the column's text rules; the pattern only adds ASCII characters.
        column.encodeDatabaseValue(filter.value);
        const index = pushParameter(parameters, textSearchPatterns[filter.kind](escapeLikePattern(filter.value)));
        return `${columnReference(column.databaseName, alias)} like ${'$'}${index} escape '\\'`;
      }
      case "and":
      case "or": {
        if (!Array.isArray(filter.filters) || filter.filters.length === 0) {
          throw new Error("A logical filter requires at least one child.");
        }
        if (filter.kind === "or") {
          const steps = matchKeysetSteps(filter, table, ancestors);
          if (steps) return compileKeysetSteps(steps, parameters, alias);
        }
        return `(${filter.filters.map((child) => compileFilter(child, table, parameters, ancestors, alias)).join(` ${filter.kind} `)})`;
      }
      case "not":
        return `not (${compileFilter(filter.filter, table, parameters, ancestors, alias)})`;
      default:
        throw new Error("Unsupported filter kind.");
    }
  } finally {
    ancestors.delete(filter);
  }
}

/** The columns a validated filter reads, each once. */
function filterColumns(filter: Filter): AnyColumn[] {
  const columns: AnyColumn[] = [];
  const visit = (node: Filter): void => {
    switch (node.kind) {
      case "and":
      case "or":
        for (const child of node.filters) visit(child);
        return;
      case "not":
        visit(node.filter);
        return;
      default:
        if (!columns.includes(node.column)) columns.push(node.column);
    }
  };
  visit(filter);
  return columns;
}

function columnReference(databaseName: string, alias?: string): string {
  const column = quoteIdentifier(databaseName, "column");
  return alias === undefined ? column : `${alias}.${column}`;
}

/**
 * Recognizes the keyset page condition or(c1 > v1, and(c1 = v1, c2 > v2), ...) and its nested
 * form. Returns the ordered steps when every equality pairs the same column with the same
 * encoded value and all comparisons point the same way, otherwise null so the caller keeps
 * the original filter tree.
 */
function matchKeysetSteps(filter: LogicalFilter, table: object, ancestors: Set<object>): KeysetStep[] | null {
  if (!Array.isArray(filter.filters) || filter.filters.length < 2) return null;
  const seen = new Set<object>(ancestors);
  const encoded = new Map<object, KeysetStep | null>();
  const leaf = (node: Filter): KeysetStep | null => {
    if (typeof node !== "object" || node === null || seen.has(node)) return null;
    seen.add(node);
    if (node.kind !== "comparison") return null;
    if (!encoded.has(node)) {
      try {
        encoded.set(node, encodeComparison(node, table));
      } catch {
        encoded.set(node, null);
      }
    }
    return encoded.get(node) ?? null;
  };
  const isStrict = (step: KeysetStep) => step.operator === ">" || step.operator === ">=" || step.operator === "<" || step.operator === "<=";
  const sameColumnValue = (step: KeysetStep, head: KeysetStep) =>
    step.operator === "=" && step.column === head.column && sameEncodedValue(step.value, head.value);

  // or(c1 > v1, and(c1 = v1, or(c2 > v2, and(c2 = v2, c3 > v3))))
  const nested = (node: Filter): KeysetStep[] | null => {
    const head = leaf(node);
    if (head) return isStrict(head) ? [head] : null;
    if (node.kind !== "or" || !Array.isArray(node.filters) || node.filters.length !== 2) return null;
    const first = leaf(node.filters[0]!);
    if (!first || !isStrict(first)) return null;
    const rest = node.filters[1]!;
    if (rest.kind !== "and" || !Array.isArray(rest.filters) || rest.filters.length !== 2) return null;
    const tied = leaf(rest.filters[0]!);
    if (!tied || !sameColumnValue(tied, first)) return null;
    const next = nested(rest.filters[1]!);
    return next ? [first, ...next] : null;
  };

  // or(c1 > v1, and(c1 = v1, c2 > v2), and(c1 = v1, c2 = v2, c3 > v3))
  const flat = (): KeysetStep[] | null => {
    const steps: KeysetStep[] = [];
    for (const [index, child] of filter.filters.entries()) {
      const terms = child.kind === "comparison" ? [child] : child.kind === "and" ? child.filters : null;
      if (!terms || terms.length !== index + 1) return null;
      for (let position = 0; position < index; position += 1) {
        const term = leaf(terms[position]!);
        if (!term || !sameColumnValue(term, steps[position]!)) return null;
      }
      const last = leaf(terms[index]!);
      if (!last || !isStrict(last)) return null;
      steps.push(last);
    }
    return steps;
  };

  const steps = nested(filter) ?? flat();
  if (!steps || new Set(steps.map((step) => step.column)).size !== steps.length) return null;
  const last = steps[steps.length - 1]!;
  const body = steps.slice(0, -1);
  const ascending = last.operator === ">" || last.operator === ">=";
  const descending = last.operator === "<" || last.operator === "<=";
  if (!(ascending || descending) || !body.every((step) => step.operator === (ascending ? ">" : "<"))) return null;
  return steps;
}

function compileKeysetSteps(steps: readonly KeysetStep[], parameters: unknown[], alias?: string): string {
  if (parameters.length + steps.length > maxParameters) {
    throw new Error("Statement exceeds the database parameter limit.");
  }
  const columns = steps.map((step) => columnReference(step.column.databaseName, alias));
  const placeholders = steps.map((step) => `$${pushParameter(parameters, step.value)}`);
  return `(${columns.join(", ")}) ${steps[steps.length - 1]!.operator} (${placeholders.join(", ")})`;
}

function sameEncodedValue(left: unknown, right: unknown): boolean {
  if (Object.is(left, right)) return true;
  if (!(left instanceof Uint8Array) || !(right instanceof Uint8Array) || left.length !== right.length) return false;
  return left.every((byte, index) => byte === right[index]);
}

function encodeComparison(filter: ComparisonFilter, table: object): KeysetStep {
  const column = validateTableColumn(filter.column, table);
  const operator = validateComparisonOperator(filter.operator);
  if (filter.value === undefined || filter.value === null) throw new Error("Filter values cannot be null or undefined; use isNull or isNotNull.");
  const value = column.encodeDatabaseValue(filter.value);
  if (value === null) throw new Error("Use isNull or isNotNull for SQL NULL.");
  return {column, operator, value};
}

function validateComparisonOperator(value: unknown): ComparisonOperator {
  if (typeof value !== "string" || !comparisonOperators.has(value)) {
    throw new Error("Unsupported comparison operator.");
  }
  return value as ComparisonOperator;
}

function validateTableColumn(column: unknown, table: object): AnyColumn {
  const declaredColumns = declaredColumnsByTable.get(table);
  if (!declaredColumns?.has(column as AnyColumn)) {
    throw new Error("Undeclared table columns cannot be used.");
  }
  return column as AnyColumn;
}

function columnCodecError(column: AnyColumn, operation: string, error: unknown): TypeError {
  const reason = error instanceof Error ? error.message : "Unknown codec error.";
  return new TypeError(`${column.propertyName}(${column.databaseName}) column ${operation} failed: ${reason}`);
}

function assertIdentifier(value: string, kind: string): void {
  if (typeof value !== "string" || value.length === 0 || value.includes("\0")) {
    throw new Error(`${kind} identifier is invalid: ${String(value)}`);
  }
}

function quoteIdentifier(value: string, kind: string): string {
  assertIdentifier(value, kind);
  return `"${value.replaceAll('"', '""')}"`;
}

function assertNonNegativeInteger(value: number, name: string): void {
  if (!Number.isSafeInteger(value) || value < 0) throw new Error(`${name} must be a safe integer of at least 0.`);
}

function inputRecord(value: object, label: string): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error(`${label} input must be an object.`);
  }
  return value as Record<string, unknown>;
}

function assertKnownInputColumns(
  record: Record<string, unknown>,
  allowedColumns: readonly string[],
  label: string,
): void {
  const allowed = new Set<string>(allowedColumns);
  for (const column of Object.keys(record)) {
    if (!allowed.has(column)) {
      throw new Error(`Unknown ${label} column: ${column}`);
    }
  }
}

/** Updates matching rows with one patch and returns the affected row count to the server runtime. */
export async function updateManyIf<Row extends object, Insert extends object, Update extends object, Key extends object>(
  repository: Repository<Row, Insert, Update, Key>,
  condition: Filter | ((columns: TableDefinition<NoInfer<Row>>["columns"]) => Filter),
  patch: NoInfer<Update>,
): Promise<number> {
  return repository.updateMany(condition as Filter, patch);
}

export function encodeIntegerValue(value: number | null): unknown {
  if (value === null) return null;
  if (!Number.isInteger(value) || value < -2147483648 || value > 2147483647) throw new Error("Integer values must be signed 32-bit integers.");
  return value;
}

/** Encodes a bigint column value: a safe-range integer number. */
export function encodeBigIntValue(value: number | null): unknown {
  if (value === null) return null;
  if (!Number.isSafeInteger(value)) throw new Error("BigInt values must be safe integers.");
  return value;
}

export function decodeBigIntValue(value: unknown): number {
  // Database drivers may return 64-bit integers as decimal strings, so accept canonical safe-integer strings as well as numbers.
  if (typeof value === "string") {
    if (!/^-?(?:0|[1-9][0-9]*)$/.test(value)) throw new Error("Database bigint values must decode to safe integers.");
    const decoded = Number(value);
    if (!Number.isSafeInteger(decoded) || String(decoded) !== value) throw new Error("Database bigint values must decode to safe integers.");
    return decoded;
  }
  if (!Number.isSafeInteger(value)) throw new Error("Database bigint values must decode to safe integers.");
  return value as number;
}

export function decodeIntegerValue(value: unknown): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < -2147483648 || value > 2147483647) {
    throw new Error("Database integer values must decode to signed 32-bit integers.");
  }
  return value;
}

const datePattern = /^\d{4}-\d{2}-\d{2}$/;

export function encodeDateValue(value: string | null): unknown {
  if (value === null) return null;
  if (typeof value !== "string" || !datePattern.test(value) || value.startsWith("0000")) throw new Error("Date values must use YYYY-MM-DD.");
  const parsed = new Date(value + "T00:00:00.000Z");
  if (Number.isNaN(parsed.getTime()) || parsed.toISOString().slice(0,10) !== value) throw new Error("Date value is invalid.");
  return value;
}

export function decodeDateValue(value: unknown): string {
  if (typeof value !== "string") {
    throw new Error("Database date values must decode to YYYY-MM-DD.");
  }
  encodeDateValue(value);
  return value;
}

export function encodeTimestampValue(value: string | null): unknown {
  if (value === null) return null;
  return normalizeTimestamp(value);
}

export function decodeTimestampValue(value: unknown): string {
  if (typeof value !== "string") throw new Error("Database timestamp must preserve its text precision.");
  return normalizeTimestamp(value);
}

function normalizeTimestamp(value: string): string {
  if (typeof value !== "string") throw new Error("Timestamp must be a string.");
  const normalized = value.replace(" ","T").replace(/([+-]\d{2})$/, "$1:00");
  const parts = /^(\d{4}-\d{2}-\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,6}))?(Z|[+-]\d{2}:\d{2})$/.exec(normalized);
  if (!parts || Number(parts[2])>23 || Number(parts[3])>59 || Number(parts[4])>59) throw new Error("Timestamp must include a valid time and timezone.");
  encodeDateValue(parts[1]!);
  const parsed = new Date(normalized);
  if (Number.isNaN(parsed.getTime())) throw new Error("Timestamp is invalid.");
  const iso = parsed.toISOString();
  if (!/^\d{4}-/.test(iso) || iso.startsWith("0000")) throw new Error("Timestamp is outside the supported calendar range.");
  return iso.replace(/\.\d{3}Z$/, "."+(parts[5] ?? "").padEnd(3,"0")+"Z");
}

export function encodeValue(kind: string, nullable: boolean, value: unknown): unknown {
  if (value === null) {
    if (!nullable) throw new Error("A non-null column cannot accept null.");
    return null;
  }
  switch (kind) {
    case "string":
      if (typeof value !== "string" || value.includes("\0")) throw new Error("A text column requires a string without NUL.");
      return value;
    case "id":
      if (typeof value !== "string" || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value)) throw new Error("An ID column requires a UUID.");
      return value.toLowerCase();
    case "integer":
      if (typeof value !== "number") throw new Error("An integer column requires a number.");
      return encodeIntegerValue(value);
    case "bigint":
      if (typeof value !== "number") throw new Error("A bigint column requires a number.");
      return encodeBigIntValue(value);
    case "date":
      if (typeof value !== "string") throw new Error("A date column requires a string.");
      return encodeDateValue(value);
    case "timestamp":
      if (typeof value !== "string") throw new Error("A timestamp column requires a string.");
      return encodeTimestampValue(value);
    default: throw new Error("Unsupported scalar kind.");
  }
}

/** Decodes database values without changing date or timestamp precision. */
export function decodeValue(kind: string, nullable: boolean, value: unknown): unknown {
  if (kind === "bigint") {
    if (value === null) {
      if (!nullable) throw new Error("A non-null column cannot accept null.");
      return null;
    }
    return decodeBigIntValue(value);
  }
  return encodeValue(kind, nullable, value);
}
