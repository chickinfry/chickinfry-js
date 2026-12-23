import type { DatabasePort } from "./store.js";

const transactionStateColumn = `pg_catalog.json_build_array(
    pg_catalog.pg_backend_pid()::pg_catalog.text,
    pg_catalog.extract('epoch', pg_catalog.transaction_timestamp())::pg_catalog.text,
    pg_catalog.current_setting('transaction_read_only'), pg_catalog.current_setting('transaction_isolation'),
    pg_catalog.current_setting('transaction_deferrable'))::pg_catalog.text as transaction_state`;
export const transactionStateSql = "select " + transactionStateColumn;
/** Reads the transaction state and the time limits of the open transaction in one statement. */
export const transactionOpeningSql = transactionStateSql
  + ", pg_catalog.current_setting('lock_timeout') as lock_timeout, pg_catalog.current_setting('statement_timeout') as statement_timeout";

/** Reads the identity and settings of the transaction a port holds open. */
export function transactionState(row: unknown): string {
  const state = (row as Record<string, unknown> | undefined)?.transaction_state;
  if (typeof state !== "string") throw new Error("Could not verify the borrowed transaction state.");
  return state;
}

/** Checks transaction identity and settings; detection cannot undo an already completed commit. */
export async function withTransactionState<T>(port: DatabasePort, work: () => Promise<T>): Promise<T> {
  const before = transactionState((await port.query(transactionStateSql, []))[0]);
  const result = await work();
  if (before !== transactionState((await port.query(transactionStateSql, []))[0])) throw new Error("Transaction state changed during borrowed work.");
  return result;
}

/** Inspect statement starts without mistaking quoted values or comments for transaction commands. */
export function assertHostTransaction(sql: string, parameters: readonly unknown[]): void {
  const denied = () => new Error("Transaction control belongs to the host.");
  if (typeof sql !== "string" || /[\0\ud800-\udfff]/u.test(sql)) throw denied();
  type Token = {kind: "identifier" | "literal" | "parameter" | "symbol"; value: string};
  let tokens: Token[] = [];
  const transactionSetting = (value: unknown) => typeof value === "string" &&
    /^(?:default_)?transaction_(?:isolation|read_only|deferrable)$/i.test(value);
  const check = () => {
    const name = (index: number) => tokens[index]?.kind === "identifier" ? tokens[index]!.value.toLowerCase() : "";
    if (/^(?:begin|start|commit|end|rollback|abort|savepoint|release|prepare)$/.test(name(0))) throw denied();
    if (name(0) === "set") {
      const target = name(["local", "session"].includes(name(1)) ? 2 : 1);
      if (["transaction", "characteristics"].includes(target) || transactionSetting(target)) throw denied();
    }
    if (name(0) === "reset" && (name(1) === "all" || transactionSetting(name(1)))) throw denied();
    for (let i = 0; i < tokens.length; i++) {
      if (name(i) !== "set_config" || tokens[i + 1]?.value !== "(") continue;
      const argument = tokens[i + 2];
      if (tokens[i + 3]?.value !== "," || !argument || !["literal", "parameter"].includes(argument.kind)) throw denied();
      const setting = argument.kind === "parameter" ? parameters[Number(argument.value) - 1] : argument.value;
      if (typeof setting !== "string" || transactionSetting(setting)) throw denied();
    }
    tokens = [];
  };
  for (let i = 0; i < sql.length;) {
    const rest = sql.slice(i);
    if (/^[ \t\n\r\f\v]/.test(rest)) { i++; continue; }
    if (rest.startsWith("--")) {
      const end = rest.search(/[\r\n]/);
      if (end < 0) break;
      i += end;
      continue;
    }
    if (rest.startsWith("/*")) {
      let depth = 1;
      i += 2;
      while (i < sql.length && depth) {
        if (sql.startsWith("/*", i)) { depth++; i += 2; }
        else if (sql.startsWith("*/", i)) { depth--; i += 2; }
        else i++;
      }
      if (depth) throw denied();
      continue;
    }
    if (rest[0] === ";") { check(); i++; continue; }
    // Escaped Unicode names need a decoder before they can safely name a setting or function.
    if (/^u&['"]/i.test(rest)) throw denied();
    const quote = rest[0];
    if (quote === "'" || quote === '"') {
      const begin = i + 1;
      let closed = false;
      for (i++; i < sql.length; i++) {
        // Parameters avoid string escaping and differences in standard_conforming_strings.
        if (quote === "'" && sql[i] === "\\") throw denied();
        if (sql[i] !== quote) continue;
        if (sql[i + 1] === quote) { i++; continue; }
        i++; closed = true; break;
      }
      if (!closed) throw denied();
      tokens.push({kind: quote === "'" ? "literal" : "identifier",
        value: sql.slice(begin, i - 1).replaceAll(quote + quote, quote)});
    } else {
      const identifier = /^[a-z_\u0080-\uffff][a-z_0-9$\u0080-\uffff]*/i.exec(rest)?.[0];
      if (identifier) { tokens.push({kind: "identifier", value: identifier}); i += identifier.length; continue; }
      // PostgreSQL tags use identifier characters, including non-ASCII bytes, except dollar signs.
      const delimiter = /^\$(?:[a-z_\u0080-\uffff][a-z_0-9\u0080-\uffff]*)?\$/i.exec(rest)?.[0];
      if (delimiter) {
        const end = sql.indexOf(delimiter, i + delimiter.length);
        if (end < 0) throw denied();
        tokens.push({kind: "literal", value: sql.slice(i + delimiter.length, end)});
        i = end + delimiter.length;
      } else if (rest[0] === "$") {
        const parameter = /^\$([0-9]+)(?![a-z_0-9$\u0080-\uffff])/i.exec(rest);
        if (!parameter) throw denied();
        tokens.push({kind: "parameter", value: parameter[1]!});
        i += parameter[0].length;
      } else { tokens.push({kind: "symbol", value: sql[i]!}); i++; }
    }
  }
  check();
}
