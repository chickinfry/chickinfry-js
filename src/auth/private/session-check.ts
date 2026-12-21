import { appAuthRefreshTokensTable, appAuthSessionsTable, appAuthUsersTable, type DatabasePort } from "./database.js";
import type { AppAuthRefreshTokensRow, AppAuthSessionsRow, BrowserRenewal, SessionFacts, SessionKey, SessionUser } from "../core/store.js";

// The generated repositories read one table per statement. A session check joins three, so it owns its SQL.
interface Projection<Row> {
  readonly sql: string;
  decode(row: Record<string, unknown>): Row | undefined;
}

interface ProjectedColumn {
  readonly databaseName: string;
  decodeDatabaseValue(value: unknown): unknown;
}

function projection<Row>(alias: string, columns: Readonly<Record<string, ProjectedColumn>>, keys: readonly (keyof Row & string)[], required: keyof Row & string): Projection<Row> {
  const selected = keys.map(key => ({key, column: columns[key]!, name: `${alias}_${columns[key]!.databaseName}`}));
  const present = `${alias}_${columns[required]!.databaseName}`;
  return {
    sql: selected.map(({column, name}) => `${alias}.${column.databaseName} as ${name}`).join(", "),
    decode(row) {
      // The required column is never null, so null means the outer join found no row.
      if (row[present] === null) return undefined;
      return Object.fromEntries(selected.map(({key, column, name}) => {
        if (!Object.hasOwn(row, name)) throw new Error(`Database result column is missing: ${name}`);
        return [key, column.decodeDatabaseValue(row[name])];
      })) as Row;
    },
  };
}

const sessions = projection<AppAuthSessionsRow>("s", appAuthSessionsTable.columns, ["authenticatedAt", "createdAt", "expiresAt", "firstLoginAt",
  "id", "lastRenewedAt", "revokedAt", "tokenHash", "transport", "userId", "userSessionVersion"], "id");
const users = projection<SessionUser>("u", appAuthUsersTable.columns, ["disabledAt", "email", "emailVerifiedAt", "id", "sessionVersion"], "id");
const refreshTokens = projection<Pick<AppAuthRefreshTokensRow, "createdAt" | "expiresAt">>("r", appAuthRefreshTokensTable.columns, ["createdAt", "expiresAt"], "createdAt");

function keyCondition(key: SessionKey, parameters: unknown[]): string {
  if ("tokenHash" in key) return `s.token_hash = $${parameters.push(key.tokenHash)}`;
  return `s.id = $${parameters.push(key.id)} and s.user_id = $${parameters.push(key.userId)}`;
}

export async function readSessionFacts(port: DatabasePort, key: SessionKey): Promise<SessionFacts | undefined> {
  const parameters: unknown[] = [];
  const [row] = await port.query(`select ${sessions.sql}, ${refreshTokens.sql}, ${users.sql} from public.app_auth_sessions s ` +
    "left join public.app_auth_users u on u.id = s.user_id " +
    "left join public.app_auth_refresh_tokens r on r.id = (select latest.id from public.app_auth_refresh_tokens latest " +
    "where latest.session_id = s.id and latest.consumed_at is null order by latest.created_at desc, latest.id desc limit 1) " +
    `where ${keyCondition(key, parameters)} limit 1`, parameters);
  const session = row && sessions.decode(row);
  return session && {session, refresh: refreshTokens.decode(row), user: users.decode(row)};
}

/**
 * Every condition sits in the UPDATE itself: PostgreSQL rechecks it against the current session row after
 * waiting for a concurrent revocation, so a revoked session is never extended. The wait counts toward every
 * deadline, so a session that expires meanwhile is not extended either.
 */
export async function renewBrowserSession(port: DatabasePort, key: SessionKey, renewal: BrowserRenewal): Promise<{session: AppAuthSessionsRow; user: SessionUser} | undefined> {
  const parameters: unknown[] = [];
  const bind = (value: unknown) => `$${parameters.push(value)}`;
  const now = `${bind(renewal.now)}::timestamptz`;
  const waited = "(pg_catalog.clock_timestamp() - pg_catalog.statement_timestamp())";
  const firstLogin = "coalesce(s.first_login_at, s.created_at)";
  const absolute = renewal.absoluteLifetimeSeconds === 0 ? undefined
    : `${firstLogin} + ${bind(renewal.absoluteLifetimeSeconds)}::integer * interval '1 second'`;
  const expiry = `${bind(renewal.expiresAt)}::timestamptz`;
  const [row] = await port.query(`update public.app_auth_sessions s set expires_at = ${absolute ? `least(${expiry}, ${absolute})` : expiry}, ` +
    `first_login_at = ${firstLogin}, last_renewed_at = ${now} from public.app_auth_users u ` +
    `where ${keyCondition(key, parameters)} and s.transport = 'browser' and s.revoked_at is null and s.expires_at > ${now} + ${waited} ` +
    `and coalesce(s.last_renewed_at, s.created_at) > ${bind(renewal.idleCutoff)}::timestamptz + ${waited} ` +
    (absolute ? `and ${absolute} > ${now} + ${waited} ` : "") +
    "and u.id = s.user_id and u.disabled_at is null and u.session_version = s.user_session_version " +
    (renewal.requireVerifiedEmail ? "and u.email_verified_at is not null " : "") +
    `returning ${sessions.sql}, ${users.sql}`, parameters);
  const session = row && sessions.decode(row), user = row && users.decode(row);
  return session && user && {session, user};
}
