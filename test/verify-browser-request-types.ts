import type { Repository } from "@chickinfry/chickinfry";
import { updateManyIf } from "../dist/orm.js";
import { browserRequest, type BrowserRequest } from "@chickinfry/chickinfry/auth";

export const request: BrowserRequest = { cookieName: "session", credential: "" };

export function hasCredential(request: Request, projectId: string, origins: ReadonlySet<string>): boolean | undefined {
  const browser = browserRequest(request, projectId, origins);
  return browser === undefined ? undefined : browser.hasCredential satisfies boolean;
}

export function markReady(rows: Repository<{id: string; ready: boolean}>): Promise<number> {
  return updateManyIf(rows, columns => columns.ready.eq(false), {ready: true});
}
