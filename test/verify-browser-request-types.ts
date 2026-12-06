import { browserRequest, type BrowserRequest } from "@chickinfry/chickinfry/auth";

export const request: BrowserRequest = { cookieName: "session", credential: "" };

export function hasCredential(request: Request, projectId: string, origins: ReadonlySet<string>): boolean | undefined {
  const browser = browserRequest(request, projectId, origins);
  return browser === undefined ? undefined : browser.hasCredential satisfies boolean;
}
