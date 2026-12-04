import { AsyncLocalStorage } from "node:async_hooks";
import type { AuthMail, AuthMailer } from "../core/types.js";

export interface AuthMailIssuance {
  readonly id: string;
  readonly expiresAt: string;
  readonly signupAttemptId?: string;
  isCurrent(signal: AbortSignal): Promise<boolean>;
}

const delivery = new AsyncLocalStorage<{mail: AuthMail; issuance?: AuthMailIssuance}>();

function snapshot({to, kind, subject, text, html}: AuthMail): AuthMail {
  return {to, kind, subject, text, html};
}

export function authMailerWithIssuance(
  send: (mail: AuthMail, issuance: AuthMailIssuance | undefined) => Promise<void>,
  signupContinuation?: (attemptId: string) => Pick<AuthMail, "text" | "html">,
): AuthMailer {
  return {send(candidate) {
    const mail = snapshot(candidate);
    const current = delivery.getStore();
    if (!current?.issuance || current.mail.to !== mail.to || current.mail.kind !== mail.kind || current.mail.subject !== mail.subject) {
      return send(mail, undefined);
    }
    const {text, html} = current.mail;
    const {issuance} = current;
    if (mail.text === text && mail.html === html) return send(mail, issuance);
    // The legacy wrapper may only append the continuation for this signup attempt.
    const suffix = issuance.signupAttemptId ? signupContinuation?.(issuance.signupAttemptId) : undefined;
    const matches = suffix && mail.text === text + suffix.text && mail.html === html + suffix.html;
    return send(mail, matches ? issuance : undefined);
  }};
}

export function deliverAuthMail(mailer: AuthMailer, mail: AuthMail, issuance?: AuthMailIssuance): Promise<void> {
  return delivery.run({mail: snapshot(mail), issuance}, () => mailer.send(mail));
}
