import type { SessionPolicy } from "./rules.js";
import type { Store } from "./store.js";

export interface Tokens {
  readonly accessToken: string;
  readonly refreshToken: string;
  readonly expiresAt: string;
  readonly refreshExpiresAt: string;
  readonly userId: string;
  readonly sessionId: string;
  readonly emailVerified: boolean;
}

export type SessionTransport = "native" | "browser";

export interface BrowserSession {
  readonly credential: string;
  readonly cookieMaxAge: number;
  readonly id: string;
  readonly email: string;
  readonly sessionId: string;
  readonly expiresAt: string;
  readonly emailVerified: boolean;
}

export interface DeviceAuthorization {
  readonly deviceCode: string;
  readonly userCode: string;
  readonly verificationUri: string;
  readonly expiresAt: string;
}

export interface DeviceDetails {
  readonly deviceName: string | null;
  readonly createdAt: string;
  readonly expiresAt: string;
  readonly userId: string | null;
  readonly approvalToken: string | null;
}

export interface DeviceApproval {
  readonly status: "approved" | "denied";
  readonly expiresAt: string;
}

export interface IdentityProvider {
  readonly id: string;
  verify(credential: unknown): Promise<{
    readonly subject: string;
    readonly verifiedEmail: string;
    /** Authentication time asserted by the verified identity, in UTC as returned by Date.toISOString(). */
    readonly authenticatedAt?: string | null;
  }>;
}

export interface AuthUser {
  readonly id: string;
  readonly email: string;
  readonly createdAt: string;
}

export interface AuthActor {
  readonly id: string;
  readonly user: { readonly id: string; readonly email: string };
}

export interface SignupRateLimitOptions {
  readonly signal?: "email" | "global" | "off";
  readonly max?: number;
  readonly windowSeconds?: number;
}

export interface AbuseLimitOptions {
  readonly mailWindowSeconds?: number;
  readonly mailAddressMax?: number;
  readonly mailIpMax?: number;
  readonly pendingSignupMax?: number;
  readonly defaultMax?: number;
  readonly defaultWindowSeconds?: number;
}

export interface AuthOptions {
  readonly signup?: "open" | "invite-only";
  readonly oauth?: Record<string, unknown>;
  readonly oauthPasswordEnabled?: boolean;
  readonly signupRateLimit?: SignupRateLimitOptions;
  readonly abuseLimits?: AbuseLimitOptions;
  readonly lookupEnv?: (name: string) => string | undefined;
  readonly projectId?: string;
  readonly session?: SessionPolicy;
  readonly passwordMinLength?: number;
  readonly email?: { readonly verification: "required" | "off" };
  readonly mailer?: AuthMailer;
  /**
   * Sends a registered template with its declared values. Returns a retry delay in milliseconds when throttled.
   * Requires a background context to check committed issuance before delivery.
   */
  readonly sendMailTemplate?: (input: AuthMailTemplateInput) => Promise<void | number>;
  readonly emailLinkBase?: string;
  readonly deviceVerificationBase?: string;
  readonly projectName?: string;
}

export type ActionTokenKind = "email_verification" | "password_reset";
export type AuthMailKind = ActionTokenKind | "account_exists";

export interface AuthMail {
  readonly to: string;
  readonly kind: AuthMailKind;
  readonly subject: string;
  readonly text: string;
  readonly html: string;
}

export interface AuthMailer {
  send(message: AuthMail): Promise<void>;
}

export type AuthMailTemplateInput = {readonly to: string} & (
  | {readonly template: "email_verification"; readonly variables: {readonly code: string}}
  | {readonly template: "password_reset"; readonly variables: {readonly token: string}}
  | {readonly template: "account_exists"; readonly variables: Record<string, never>}
);

export type PendingAuthMail = {
  readonly to: string;
  readonly kind: AuthMailKind;
  readonly token: string;
  readonly signup?: boolean;
  readonly issuance?: {
    readonly id: string;
    readonly expiresAt: string;
    readonly signupAttemptId?: string;
    isCurrent(db: Store, now: number): Promise<boolean>;
  };
};

export interface Accepted { readonly accepted: true; }

export interface SignupAttempt extends Accepted { readonly attempt: string; }

export type SignupHookResult = void | {readonly reject: string};

export interface InviteSummary {
  readonly id: string;
  readonly email: string;
  readonly status: "issued" | "redeemed" | "revoked" | "expired";
  readonly createdAt: string;
  readonly expiresAt: string;
}
