# @chickinfry/chickinfry

Shared TypeScript runtime for Chickinfry generated clients and servers.
Generated code provides your application's typed services, models, and
repositories; this package provides their transport, authentication, and ORM
runtime.

## Install

```sh
npm install @chickinfry/chickinfry
```

This package uses ECMAScript modules (ESM).

## Usage

Generated clients use the HTTP transport to call your application's declared
operations. You can also call an operation directly:

```js
import { HttpTransport } from "@chickinfry/chickinfry";

const transport = new HttpTransport("https://api.example.com");
const result = await transport.invoke("catalog.list", {});
console.log(result);
```

Replace the endpoint and operation with those from your application. Endpoints
must be HTTPS origins, or HTTP origins with an explicit loopback IP address for
local development. An endpoint may end with the reserved `/api` path, such as
`https://app.example.com/api`, to reach the server through a web app's own
origin; no other path is accepted. Authenticated operations use
`transport.withBearer(accessToken).invoke(...)`.

`HttpTransport` implements `Transport`. Its optional timeout is in milliseconds:
`new HttpTransport(origin, token, {timeout: 30000})`, or `{token, persist, timeout}`
in its existing options object. `BrowserHttpTransport(origin, {timeout: 30000})`
uses browser cookies with no refresh or bearer token. Both default to
`defaultRequestTimeoutMillis` (30 seconds);
use a positive integer no greater than 2147483647.

`MemoryStore(credentials)` implements `SessionStore` for in-memory sessions and
can be passed to `transport.withSession(store)`. Missing sessions throw
`ClientError` with `code: "unauthenticated"` before sending protected calls.
Local failures use `ClientError.code`; `status` is present only when an HTTP
response was received, and `outcomeUnknown` identifies failures whose server
result cannot be determined. Timeouts use `deadline_exceeded` and cancellations
use `canceled`, without synthetic HTTP status codes. Valid server errors remain
`OperationError` with their original code and status. No old transport aliases
are exported.

## Entry points

- `@chickinfry/chickinfry`: HTTP transport, operation errors, session
  refresh, and the type-safe ORM core.
- `@chickinfry/chickinfry/auth`: authentication runtime for generated servers.
- `@chickinfry/chickinfry/auth/runtime`: host transaction adapter for generated servers.
- `@chickinfry/chickinfry/logging`: server console redaction with a secret snapshot.

Server hosts supply a `DatabasePort` to ORM and authentication code.

The logging entry point guards the server's global console when imported. Run
server work inside `runWithLogRedaction({values, databaseURL}, work)`; asynchronous
descendants retain that snapshot. Logs outside a snapshot are discarded and
counted. Console arguments become one safe string; format placeholders remain
literal, getters and custom inspectors are not called, and logging failures do
not change the work result. The root client entry point does not change console.
Direct output streams and exception records collected by the execution host are
separate paths and are not covered by console redaction. Console message
arguments are masked, but metadata that the execution host attaches to console
records, such as function names in call stacks, is a separate path and is not
masked. Matching is per record: secret fragments split across separate log
calls are not recombined, so reassembling them across records is not protected.
Only exact bound values and database URL/password percent escapes are matched,
not arbitrary encodings or credentials issued during a request.

## License

Apache-2.0. See [LICENSE](./LICENSE).

Browser clients use the generated `createBrowserClient(origin)` when `auth.browser_session` is enabled. The cookie-only transport sends `X-Chik-Browser: 1` with credentials included and never stores tokens or retries operations. Bearer transport omits cookies. Browser sessions use a project-specific HttpOnly, Secure, host-only cookie with SameSite=Strict.

JavaScript 0.5.0 breaks compatibility with the old `auth.browser_*` operation names. Both transports use `auth.signup`, `auth.signin`, `auth.identity`, `auth.session`, and `auth.logout`, with no legacy aliases. Browser session responses contain `id`, `email`, `session_id`, `expires_at`, and `email_verified` (or the logout status), never tokens. Native `auth.session` returns the same session fields, with expiry limited by the stored credential and current session policy. A project authentication cookie or browser marker combined with `Authorization` is rejected before authentication; unrelated cookies do not affect bearer requests. Upgrade the generator and runtime together.

Platform authentication is enabled by a nonempty `auth.methods` or `browser_session: true`. A database alone does not enable it: operations remain anonymous, `/auth.*` is unavailable, and customer handlers receive `Authorization` and `Cookie` unchanged. To use an identity provider, declare `methods: [identity]` in `chik/auth.yml` before registering it in application options; an undeclared provider fails at startup with `declare auth in auth.yml`. Authentication hooks also require an authentication declaration. Enabling authentication requires confirmation when generating, protects operations by default, and removes credential headers from customer requests; mark public operations with `public: true`.

Sessions expire after 30 days without use by default, with no absolute lifetime cap. Native refresh rotation renews this idle deadline; access tokens last 15 minutes and access lookups do not renew it. A successful browser cookie authentication renews the server's idle deadline. Expired or revoked sessions cannot be revived. Refresh reuse revokes the family, and concurrent SDK requests share one refresh and retry each original request once.

With a generator that supports session policies, configure integer seconds in `chik/auth.yml`:

```yaml
auth:
  session:
    idle_timeout_seconds: 2592000
    absolute_lifetime_seconds: 0
```

Idle timeout accepts 3600 through 31536000 seconds. Absolute lifetime accepts the same range, or `0` to disable the cap; it may be shorter than the idle timeout. Invalid values fail rather than being corrected. Current settings apply at the next access, refresh, or cookie validation. Existing users may need to sign in again when a timeout is shortened or an absolute cap is enabled. Apply the additive authentication schema migration before upgrading the runtime. Valid legacy sessions transition on their next normal renewal, preserving family creation as the first-login fallback.

Successful signup, sign-in, identity authentication, and two-step signup verification issue a session cookie; logout revokes the session and deletes it. Required-mode signup returns an accepted response without a cookie. Business responses and session lookups never set or delete cookies, including on 401. Cookie storage lifetime is 400 days when the absolute cap is disabled, or the remaining absolute lifetime otherwise. Server idle expiry still applies while a cookie remains stored. A continuously active browser must sign in again after its cookie expires; browsers may limit storage further. Existing seven-day cookies retain their original storage lifetime until the next sign-in.

Tabs in the same browser profile share cookies, including when several people use that profile in succession. Late authentication responses can replace or delete a newer cookie; a revoked credential remains rejected by the server. Sign out before handing over a shared device.

Local HTTP browser sessions work in Chromium and Firefox; Safari/WebKit does not store this Secure cookie on local HTTP. Use the existing local endpoint without weakening cookie attributes. Remote browser sessions require a same-site HTTPS frontend and API; local browser results do not establish production ingress support.

### Revoking a user's sessions

`Auth.revokeUserSessions(userId, transaction?)` ends every browser and native session of one user, including refresh tokens and unredeemed provider sign-in codes, and cancels device sign-ins the user approved that have not been exchanged. Call it from the application server, for example when suspending an account. No request operation reaches it, so the application decides who may ask. Signing in again afterwards works as before.

```ts
const auth = new Auth(port);

await port.transaction(async transaction => {
  // Revoke first, before this transaction locks or writes your account row.
  await auth.revokeUserSessions(userId, transaction);
  // Your own change, written through the same transaction handle.
  await transaction.query("UPDATE public.accounts SET status = 'suspended' WHERE user_id = $1", [userId]);
});
```

Keep this order. `deviceAuthorizing` and `inviteManaging` run while the user's auth account is locked. If either of them locks your account row, a transaction that writes that row before revoking can deadlock with it. If your change may turn out to be unnecessary, decide that before revoking, so that no session ends for nothing.

With `transaction`, both changes are saved or rolled back together. It must be the handle of an open transaction; a handle outside one is refused before anything is written. Without it the call opens its own transaction. An unknown user is `not_found` (404) and a value that is not a user ID is `invalid_input` (400), so a mistyped ID rolls the caller's change back. Calling it again is safe, and it also applies to a disabled account.

Revocation does not stop a later sign-in. Refuse suspended accounts in your own request checks and in `deviceAuthorizing`. To also end sessions that were started while the account was suspended, call it again in the transaction that lifts the suspension.

Email verification codes and password reset links already sent stay usable, because they are ways to sign in. Sessions that an external identity provider issues and `vendorSession` accepts are not stored here and end at that provider. An established connection ends at its next session check.

### Device persistence

Generated SDKs with device persistence enabled keep sessions and pending signup
attempts across reloads and restarts by default. Upgrade the generator and runtime
together. Standalone `new HttpTransport(origin)` and `new BrowserHttpTransport(origin)` retain their
stateless behavior. Explicit bearer tokens and custom `SessionStore` values are
never copied into the default device store.

The second HTTP argument accepts the existing token string or `TransportOptions`:

```ts
new HttpTransport(origin, token);
new HttpTransport(origin, {token, persist: false});
new HttpTransport(origin, {persist: {dir: "./private-state"}});
new BrowserHttpTransport(origin, {persist: false});
```

Generated browser clients accept the same `persist` option through
`createBrowserClient(origin, options)`. Browser transports reject tokens and
`persist: {dir}`. `persist: false` keeps generated authentication state in memory
only. A standalone Node transport with an explicit directory uses that directory
and isolates its records by API origin. Relative directories are fixed against
the working directory at construction; empty directories are rejected.

Browsers store pending attempts and server-confirmed, noncredential session
metadata in the app origin's localStorage. Passwords, verification codes, access
and refresh tokens, and HttpOnly cookie contents are never stored there. An
omitted verification target resolves only if the current app, origin, and API
project have exactly one live signup attempt. Multiple live attempts require an
explicit target. Attempts are retained for at most 24 hours from the original
request start, with up to three persisted attempts per app and API project.
Verification removes attempts for the same email. Switching users and signing
out clear the previous scope's pending attempts. Browser storage is accessible to scripts on that origin and
can be blocked, evicted, or cleared. Web Locks coordinate device writes when
available; without them, one localStorage write is atomic but the full
read/compare/write sequence is not guaranteed across tabs. Cookie response
ordering remains independent of device storage.

Node uses private files under the user's state directory: XDG state home on
Linux (otherwise `~/.local/state`), Application Support on macOS, and LocalAppData
on Windows. Newly created directories use 0700 and files use 0600 on POSIX;
Windows uses the current user's ACL. These are plaintext files protected by OS
permissions, not encryption. Writes flush a temporary file, replace the JSON
bundle atomically, and flush its directory on POSIX. Windows skips directory
flush; power-loss durability is not confirmed. The built-in `node:sqlite` module
provides only the lock, requires no npm dependency, and is loaded only for Node
file storage. Node 22 emits its `ExperimentalWarning` once on first load.

If the server succeeds but saving fails, authentication succeeds for the current
client in memory; restart persistence is not guaranteed. Authentication is never
repeated to repair a storage failure. A refresh or account switch that cannot
save its required safety marker is not sent. An interrupted refresh or account
switch requires a new sign-in after restart. Logout deletion failures remain
errors. Corrupt data and records written by a newer SDK are preserved and blocked
instead of silently reset. Storage failures use `ClientError` without an HTTP status
and `failed_precondition`, `data_loss`, `resource_exhausted`,
or `unimplemented`.

### Offline reads

Generated GET operations add SDK metadata separately from their business fields.
`metadata.fromCache` identifies a stored result. `metadata.storedAt` is the UTC
timestamp of the device write and is absent on an online-only read. The Node.js
cache requires both a device scope and a verified session. Clients without them
retain their existing online behavior. Browser reads use the online path.

- `offline_cache_miss` means the connection is unavailable and no matching
  stored result exists. A stored empty result is returned normally.
- `offline_unavailable` means an operation declared with `offline: false` could
  not be called offline. Check `outcomeUnknown` before retrying an interrupted write.
- `offline_storage_error` identifies a device failure. Its `reason` distinguishes
  `capacity`, `corrupt`, `permission`, and other unavailable storage (`unavailable`).
  If cache cleanup fails after local logout, the client still attempts server logout.
  A failed server logout is available as the storage error's `cause`.

### Signup rate limit

Pass the normalized `auth.rate_limits.signup` settings as `AuthOptions.signupRateLimit`
when constructing `Auth`. The runtime accepts the following per-field overrides.

| Option | Environment variable | Default |
| --- | --- | --- |
| `signal` | `AUTH_RATE_LIMITS_SIGNUP_SIGNAL` | `email` |
| `max` | `AUTH_RATE_LIMITS_SIGNUP_MAX` | 10 |
| `windowSeconds` | `AUTH_RATE_LIMITS_SIGNUP_WINDOW_SECONDS` | 900 |

`email` limits each normalized email address independently. `global` shares a
signup limit across the authentication database. Map `auth.rate_limits.signup: off`
to `signal: "off"` to disable the signup limit. Environment variables override
individual options. Hosts that expose deployment variables separately from
`process.env` must supply `AuthOptions.lookupEnv`. A failed lookup must throw
so the runtime rejects the configuration. Set the count and window to positive integers (up to
2,147,483,647 attempts and 31,536,000 seconds). Environment integers use decimal
digits without padding. Invalid settings fail before database I/O. A full signup
bucket returns `rate_limited` (429). Existing buckets retain their expiry.

### Abuse limits

Pass `AuthOptions.abuseLimits` to set the remaining limits that protect the authentication
database. Each option may also be set through its environment variable, which wins over the
option. Values are positive integers; invalid settings fail before database I/O.

| Option | Environment variable | Limits |
| --- | --- | --- |
| `mailWindowSeconds` | `AUTH_RATE_LIMITS_MAIL_WINDOW_SECONDS` | window for the two mail limits below |
| `mailAddressMax` | `AUTH_RATE_LIMITS_MAIL_ADDRESS_MAX` | verification mails per address in that window |
| `mailIpMax` | `AUTH_RATE_LIMITS_MAIL_IP_MAX` | verification mails per caller address in that window |
| `pendingSignupMax` | `AUTH_RATE_LIMITS_PENDING_SIGNUP_MAX` | unfinished signups per email address |
| `defaultMax` | `AUTH_RATE_LIMITS_DEFAULT_MAX` | sign-in and identity attempts in the default window |
| `defaultWindowSeconds` | `AUTH_RATE_LIMITS_DEFAULT_WINDOW_SECONDS` | the default window |

### Email verification and password reset

Email behavior is opt-in at the runtime boundary. With no email options, signup still issues a session immediately, duplicate addresses return `account_exists` (409), and no mail is sent. A generator can enable verification explicitly with `email: {verification: "required"}`; the runtime requires either `sendMailTemplate` or an injected `AuthMailer`. The rendered mailer also needs an HTTPS `emailLinkBase` (HTTP loopback is allowed for development). Apply the generated email authentication migration before enabling these options.

```ts
import { Auth, type AuthMailer } from "@chickinfry/chickinfry/auth";

const mailer: AuthMailer = {
  async send(message) {
    await yourMailProvider.send({
      to: message.to,
      subject: message.subject,
      text: message.text,
      html: message.html,
    });
  },
};

const auth = new Auth(databasePort, [], Date.now, {}, {
  email: {verification: "required"},
  mailer,
  emailLinkBase: "https://app.example.com",
  projectName: "Example",
}, runtimeContext);
```

The email link base accepts an absolute HTTPS URL with only `/` and ASCII unreserved characters in its path. Percent encoding, non-ASCII path characters, credentials, queries, and fragments are rejected at startup. HTTP is allowed only for `localhost` and `127.0.0.1`, including an explicit port; IPv6 loopback HTTP is rejected.

With verification required, new and existing signups return `200 {"accepted":true,"attempt":"<opaque id>"}` after a one-second minimum. New addresses receive a six digit verification code; existing accounts receive sign-in and reset-request links. Signup stores a 24-hour attempt, not a user. Each signup keeps its own password and code. At most three active attempts may coexist for one normalized email; further requests return the same response shape without replacing an existing attempt. Attempts expire after 24 hours. The hourly mail budget suppresses mail after three messages per normalized address.

The signup screen retains the returned attempt across reloads, collects the code from the email, and sends `auth.verify_email({attempt,code})`. The attempt is scoped to that signup screen; users do not enter it. Runtime callers use `verifyEmail({attempt}, code)`. Codes contain six digits, expire in ten minutes, and become invalid after five incorrect entries. A new code invalidates the previous code and resets the failed-attempt count. Only email-scoped hashes are stored and comparison uses constant time; codes remain distinct across active attempts for the same email. Invalid, expired, exhausted, and missing codes all return `invalid_code` (400). Successful verification creates the verified user, consumes any invite, runs the creation hook, and issues a session in one transaction; all attempts for that email are deleted. Native responses contain tokens, while browser responses set the session cookie and contain session metadata.

`UserCreationHooks.checkSignup({email})` accepts a normalized email without a database handle and has a five-second deadline. Return `undefined` to continue or `{reject: "message"}` for `signup_rejected` (400). `creating(transaction, user)` runs only at verification in required mode: return `{reject: "message"}` for `user_creation_rejected` (422). Rejection messages must be strings with 1–200 characters after trimming. Exceptions and invalid returns fail with `signup_check_failed` or `user_creation_failed` (500), without the exception message. Creation failures roll back the user, invite consumption, hook writes, and session, retaining the attempt for retry. `committed(user)` runs after commit. Setup adapters must return the result of `userCreating`, rather than discarding it.

`UserCreationHooks.deviceAuthorizing(transaction, user)` decides whether an account may sign a device in, for example while it waits for approval or is suspended. It runs in the transaction that approves a device request and again in the one that issues the device session, with the same handle and five-second budget as `creating`. Return `undefined` to continue or `{reject: "message"}`: approval then fails with `device_authorization_rejected` (403) and the message, and the device poll fails with `access_denied` (400). Exceptions, invalid returns and timeouts fail with `device_authorization_check_failed` (500). Every refusal rolls the transaction back, so the hook's writes are discarded and no session is issued. A rejection at the device poll then ends the request as denied: the poll error does not carry the message, and allowing the account again needs a new device sign-in. If that outcome cannot be stored, the poll fails with `device_authorization_check_failed` (500) instead, `device_refusal_not_stored` is logged, and the approval stays for a later poll to decide. A failure keeps the approval until the code expires, and polls sooner than the interval get `slow_down` without running the hook. The account row stays locked while the hook runs, so changes to it wait for the decision. So do logout and password reset during an approval. Approving and denying require the deciding session to still be valid. Denying a request never runs the hook. It does not revoke sessions that already exist, and it is not asked on refresh or session checks; use `revokeUserSessions` for those, described below.

With verification required, every unverified user receives `email_not_verified` (403) after a correct password, including accounts created before verification was enabled. That request starts or renews the verification code without issuing a session. Incorrect passwords return `invalid_credentials` (401) with the same hash-verification cost and send no mail. Pending signup attempts are not accounts: their sign-in returns the same `invalid_credentials` (401) as an absent account, regardless of the supplied password. Verifying an existing user issues a native or browser session in the same transaction as recording verification. Required mode rejects unverified sessions at issuance, validation, connection revalidation, and refresh, including sessions issued before the upgrade. No switch timestamp or migration-state option is needed. `email_verified` remains present in sign-in and session responses. Verification off keeps immediate signup and existing session behavior.

For existing users, `auth.send_verification_email({email})` can only renew a live, unexhausted code started by a successful password check. It cannot start verification without that check. Pending signup resends use `auth.send_verification_email({attempt})` or runtime `sendVerificationEmail({attempt})`, changing only that attempt's code. The legacy `{email}` input never resends a signup attempt. Resends and password sign-ins that send a new code must be at least 60 seconds apart and share the hourly mail budget; each new code invalidates the previous one. Unverified sign-ins use the same one-second response floor as email requests. Password reset ignores pending signups and retains the existing behavior for users.

Before enabling required verification, check that your users can receive email at their registered addresses. Users whose email address no longer works cannot sign in.

Public operations are `auth.send_verification_email({attempt})` and `auth.verify_email({attempt,code})` for signup attempts, `auth.send_verification_email({email})` and `auth.verify_email({email,code})` for existing users, `auth.request_password_reset({email})`, and `auth.reset_password({token,password})`. Email requests always return the same accepted response, including when no account exists or a mail budget is exhausted. Verification codes expire in ten minutes; password reset links expire in one hour. Reset tokens are stored hashed and can be consumed once. Resetting a password also verifies an unverified email address, revokes every existing native and browser session, cancels device sign-ins that were approved but not exchanged, and requires a fresh sign-in. Missing, expired, or used action tokens all return `invalid_token` (400).

Mail is dispatched after commit. Failures log `auth_mail_failed` and the mail kind without changing the response. Pass the existing runtime context so its `waitUntil` owns asynchronous delivery completion. The injected mailer defines the transport; this package has no platform mail dependency. `developmentAuthMailer()` prints fixed authentication messages, including codes and reset links, to the local development console instead of sending email. These messages contain credentials, so use it only in local development.

A host that delivers registered templates can implement `sendMailTemplate(input: AuthMailTemplateInput)`. The input carries the recipient and declared values for one template: `email_verification` takes `code`, `password_reset` takes `token`, and `account_exists` takes an empty variables object. The host renders the approved template. For a reset link, append the URL-encoded token to `/auth/reset-password#token=` on the app origin. Return a delay in milliseconds to signal retryable throttling. When configuring `sendMailTemplate`, supply an `AuthCleanupContext` with `waitUntil` and `createPort` functions so the runtime can verify that an issued code or token is still current before sending. Auth initialization throws if either function is missing.

The runtime shares a three-message hourly budget per normalized address across verification, reset, and existing-account notices, plus 30 messages per caller IP per hour. The host passes the trusted connection IP as the final `invokeAuth` argument; use the connection IP supplied by trusted ingress, never a client-controlled `X-Forwarded-For` header. The router reads no IP header. Without a host IP, requests share a fixed local budget.
