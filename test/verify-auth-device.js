import assert from "node:assert/strict";
import test from "node:test";
import { randomUUID } from "node:crypto";
import { Auth, AuthError } from "../dist/auth/runtime.js";
import { Flows } from "../dist/auth/core/flows.js";
import { deviceApprovalToken, hashToken, randomToken, verifyDeviceApprovalToken } from "../dist/auth/core/crypto.js";
import { invokeAuth } from "../dist/auth/router.js";

const url = process.env.CHIK_TEST_DATABASE_URL;
const rejected = (work, code, status) => assert.rejects(work,
  error => error instanceof AuthError && error.code === code && error.status === status);
const password = "correct horse battery staple";
// Rate limits are durable rows, so every call uses its own caller identity. A shared address
// would arrive with part of its ten-attempt budget already spent.
const callerId = () => "2001:db8:" + randomUUID().replaceAll("-", "").slice(0, 24).match(/.{4}/g).join(":");
const validTokenShape = /^[A-Za-z0-9_-]{43}$/;
const dummyApprovalToken = "A".repeat(43);

function memoryDeviceStore() {
  const requests = new Map();
  const rateLimits = new Map();
  const users = new Map();
  const sessions = new Map();
  const refreshes = new Map();
  const rateKey = ({action, keyHash}) => `${action}:${keyHash}`;
  return {
    requests,
    users,
    sessions,
    addUser(id, email) {
      const user = {id, email, createdAt: new Date(0).toISOString(), disabledAt: null, emailVerifiedAt: null, passwordHash: null, sessionVersion: 1};
      users.set(id, user);
      return user;
    },
    addSession(id, userId, authenticatedAt) {
      const session = {id, userId, tokenHash: randomUUID(), userSessionVersion: 1, transport: "browser",
        authenticatedAt, createdAt: authenticatedAt, firstLoginAt: authenticatedAt, lastRenewedAt: authenticatedAt,
        expiresAt: new Date(Date.parse(authenticatedAt) + 3600_000).toISOString(), revokedAt: null};
      sessions.set(id, session);
      return session;
    },
    async rateLimit(key) { return rateLimits.get(rateKey(key)); },
    async tryCreateRateLimit(values) {
      const k = rateKey(values);
      if (rateLimits.has(k)) return false;
      rateLimits.set(k, {...values});
      return true;
    },
    async updateRateLimit(row, values, maximum) {
      const k = rateKey(row);
      const current = rateLimits.get(k);
      if (!current || current.expiresAt !== row.expiresAt) return undefined;
      if (values.expiresAt === row.expiresAt && current.attemptCount >= maximum) return undefined;
      const next = {action: row.action, keyHash: row.keyHash, attemptCount: values.attemptCount, expiresAt: values.expiresAt};
      rateLimits.set(k, next);
      return next;
    },
    async createDeviceRequest(values) {
      const row = {id: randomUUID(), approvedAt: null, authenticatedAt: null, consumedAt: null, lastPolledAt: null, ...values};
      requests.set(row.id, row);
      return row;
    },
    async deviceRequestByCodeHash(hash) {
      return [...requests.values()].find(row => row.deviceCodeHash === hash);
    },
    async deviceRequestByUserCodeHash(hash) {
      return [...requests.values()].find(row => row.userCodeHash === hash);
    },
    async updatePendingDeviceRequest(id, at, values) {
      const row = requests.get(id);
      if (!row || row.status !== "pending" || Date.parse(row.expiresAt) <= Date.parse(at)) return undefined;
      const next = {...row, ...values};
      requests.set(id, next);
      return next;
    },
    async updateApprovedDeviceRequest(id, at, values) {
      const row = requests.get(id);
      if (!row || row.status !== "approved" || row.consumedAt !== null || Date.parse(row.expiresAt) <= Date.parse(at)) return undefined;
      const next = {...row, ...values};
      requests.set(id, next);
      return next;
    },
    async session(id) { return sessions.get(id); },
    async lockSession(id) {
      const row = sessions.get(id);
      return row && row.revokedAt === null ? row : undefined;
    },
    async updateSession(id, values) {
      const next = {...sessions.get(id), ...values};
      sessions.set(id, next);
      return next;
    },
    async user(id) { return users.get(id); },
    async lockUser(id, version) {
      const user = users.get(id);
      return user && user.disabledAt === null && user.sessionVersion === version ? user : undefined;
    },
    async claimDeviceExchange(id, at, before) {
      const row = requests.get(id);
      if (!row || row.status !== "approved" || row.consumedAt !== null || Date.parse(row.expiresAt) <= Date.parse(at) ||
          row.lastPolledAt !== null && Date.parse(row.lastPolledAt) > Date.parse(before)) return undefined;
      const next = {...row, lastPolledAt: at};
      requests.set(id, next);
      return next;
    },
    async createSession(values) {
      const row = {id: randomUUID(), revokedAt: null, ...values};
      sessions.set(row.id, row);
      return row;
    },
    async createRefresh(values) {
      const row = {id: randomUUID(), consumedAt: null, ...values};
      refreshes.set(row.id, row);
      return row;
    },
    async raiseSessionVersion(id, passwordHash) {
      const user = users.get(id);
      if (!user || user.disabledAt !== null) return false;
      users.set(id, {...user, sessionVersion: user.sessionVersion + 1, ...(passwordHash === undefined ? {} : {passwordHash})});
      return true;
    },
    async denyApprovedDevices(id) {
      for (const [key, row] of requests) if (row.userId === id && row.status === "approved") requests.set(key, {...row, status: "denied"});
    },
  };
}

async function deny(flows, store, user, code, approvalToken, callerIp) {
  const candidate = await flows.prepareDeviceDecision(user, code, approvalToken, callerIp);
  return flows.commitDeviceDenial(store, user, candidate, approvalToken);
}

function createMemoryFlows(store, clock) {
  return new Flows(
    store,
    [],
    clock,
    {deviceVerificationBase: "https://app.example.test"},
    {signal: "email", max: 10, windowSeconds: 900},
    {mailWindowSeconds: 900, mailAddressMax: 5, mailIpMax: 20, pendingSignupMax: 3, defaultMax: 10, defaultWindowSeconds: 600},
  );
}

test("sans-IO flows bind device describe to decide and fail closed on subject mismatch or replay", async () => {
  let now = Date.parse("2026-12-20T00:00:00.000Z");
  const store = memoryDeviceStore();
  const flows = createMemoryFlows(store, () => now);
  const alice = store.addUser(randomUUID(), "alice@example.test");
  const bob = store.addUser(randomUUID(), "bob@example.test");
  const aliceSession = store.addSession(randomUUID(), alice.id, new Date(now).toISOString());
  const bobSession = store.addSession(randomUUID(), bob.id, new Date(now).toISOString());

  const first = await flows.startDevice({deviceName: "cli-a"}, "198.51.100.1");
  const second = await flows.startDevice({deviceName: "cli-b"}, "198.51.100.2");

  // Anonymous describe (with callerIp) yields no subject binding.
  const anonymous = await flows.describeDevice(first.userCode, "198.51.100.1");
  assert.equal(anonymous.userId, null);
  assert.equal(anonymous.approvalToken, null);

  // Signed-in describe returns a 43-char base64url subject binding token.
  const aliceDescribed = await flows.describeDevice(first.userCode, undefined, alice.id);
  assert.equal(aliceDescribed.userId, alice.id);
  assert.match(aliceDescribed.approvalToken, validTokenShape);

  // Account switch between describe and approve/deny fails closed without mutating the request.
  await rejected(flows.prepareDeviceApproval({id: bob.id}, first.userCode, aliceDescribed.approvalToken), "device_account_mismatch", 409);
  await rejected(deny(flows, store, {id: bob.id, sessionId: bobSession.id}, first.userCode, aliceDescribed.approvalToken), "device_account_mismatch", 409);
  await rejected(flows.pollDevice(first.deviceCode), "authorization_pending", 400);

  // Missing or malformed approval tokens fail closed before touching the request or rate limit.
  for (let i = 0; i < 12; i++) {
    await rejected(flows.prepareDeviceApproval({id: alice.id}, first.userCode, ""), "invalid_input", 400);
    await rejected(flows.prepareDeviceApproval({id: alice.id}, first.userCode, undefined), "invalid_input", 400);
    await rejected(deny(flows, store, {id: alice.id, sessionId: aliceSession.id}, first.userCode, "not-a-valid-token"), "invalid_input", 400);
  }

  // Forged 43-char token and cross-request replay for the same user both fail closed.
  await rejected(flows.prepareDeviceApproval({id: alice.id}, first.userCode, randomToken()), "device_account_mismatch", 409);
  await rejected(flows.prepareDeviceApproval({id: alice.id}, second.userCode, aliceDescribed.approvalToken), "device_account_mismatch", 409);
  await rejected(deny(flows, store, {id: alice.id, sessionId: aliceSession.id}, second.userCode, aliceDescribed.approvalToken), "device_account_mismatch", 409);

  // Direct commit with a mismatched locked session user fails closed inside the commit path.
  const candidate = await flows.prepareDeviceApproval({id: alice.id}, first.userCode, aliceDescribed.approvalToken);
  assert.equal(verifyDeviceApprovalToken(candidate.deviceCodeHash, candidate.id, alice.id, aliceDescribed.approvalToken), true);
  assert.equal(verifyDeviceApprovalToken(candidate.deviceCodeHash, candidate.id, bob.id, aliceDescribed.approvalToken), false);
  await rejected(
    flows.commitDeviceApproval(store, {id: alice.id, sessionId: bobSession.id, authenticatedAt: bobSession.authenticatedAt}, candidate, aliceDescribed.approvalToken),
    "device_account_mismatch",
    409,
  );
  now += 5_000;
  await rejected(flows.pollDevice(first.deviceCode), "authorization_pending", 400);

  // Matching subject succeeds for approve and issues a CLI session for Alice.
  const approved = await flows.commitDeviceApproval(store, {id: alice.id, sessionId: aliceSession.id, authenticatedAt: aliceSession.authenticatedAt}, candidate, aliceDescribed.approvalToken);
  assert.equal(approved.status, "approved");
  now += 5_000;
  const polled = await flows.pollDevice(first.deviceCode);
  const exchanged = await flows.commitDeviceExchange(store, polled.candidate);
  assert.equal(exchanged.userId, alice.id);

  // Matching subject succeeds for deny on the second request.
  const secondDescribed = await flows.describeDevice(second.userCode, undefined, bob.id);
  assert.equal(secondDescribed.userId, bob.id);
  const denied = await deny(flows, store, {id: bob.id, sessionId: bobSession.id}, second.userCode, secondDescribed.approvalToken);
  assert.equal(denied.status, "denied");
  await rejected(flows.pollDevice(second.deviceCode), "access_denied", 400);
});

// Ends every session of an account without a database. It pins what the stored revocation promises for the device
// sign-ins that account approved: none of them issues a session afterwards, on its own or through a stale read.
test("a revoked account's approved device sign-ins stay ended and another account keeps its own", async () => {
  let now = Date.parse("2026-12-20T00:00:00.000Z");
  const store = memoryDeviceStore();
  const flows = createMemoryFlows(store, () => now);
  const alice = store.addUser(randomUUID(), "alice@example.test");
  const bob = store.addUser(randomUUID(), "bob@example.test");
  const aliceSession = store.addSession(randomUUID(), alice.id, new Date(now).toISOString());
  const bobSession = store.addSession(randomUUID(), bob.id, new Date(now).toISOString());
  const approve = async (user, session, name) => {
    const started = await flows.startDevice({deviceName: name}, "198.51.100.8");
    const {approvalToken} = await flows.describeDevice(started.userCode, undefined, user.id);
    const candidate = await flows.prepareDeviceApproval({id: user.id}, started.userCode, approvalToken);
    assert.equal((await flows.commitDeviceApproval(store, {id: user.id, sessionId: session.id}, candidate, approvalToken)).status, "approved");
    return {...started, stale: {...store.requests.get(candidate.id)}};
  };
  const aliceDevice = await approve(alice, aliceSession, "cli-a");
  const bobDevice = await approve(bob, bobSession, "cli-b");

  await rejected(flows.commitSessionRevocation(store, randomUUID()), "not_found", 404);
  await flows.commitSessionRevocation(store, alice.id);
  assert.equal(store.users.get(bob.id).sessionVersion, 1, "another account is not revoked");

  // The approval is cancelled, so the poll learns the outcome and an exchange holding the row as it was
  // before the revocation cannot issue a session.
  await rejected(flows.pollDevice(aliceDevice.deviceCode), "access_denied", 400);
  await rejected(flows.commitDeviceExchange(store, aliceDevice.stale), "access_denied", 400);
  assert.equal(store.sessions.size, 2, "no session was issued");
  now += 5_000;
  await rejected(flows.pollDevice(aliceDevice.deviceCode), "access_denied", 400);

  // The session that approved it has ended, so it can neither approve a new request nor deny the old one.
  const next = await flows.startDevice({deviceName: "cli-c"}, "198.51.100.9");
  const described = await flows.describeDevice(next.userCode, undefined, alice.id);
  const pending = await flows.prepareDeviceApproval({id: alice.id}, next.userCode, described.approvalToken);
  await rejected(flows.commitDeviceApproval(store, {id: alice.id, sessionId: aliceSession.id}, pending, described.approvalToken), "invalid_token", 401);
  await rejected(deny(flows, store, {id: alice.id, sessionId: aliceSession.id}, next.userCode, described.approvalToken), "invalid_token", 401);
  assert.equal(store.requests.get(pending.id).status, "pending");

  // The other account's approval is intact and still issues its session.
  now += 5_000;
  const exchanged = await flows.commitDeviceExchange(store, (await flows.pollDevice(bobDevice.deviceCode)).candidate);
  assert.equal(exchanged.userId, bob.id);
});

test("router threads session credentials on describe and requires approval_token on decide", async () => {
  const now = Date.parse("2026-12-20T00:00:00.000Z");
  const store = memoryDeviceStore();
  const flows = createMemoryFlows(store, () => now);
  const alice = store.addUser(randomUUID(), "alice@example.test");
  const bob = store.addUser(randomUUID(), "bob@example.test");
  const aliceSession = store.addSession(randomUUID(), alice.id, new Date(now).toISOString());
  const bobSession = store.addSession(randomUUID(), bob.id, new Date(now).toISOString());
  const credentials = new Map([
    ["A".repeat(43), {id: alice.id, email: alice.email, sessionId: aliceSession.id, authenticatedAt: aliceSession.authenticatedAt, expiresAt: aliceSession.expiresAt, emailVerified: true}],
    ["B".repeat(43), {id: bob.id, email: bob.email, sessionId: bobSession.id, authenticatedAt: bobSession.authenticatedAt, expiresAt: bobSession.expiresAt, emailVerified: true}],
  ]);
  const fakeAuth = {
    async session(token) {
      const found = credentials.get(token);
      if (!found) throw new AuthError("invalid_token", 401);
      return found;
    },
    async startDeviceAuthorization(input, callerIp) { return flows.startDevice(input, callerIp); },
    async describeDeviceAuthorization(code, callerIp, user) { return flows.describeDevice(code, callerIp, user?.id); },
    async approveDeviceAuthorization(user, code, approvalToken, callerIp) {
      const candidate = await flows.prepareDeviceApproval(user, code, approvalToken, callerIp);
      return flows.commitDeviceApproval(store, user, candidate, approvalToken);
    },
    async denyDeviceAuthorization(user, code, approvalToken, callerIp) {
      return deny(flows, store, user, code, approvalToken, callerIp);
    },
    async pollDeviceAuthorization(deviceCode, callerIp) {
      const {candidate} = await flows.pollDevice(deviceCode, callerIp);
      return flows.commitDeviceExchange(store, candidate);
    },
  };
  const post = (bearerToken) => new Request("https://app.example.test/auth", {
    method: "POST",
    headers: bearerToken ? {authorization: `Bearer ${bearerToken}`} : {},
  });
  const browserFor = (credential) => ({cookieName: "__Host-chik_session_test", credential, headers: new Headers()});

  const started = await invokeAuth(fakeAuth, "auth.start_device_authorization", {device_name: "router-cli"}, post(), undefined, "198.51.100.10");

  // Anonymous describe with callerIp returns null binding fields; invalid credentials with callerIp fail closed.
  const anon = await invokeAuth(fakeAuth, "auth.describe_device_authorization", {user_code: started.user_code}, post(), undefined, "198.51.100.10");
  assert.equal(anon.user_id, null);
  assert.equal(anon.approval_token, null);
  await rejected(invokeAuth(fakeAuth, "auth.describe_device_authorization", {user_code: started.user_code}, post(), browserFor("C".repeat(43)), "198.51.100.10"), "invalid_token", 401);
  await rejected(invokeAuth(fakeAuth, "auth.describe_device_authorization", {user_code: started.user_code}, post("C".repeat(43)), undefined, "198.51.100.10"), "invalid_token", 401);
  // A browser request is identified by its cookie alone, so without one it stays anonymous.
  const signedOut = await invokeAuth(fakeAuth, "auth.describe_device_authorization", {user_code: started.user_code}, post("C".repeat(43)), browserFor(""), "198.51.100.10");
  assert.equal(signedOut.user_id, null);

  // Authenticated describe resolves the session even when callerIp is present.
  const described = await invokeAuth(fakeAuth, "auth.describe_device_authorization", {user_code: started.user_code}, post(), browserFor("A".repeat(43)), "198.51.100.10");
  assert.equal(described.user_id, alice.id);
  assert.match(described.approval_token, validTokenShape);

  // Missing approval_token fails closed with invalid_input (400).
  await rejected(invokeAuth(fakeAuth, "auth.approve_device_authorization", {user_code: started.user_code}, post(), browserFor("A".repeat(43)), "198.51.100.10"), "invalid_input", 400);
  await rejected(invokeAuth(fakeAuth, "auth.deny_device_authorization", {user_code: started.user_code}, post(), browserFor("A".repeat(43)), "198.51.100.10"), "invalid_input", 400);

  // Switching the browser cookie to Bob between describe and approve/deny fails closed with 409.
  await rejected(invokeAuth(fakeAuth, "auth.approve_device_authorization", {user_code: started.user_code, approval_token: described.approval_token}, post(), browserFor("B".repeat(43)), "198.51.100.10"), "device_account_mismatch", 409);
  await rejected(invokeAuth(fakeAuth, "auth.deny_device_authorization", {user_code: started.user_code, approval_token: described.approval_token}, post(), browserFor("B".repeat(43)), "198.51.100.10"), "device_account_mismatch", 409);

  // Alice approving with her matching approval_token succeeds.
  const approved = await invokeAuth(fakeAuth, "auth.approve_device_authorization", {user_code: started.user_code, approval_token: described.approval_token}, post(), browserFor("A".repeat(43)), "198.51.100.10");
  assert.equal(approved.status, "approved");
  const tokens = await invokeAuth(fakeAuth, "auth.poll_device_authorization", {device_code: started.device_code}, post(), undefined, "198.51.100.10");
  assert.equal(tokens.user_id, alice.id);
});

test("device approval issues one session only after browser approval", {skip: !url, timeout: 120000}, async t => {
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url);
  t.after(async () => { await port.close(); });
  let clock = Date.now();
  const auth = new Auth(port, [], () => clock, {}, {deviceVerificationBase: "https://app.example.test"});
  const email = randomUUID() + "@example.test";
  const user = await auth.signup(email, password, "", "browser");
  const authenticatedAt = new Date(clock).toISOString();
  const firstSession = await auth.session(user.credential, "browser");
  clock += 30 * 60_000;
  const approvingSession = await auth.session(user.credential, "browser");
  assert.equal(approvingSession.authenticatedAt, authenticatedAt);
  assert.ok(Date.parse(approvingSession.expiresAt) > Date.parse(firstSession.expiresAt));

  const caller = callerId();
  const started = await auth.startDeviceAuthorization({deviceName: "agent-runner"}, caller);
  assert.equal(started.verificationUri, "https://app.example.test/auth/device");
  assert.match(started.userCode, /^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$/);

  // A pending request never yields a session.
  await rejected(auth.pollDeviceAuthorization(started.deviceCode), "authorization_pending", 400);

  // The browser describes and approves with the code from the terminal.
  const details = await auth.describeDeviceAuthorization(started.userCode, caller, approvingSession);
  assert.equal(details.userId, user.id);
  assert.match(details.approvalToken, validTokenShape);
  const approved = await auth.approveDeviceAuthorization(approvingSession, started.userCode, details.approvalToken, caller);
  assert.equal(approved.status, "approved");

  clock += 5_000;
  const tokens = await auth.pollDeviceAuthorization(started.deviceCode);
  assert.equal(tokens.userId, user.id);
  assert.match(tokens.accessToken, validTokenShape);
  const session = await auth.session(tokens.accessToken);
  assert.equal(session.id, user.id);
  assert.equal(session.authenticatedAt, authenticatedAt);
  const rotated = await auth.refresh(tokens.refreshToken);
  assert.equal((await auth.session(rotated.accessToken)).authenticatedAt, authenticatedAt);

  // The device code is single use.
  await rejected(auth.pollDeviceAuthorization(started.deviceCode), "access_denied", 400);

  // Approval after exchange cannot revive the request.
  await rejected(auth.approveDeviceAuthorization(approvingSession, started.userCode, details.approvalToken, callerId()), "device_code_used", 400);
});

test("account switch between describe and approve or deny fails closed without issuing a session", {skip: !url, timeout: 120000}, async t => {
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const {invokeRuntime} = await import("../dist/auth/host.js");
  const port = createPostgresPort(url);
  t.after(async () => { await port.close(); });
  const auth = new Auth(port, [], Date.now, {}, {deviceVerificationBase: "https://app.example.test"});
  const alice = await auth.signup(randomUUID() + "@example.test", password, "", "browser");
  const bob = await auth.signup(randomUUID() + "@example.test", password, "", "browser");
  const request = () => new Request("https://app.example.test/auth", {method: "POST"});
  const aliceBrowser = () => ({cookieName: "__Host-chik_session_test", credential: alice.credential, headers: new Headers()});
  const bobBrowser = () => ({cookieName: "__Host-chik_session_test", credential: bob.credential, headers: new Headers()});
  const invoke = () => { throw new Error("device operations must not reach project code"); };

  const started = await invokeRuntime(auth, "auth.start_device_authorization", {device_name: "switch-laptop"}, request(), {
    protected: false, browser: aliceBrowser(), callerIp: callerId(), invoke,
  });

  // Alice describes the request on the approval page (without callerIp, matching the platform host).
  const aliceDescribed = await invokeRuntime(auth, "auth.describe_device_authorization", {user_code: started.user_code}, request(), {
    protected: false, browser: aliceBrowser(), invoke,
  });
  assert.equal(aliceDescribed.user_id, alice.id);
  assert.match(aliceDescribed.approval_token, validTokenShape);

  // Another tab switches the browser cookie to Bob before Approve or Reject is sent.
  await rejected(invokeRuntime(auth, "auth.approve_device_authorization", {
    user_code: started.user_code, approval_token: aliceDescribed.approval_token,
  }, request(), {
    protected: true, browser: bobBrowser(), invoke,
  }), "device_account_mismatch", 409);

  // No CLI session is issued and the pending request stays intact.
  await rejected(invokeRuntime(auth, "auth.poll_device_authorization", {device_code: started.device_code}, request(), {
    protected: false, callerIp: callerId(), invoke,
  }), "authorization_pending", 400);

  await rejected(invokeRuntime(auth, "auth.deny_device_authorization", {
    user_code: started.user_code, approval_token: aliceDescribed.approval_token,
  }, request(), {
    protected: true, browser: bobBrowser(), invoke,
  }), "device_account_mismatch", 409);

  // Missing or malformed approval_token also fails closed.
  await rejected(invokeRuntime(auth, "auth.approve_device_authorization", {
    user_code: started.user_code,
  }, request(), {
    protected: true, browser: aliceBrowser(), invoke,
  }), "invalid_input", 400);
  await rejected(invokeRuntime(auth, "auth.deny_device_authorization", {
    user_code: started.user_code, approval_token: "bad",
  }, request(), {
    protected: true, browser: aliceBrowser(), invoke,
  }), "invalid_input", 400);

  // Even if Bob previews the same code in another tab, Alice's stale tab still fails closed under Bob's cookie.
  const bobDescribed = await invokeRuntime(auth, "auth.describe_device_authorization", {user_code: started.user_code}, request(), {
    protected: false, browser: bobBrowser(), invoke,
  });
  assert.equal(bobDescribed.user_id, bob.id);
  assert.notEqual(bobDescribed.approval_token, aliceDescribed.approval_token);
  await rejected(invokeRuntime(auth, "auth.approve_device_authorization", {
    user_code: started.user_code, approval_token: aliceDescribed.approval_token,
  }, request(), {
    protected: true, browser: bobBrowser(), invoke,
  }), "device_account_mismatch", 409);

  // Alice approving with her own cookie and binding succeeds and issues a CLI session for Alice only.
  const approved = await invokeRuntime(auth, "auth.approve_device_authorization", {
    user_code: started.user_code, approval_token: aliceDescribed.approval_token,
  }, request(), {
    protected: true, browser: aliceBrowser(), invoke,
  });
  assert.equal(approved.status, "approved");
  const tokens = await auth.pollDeviceAuthorization(started.device_code);
  assert.equal(tokens.userId, alice.id);
});

test("approval_token cannot be replayed across device requests for the same account", {skip: !url, timeout: 120000}, async t => {
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url);
  t.after(async () => { await port.close(); });
  const auth = new Auth(port, [], Date.now, {}, {deviceVerificationBase: "https://app.example.test"});
  const user = await auth.signup(randomUUID() + "@example.test", password);
  const first = await auth.startDeviceAuthorization({deviceName: "cli-1"}, callerId());
  const second = await auth.startDeviceAuthorization({deviceName: "cli-2"}, callerId());
  const firstDetails = await auth.describeDeviceAuthorization(first.userCode, undefined, {id: user.userId});
  const secondDetails = await auth.describeDeviceAuthorization(second.userCode, undefined, {id: user.userId});
  assert.notEqual(firstDetails.approvalToken, secondDetails.approvalToken);

  await rejected(
    auth.approveDeviceAuthorization({id: user.userId, sessionId: user.sessionId}, second.userCode, firstDetails.approvalToken),
    "device_account_mismatch",
    409,
  );
  await rejected(
    auth.denyDeviceAuthorization({id: user.userId, sessionId: user.sessionId}, second.userCode, firstDetails.approvalToken),
    "device_account_mismatch",
    409,
  );
  await rejected(auth.pollDeviceAuthorization(second.deviceCode), "authorization_pending", 400);

  const approved = await auth.approveDeviceAuthorization({id: user.userId, sessionId: user.sessionId}, second.userCode, secondDetails.approvalToken);
  assert.equal(approved.status, "approved");
  const tokens = await auth.pollDeviceAuthorization(second.deviceCode);
  assert.equal(tokens.userId, user.userId);
});

test("every rejected approve or deny leaves the device request and sessions untouched", {skip: !url, timeout: 120000}, async t => {
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const {invokeRuntime} = await import("../dist/auth/host.js");
  const port = createPostgresPort(url);
  t.after(async () => { await port.close(); });
  let clock = Date.now();
  const auth = new Auth(port, [], () => clock, {}, {deviceVerificationBase: "https://app.example.test"});
  const alice = await auth.signup(randomUUID() + "@example.test", password, "", "browser");
  const bob = await auth.signup(randomUUID() + "@example.test", password, "", "browser");
  const aliceId = (await auth.session(alice.credential, "browser")).id;
  const bobId = (await auth.session(bob.credential, "browser")).id;
  const call = (operation, input, account) => invokeRuntime(auth, "auth." + operation + "_device_authorization", input,
    new Request("https://app.example.test/auth", {method: "POST"}), {
      protected: operation !== "describe",
      browser: {cookieName: "__Host-chik_session_test", credential: account.credential, headers: new Headers()},
      invoke() { throw new Error("device operations must not reach project code"); },
    });
  const started = await auth.startDeviceAuthorization({deviceName: "target"}, callerId());
  const other = await auth.startDeviceAuthorization({deviceName: "other"}, callerId());
  const user_code = started.userCode;
  const approval_token = (await call("describe", {user_code}, alice)).approval_token;
  const otherToken = (await call("describe", {user_code: other.userCode}, alice)).approval_token;
  const tampered = (approval_token.startsWith("A") ? "B" : "A") + approval_token.slice(1);

  const state = async () => ({
    request: (await port.query("SELECT status, user_id, approved_at, authenticated_at, consumed_at FROM public.app_auth_device_requests WHERE device_code_hash = $1", [hashToken(started.deviceCode)]))[0],
    sessions: (await port.query("SELECT id FROM public.app_auth_sessions WHERE user_id IN ($1, $2) ORDER BY id", [aliceId, bobId])).map(row => row.id),
  });
  const before = await state();
  assert.equal(before.request.status, "pending");
  assert.equal(before.request.user_id, null);

  for (const [name, account, input, code, status] of [
    ["account changed after describe", bob, {user_code, approval_token}, "device_account_mismatch", 409],
    ["missing value", alice, {user_code}, "invalid_input", 400],
    ["value of another device code", alice, {user_code, approval_token: otherToken}, "device_account_mismatch", 409],
    ["tampered value", alice, {user_code, approval_token: tampered}, "device_account_mismatch", 409],
  ]) {
    for (const operation of ["approve", "deny"]) {
      await rejected(call(operation, input, account), code, status);
      assert.deepEqual(await state(), before, name + " changed state on " + operation);
    }
  }

  // A valid value stops working when the device code expires.
  clock += 11 * 60_000;
  for (const operation of ["approve", "deny"]) {
    await rejected(call(operation, {user_code, approval_token}, alice), "expired_token", 400);
    assert.deepEqual(await state(), before, "expired code changed state on " + operation);
  }
});

// A hook decides from application state; the tests stand in for it with a mutable verdict.
async function guardedDevice(t, hooks, wrap = connection => connection) {
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url);
  t.after(async () => { await port.close(); });
  let clock = Date.now();
  const auth = new Auth(wrap(port), [], () => clock, hooks, {deviceVerificationBase: "https://app.example.test"});
  const email = randomUUID() + "@example.test";
  const account = await auth.signup(email, password);
  const user = {id: account.userId, sessionId: account.sessionId};
  const started = await auth.startDeviceAuthorization({}, callerId());
  const {approvalToken} = await auth.describeDeviceAuthorization(started.userCode, undefined, user);
  const state = async () => ({
    request: (await port.query("SELECT status, user_id, approved_at, consumed_at FROM public.app_auth_device_requests WHERE device_code_hash = $1", [hashToken(started.deviceCode)]))[0],
    sessions: (await port.query("SELECT id FROM public.app_auth_sessions WHERE user_id = $1 ORDER BY id", [user.id])).map(row => row.id),
    verifiedAt: (await port.query("SELECT email_verified_at FROM public.app_auth_users WHERE id = $1", [user.id]))[0].email_verified_at,
  });
  return {port, auth, account, user, email, started, approvalToken, state,
    approve: () => auth.approveDeviceAuthorization(user, started.userCode, approvalToken),
    deny: () => auth.denyDeviceAuthorization(user, started.userCode, approvalToken),
    poll: () => auth.pollDeviceAuthorization(started.deviceCode),
    wait: () => { clock += 5_000; }};
}
// A write the hook makes before deciding shows whether it shares the rolled-back transaction.
const markVerified = (tx, id) => tx.query("UPDATE public.app_auth_users SET email_verified_at = now() WHERE id = $1", [id]);

test("a rejecting device hook keeps the request pending and still lets the user deny it", {skip: !url, timeout: 120000}, async t => {
  const seen = [];
  const device = await guardedDevice(t, {async deviceAuthorizing(tx, user) {
    seen.push({id: user.id, email: user.email});
    await markVerified(tx, user.id);
    return {reject: "This account is waiting for approval."};
  }});
  const before = await device.state();
  await assert.rejects(device.approve(), error => error instanceof AuthError && error.status === 403
    && error.code === "device_authorization_rejected" && error.message === "This account is waiting for approval.");
  assert.deepEqual(await device.state(), before);
  assert.deepEqual(seen, [{id: device.user.id, email: device.email}]);
  await rejected(device.poll(), "authorization_pending", 400);
  assert.equal((await device.deny()).status, "denied");
  assert.equal(seen.length, 1, "denying must not ask the hook");
});

test("a hook refusal at issuance ends the request without telling the device why", {skip: !url, timeout: 120000}, async t => {
  let suspended = false, asked = 0;
  const device = await guardedDevice(t, {async deviceAuthorizing(tx, user) {
    asked++;
    if (!suspended) return undefined;
    await markVerified(tx, user.id);
    return {reject: "This account is suspended."};
  }});
  assert.equal((await device.approve()).status, "approved");
  suspended = true;
  const approved = await device.state();
  await assert.rejects(device.poll(), error => error instanceof AuthError && error.status === 400
    && error.code === "access_denied" && error.message === "Authentication failed (access_denied).");
  // The hook's own write is rolled back; only the request status changes.
  const refused = await device.state();
  assert.deepEqual(refused, {...approved, request: {...approved.request, status: "denied"}});
  // Allowing the account again must not revive a request its device was told to stop polling.
  suspended = false;
  device.wait();
  await rejected(device.poll(), "access_denied", 400);
  assert.deepEqual(await device.state(), refused);
  assert.equal(asked, 2);
});

test("a refusal that cannot be stored fails the poll without the database error and issues nothing", {skip: !url, timeout: 120000}, async t => {
  let suspended = false, broken = false;
  const failure = Object.assign(new Error("connection to db.internal.example lost"), {code: "08006"});
  // Only the statement that stores the refusal, outside the rolled-back transaction, fails.
  const device = await guardedDevice(t, {async deviceAuthorizing(tx, user) {
    if (!suspended) return;
    await markVerified(tx, user.id);
    return {reject: "This account is suspended."};
  }}, port => ({transaction: work => port.transaction(work), async query(sql, parameters) {
    if (broken && /^update "public"\."app_auth_device_requests" set "status"/.test(sql)) throw failure;
    return port.query(sql, parameters);
  }}));
  assert.equal((await device.approve()).status, "approved");
  const approved = await device.state();
  const logged = [];
  t.mock.method(console, "error", line => logged.push(line));
  suspended = broken = true;
  await assert.rejects(device.poll(), error => error instanceof AuthError && error.status === 500 &&
    error.code === "device_authorization_check_failed" && !/db\.internal|suspended/.test(error.message + error.stack));
  assert.deepEqual(logged.map(line => JSON.parse(line)), [{cause: "device_refusal_not_stored", code: "08006"}]);
  // No session, no hook write, and the approval is still there for the next poll to decide.
  assert.deepEqual(await device.state(), approved);
  // Only something shaped like an error code is logged, whatever a driver puts there.
  for (const code of ["postgres://chik:secret@db.internal.example/chik", "x".repeat(65)]) {
    failure.code = code;
    device.wait();
    await rejected(device.poll(), "device_authorization_check_failed", 500);
    assert.deepEqual(JSON.parse(logged.at(-1)), {cause: "device_refusal_not_stored"});
  }
  broken = false;
  device.wait();
  await rejected(device.poll(), "access_denied", 400);
  assert.equal((await device.state()).request.status, "denied");
  assert.deepEqual((await device.state()).sessions, approved.sessions);
});

test("an exchange that fails keeps the approval and is retried only once per interval", {skip: !url, timeout: 120000}, async t => {
  let failing = false, asked = 0;
  const device = await guardedDevice(t, {async deviceAuthorizing() {
    asked++;
    if (failing) throw new Error("account lookup failed");
  }});
  t.mock.method(console, "error", () => {});
  await rejected(device.poll(), "authorization_pending", 400);
  assert.equal((await device.approve()).status, "approved");
  failing = true;
  // The first exchange follows approval at once, even right after a pending poll.
  await rejected(device.poll(), "device_authorization_check_failed", 500);
  for (let attempt = 0; attempt < 3; attempt++) await rejected(device.poll(), "slow_down", 400);
  assert.equal(asked, 2, "an early poll must not reach the hook");
  device.wait();
  await rejected(device.poll(), "device_authorization_check_failed", 500);
  assert.equal(asked, 3);
  assert.equal((await device.state()).request.status, "approved");
  failing = false;
  device.wait();
  assert.equal((await device.poll()).userId, device.user.id);
});

test("polls that arrive together reach the hook once", {skip: !url, timeout: 120000}, async t => {
  let failing = false, asked = 0;
  const device = await guardedDevice(t, {async deviceAuthorizing() {
    asked++;
    if (failing) throw new Error("account lookup failed");
  }});
  t.mock.method(console, "error", () => {});
  assert.equal((await device.approve()).status, "approved");
  failing = true;
  const outcomes = await Promise.allSettled(Array.from({length: 4}, () => device.poll()));
  assert.deepEqual(outcomes.map(outcome => outcome.reason?.code).sort(),
    ["device_authorization_check_failed", "slow_down", "slow_down", "slow_down"]);
  assert.equal(asked, 2);
});

test("the first exchange is not delayed by the pending poll before approval", {skip: !url, timeout: 120000}, async t => {
  const device = await guardedDevice(t, {});
  await rejected(device.poll(), "authorization_pending", 400);
  assert.equal((await device.approve()).status, "approved");
  assert.equal((await device.poll()).userId, device.user.id);
});

test("a refusal does not overwrite a session another poll already issued", {skip: !url, timeout: 120000}, async t => {
  const device = await guardedDevice(t, {});
  const port = await otherConnection(t);
  const options = {deviceVerificationBase: "https://app.example.test"};
  const clock = Date.now();
  const allowed = new Auth(device.port, [], () => clock + 60_000, {}, options);
  let between = false;
  // After the refused exchange rolls back and before the refusal is stored, another poll completes.
  const refusing = new Auth({...port, async transaction(work) {
    try { return await port.transaction(work); }
    catch (error) {
      if (between) {
        between = false;
        await allowed.pollDeviceAuthorization(device.started.deviceCode);
      }
      throw error;
    }
  }}, [], () => clock, {async deviceAuthorizing() { return {reject: "This account is suspended."}; }}, options);
  assert.equal((await device.approve()).status, "approved");
  between = true;
  await rejected(refusing.pollDeviceAuthorization(device.started.deviceCode), "access_denied", 400);
  assert.equal(between, false);
  assert.equal((await device.state()).request.status, "exchanged");
});

test("a device hook that fails or times out refuses approval and issuance", {skip: !url, timeout: 120000}, async t => {
  let mode = "pass";
  const device = await guardedDevice(t, {async deviceAuthorizing(tx, user) {
    if (mode === "pass") return undefined;
    await markVerified(tx, user.id);
    if (mode === "throw") throw new Error("account lookup failed");
    if (mode === "invalid") return {allow: false};
    await new Promise(() => {});
  }});
  const logs = [];
  t.mock.method(console, "error", message => logs.push(message));
  const refusedIn = async operation => {
    const before = await device.state();
    for (mode of ["throw", "invalid", "stall"]) {
      device.wait();
      await rejected(operation(), "device_authorization_check_failed", 500);
      assert.deepEqual(await device.state(), before, mode + " changed state");
    }
    mode = "pass";
  };
  await refusedIn(device.approve);
  assert.equal((await device.approve()).status, "approved");
  await refusedIn(device.poll);
  device.wait();
  assert.equal((await device.poll()).userId, device.user.id);
  const hookLogs = logs.filter(line => line.includes("device_"));
  assert.deepEqual([...new Set(hookLogs.map(line => JSON.parse(line).cause))].sort(), ["device_authorization_check_failed", "device_hook_timeout"]);
  for (const secret of [device.started.deviceCode, device.started.userCode, device.approvalToken]) {
    assert.equal(logs.join("\n").includes(secret), false);
  }
});

test("code guesses without a client address are counted per signed-in person", {skip: !url, timeout: 120000}, async t => {
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url);
  t.after(async () => { await port.close(); });
  const auth = new Auth(port, [], Date.now, {}, {deviceVerificationBase: "https://app.example.test"});
  const attacker = await auth.signup(randomUUID() + "@example.test", password);
  const victim = await auth.signup(randomUUID() + "@example.test", password);
  const started = await auth.startDeviceAuthorization({deviceName: "victim-laptop"});
  // The platform host does not pass callerIp, so an anonymous lookup has no budget
  // to spend and would let anyone enumerate pending codes.
  await rejected(auth.describeDeviceAuthorization(started.userCode), "unauthenticated", 401);
  // Lookups and decisions share the approving account's budget; a shared budget
  // would let one caller block everyone else's approvals.
  for (let attempt = 0; attempt < 5; attempt++) {
    await rejected(auth.describeDeviceAuthorization("AAAA-AAAA", undefined, {id: attacker.userId}), "device_code_invalid", 400);
    await rejected(auth.approveDeviceAuthorization({id: attacker.userId, sessionId: attacker.sessionId}, "AAAA-AAAA", dummyApprovalToken), "device_code_invalid", 400);
  }
  await rejected(auth.describeDeviceAuthorization(started.userCode, undefined, {id: attacker.userId}), "rate_limited", 429);
  await rejected(auth.approveDeviceAuthorization({id: attacker.userId, sessionId: attacker.sessionId}, started.userCode, dummyApprovalToken), "rate_limited", 429);

  const details = await auth.describeDeviceAuthorization(started.userCode, undefined, {id: victim.userId});
  assert.equal(details.deviceName, "victim-laptop");
  assert.equal(details.userId, victim.userId);
  await auth.approveDeviceAuthorization({id: victim.userId, sessionId: victim.sessionId}, started.userCode, details.approvalToken);
  const tokens = await auth.pollDeviceAuthorization(started.deviceCode);
  assert.equal(tokens.userId, victim.userId);
  assert.equal((await auth.session(tokens.accessToken)).authenticatedAt, null);
});

test("malformed device codes and bindings are refused before they spend the caller budget", {skip: !url, timeout: 120000}, async t => {
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url);
  t.after(async () => { await port.close(); });
  const auth = new Auth(port, [], Date.now, {}, {deviceVerificationBase: "https://app.example.test"});
  const user = await auth.signup(randomUUID() + "@example.test", password);
  const caller = callerId();
  for (let attempt = 0; attempt < 12; attempt++) {
    await rejected(auth.describeDeviceAuthorization("not a code", caller), "invalid_input", 400);
    await rejected(auth.approveDeviceAuthorization({id: user.userId, sessionId: user.sessionId}, "0000-0000", dummyApprovalToken, caller), "invalid_input", 400);
    await rejected(auth.approveDeviceAuthorization({id: user.userId, sessionId: user.sessionId}, "AAAA-AAAA", "short", caller), "invalid_input", 400);
  }
  const started = await auth.startDeviceAuthorization({}, caller);
  const details = await auth.describeDeviceAuthorization(started.userCode, caller, {id: user.userId});
  const approved = await auth.approveDeviceAuthorization({id: user.userId, sessionId: user.sessionId}, started.userCode, details.approvalToken, caller);
  assert.equal(approved.status, "approved");
});

test("expired device requests are removed by the bounded cleanup pass", {skip: !url, timeout: 120000}, async t => {
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const {createDatabase} = await import("../dist/auth/private/database.js");
  const port = createPostgresPort(url);
  t.after(async () => { await port.close(); });
  let clock = Date.now();
  const tasks = [], logs = [], original = console.error;
  const context = {waitUntil(work) { tasks.push(work); }, createPort(signal) { return createPostgresPort(url, signal); }};
  const auth = new Auth(port, [], () => clock, {}, {deviceVerificationBase: "https://app.example.test"}, context);
  const user = await auth.signup(randomUUID() + "@example.test", password);
  const started = await auth.startDeviceAuthorization({}, callerId());
  const details = await auth.describeDeviceAuthorization(started.userCode, callerId(), {id: user.userId});
  // Signup and start already scheduled cleanup passes; finish them before the row
  // expires so the refusal below cannot race a deletion.
  await Promise.all(tasks.splice(0));
  const {hashToken} = await import("../dist/auth/core/crypto.js");
  const db = createDatabase(port);
  const row = await db.appAuthDeviceRequests.findById({id: (await db.appAuthDeviceRequests.findMany({
    where: c => c.deviceCodeHash.eq(hashToken(started.deviceCode)), limit: 1,
  }))[0].id});
  assert.equal(row.status, "pending");
  // Cleanup removes the oldest expired rows first, a page at a time; an expiry older
  // than anything earlier runs left keeps this row on the first page.
  await db.appAuthDeviceRequests.update({id: row.id}, {expiresAt: "2000-01-01T00:00:00.000Z"});
  console.error = message => logs.push(message);
  try {
    await auth.approveDeviceAuthorization({id: user.userId, sessionId: user.sessionId}, started.userCode, details.approvalToken, callerId());
  } catch {
    // Approval of an expired request is rejected; the cleanup below still runs.
  } finally { console.error = original; }
  // An expired request must be gone, not merely refused.
  await rejected(auth.pollDeviceAuthorization(started.deviceCode), "expired_token", 400);
  clock += 60000;
  // Starting another request schedules the next cleanup pass on the fake host context.
  await auth.startDeviceAuthorization({}, callerId());
  assert.ok(tasks.length > 0);
  await Promise.all(tasks);
  const cleaned = createDatabase(port);
  const remaining = await cleaned.appAuthDeviceRequests.findMany({where: c => c.id.eq(row.id), limit: 1});
  assert.deepEqual(remaining, []);
});

test("the approval page can read the request before deciding", {skip: !url, timeout: 120000}, async t => {
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url);
  t.after(async () => { await port.close(); });
  const auth = new Auth(port, [], Date.now, {}, {deviceVerificationBase: "https://app.example.test"});
  const user = await auth.signup(randomUUID() + "@example.test", password);
  const caller = callerId();
  const started = await auth.startDeviceAuthorization({deviceName: "work laptop"}, caller);
  const anonymous = await auth.describeDeviceAuthorization(started.userCode, caller);
  assert.equal(anonymous.deviceName, "work laptop");
  assert.ok(Number.isFinite(Date.parse(anonymous.createdAt)));
  assert.equal(anonymous.expiresAt, started.expiresAt);
  assert.equal(anonymous.userId, null);
  assert.equal(anonymous.approvalToken, null);
  const details = await auth.describeDeviceAuthorization(started.userCode, caller, {id: user.userId});
  assert.equal(details.userId, user.userId);
  assert.match(details.approvalToken, validTokenShape);
  // The preview must not consume the request.
  const approved = await auth.approveDeviceAuthorization({id: user.userId, sessionId: user.sessionId}, started.userCode, details.approvalToken, caller);
  assert.equal(approved.status, "approved");
  await rejected(auth.describeDeviceAuthorization(started.userCode, caller), "device_code_used", 400);
  await rejected(auth.describeDeviceAuthorization("AAAA-AAAA", caller), "device_code_invalid", 400);
});

test("a denied request never issues a session and device names are bounded", {skip: !url, timeout: 120000}, async t => {
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url);
  t.after(async () => { await port.close(); });
  const auth = new Auth(port, [], Date.now, {}, {deviceVerificationBase: "https://app.example.test"});
  const user = await auth.signup(randomUUID() + "@example.test", password);
  const started = await auth.startDeviceAuthorization({}, callerId());
  const details = await auth.describeDeviceAuthorization(started.userCode, callerId(), {id: user.userId});
  const denied = await auth.denyDeviceAuthorization({id: user.userId, sessionId: user.sessionId}, started.userCode, details.approvalToken, callerId());
  assert.equal(denied.status, "denied");
  // A denied request is a finished request: polling must not mint a session.
  await rejected(auth.pollDeviceAuthorization(started.deviceCode), "access_denied", 400);
  await rejected(auth.pollDeviceAuthorization(started.deviceCode), "access_denied", 400);
  // Device names are display-only, so they are bounded and single line.
  await rejected(auth.startDeviceAuthorization({deviceName: "x".repeat(65)}, callerId()), "invalid_input", 400);
  await rejected(auth.startDeviceAuthorization({deviceName: "bad\u0000name"}, callerId()), "invalid_input", 400);
  await rejected(auth.startDeviceAuthorization({deviceName: 42}, callerId()), "invalid_input", 400);
  const exact = await auth.startDeviceAuthorization({deviceName: "x".repeat(64)}, callerId());
  assert.match(exact.userCode, /^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$/);
});

test("the generated host routes device operations without a project-side filter", {skip: !url, timeout: 120000}, async t => {
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const {invokeRuntime} = await import("../dist/auth/host.js");
  const port = createPostgresPort(url);
  t.after(async () => { await port.close(); });
  const auth = new Auth(port, [], Date.now, {}, {deviceVerificationBase: "https://app.example.test"});
  const email = randomUUID() + "@example.test";
  const session = await auth.signup(email, password, "", "browser");
  const request = () => new Request("https://app.example.test/auth.start_device_authorization", {method: "POST"});
  const browser = {cookieName: "__Host-chik_session_test", credential: session.credential, headers: new Headers()};
  const started = await invokeRuntime(auth, "auth.start_device_authorization", {device_name: "laptop"}, request(), {
    protected: false, browser, callerIp: callerId(), async invoke() { throw new Error("device operations must not reach project code"); },
  });
  assert.equal(started.verification_uri, "https://app.example.test/auth/device");
  // The platform host passes no callerIp, so the approval page's session carries the lookup budget.
  const described = await invokeRuntime(auth, "auth.describe_device_authorization", {user_code: started.user_code}, request(), {
    protected: false, browser, async invoke() { throw new Error("device operations must not reach project code"); },
  });
  assert.equal(described.device_name, "laptop");
  assert.equal(described.user_id, session.id);
  assert.match(described.approval_token, validTokenShape);
  await rejected(invokeRuntime(auth, "auth.describe_device_authorization", {user_code: started.user_code}, request(), {
    protected: false, async invoke() { throw new Error("device operations must not reach project code"); },
  }), "unauthenticated", 401);
  const approved = await invokeRuntime(auth, "auth.approve_device_authorization", {
    user_code: started.user_code, approval_token: described.approval_token,
  }, request(), {
    protected: true, browser, callerIp: callerId(), async invoke() { throw new Error("device operations must not reach project code"); },
  });
  assert.equal(approved.status, "approved");
  const tokens = await invokeRuntime(auth, "auth.poll_device_authorization", {device_code: started.device_code}, request(), {
    protected: false, callerIp: callerId(), async invoke() { throw new Error("device operations must not reach project code"); },
  });
  assert.equal(tokens.user_id, session.id);
  const browserSession = await auth.session(session.credential, "browser");
  assert.equal((await auth.session(tokens.access_token)).authenticatedAt, browserSession.authenticatedAt);
});

test("an account without a password can approve a device sign-in", {skip: !url, timeout: 120000}, async t => {
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url);
  t.after(async () => { await port.close(); });
  // The provider identity creates the account; it never sets a password.
  const authenticatedAt = new Date(Date.now() - 600_000).toISOString();
  let claim = authenticatedAt;
  const provider = {id: "github", async verify(credential) {
    return {subject: String(credential), verifiedEmail: String(credential), authenticatedAt: claim};
  }};
  const auth = new Auth(port, [provider], Date.now, {}, {deviceVerificationBase: "https://app.example.test"});
  const email = randomUUID() + "@example.test";
  const account = await auth.signinIdentity("github", email);
  assert.equal((await auth.session(account.accessToken)).authenticatedAt, authenticatedAt);
  claim = authenticatedAt.slice(0, -1);
  const ambiguous = await auth.signinIdentity("github", email);
  assert.equal((await auth.session(ambiguous.accessToken)).authenticatedAt, null);
  const started = await auth.startDeviceAuthorization({}, callerId());
  const details = await auth.describeDeviceAuthorization(started.userCode, callerId(), {id: account.userId});
  await auth.approveDeviceAuthorization({id: account.userId, sessionId: account.sessionId}, started.userCode, details.approvalToken, callerId());
  const tokens = await auth.pollDeviceAuthorization(started.deviceCode);
  assert.equal(tokens.userId, account.userId);
  const session = await auth.session(tokens.accessToken);
  assert.equal(session.email, email);
});

test("device polling enforces the interval and expiry", {skip: !url, timeout: 120000}, async t => {
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url);
  t.after(async () => { await port.close(); });
  let clock = Date.now();
  const auth = new Auth(port, [], () => clock, {}, {deviceVerificationBase: "https://app.example.test"});
  const user = await auth.signup(randomUUID() + "@example.test", password);

  const caller = callerId();
  const started = await auth.startDeviceAuthorization({}, caller);
  await rejected(auth.pollDeviceAuthorization(started.deviceCode), "authorization_pending", 400);
  // Polling faster than the advertised interval must be reported, not silently accepted.
  await rejected(auth.pollDeviceAuthorization(started.deviceCode), "slow_down", 400);
  clock += 5_000;
  await rejected(auth.pollDeviceAuthorization(started.deviceCode), "authorization_pending", 400);

  // Expiry ends the request even when it was approved in time.
  const details = await auth.describeDeviceAuthorization(started.userCode, callerId(), {id: user.userId});
  await auth.approveDeviceAuthorization({id: user.userId, sessionId: user.sessionId}, started.userCode, details.approvalToken, callerId());
  clock += 11 * 60_000;
  await rejected(auth.pollDeviceAuthorization(started.deviceCode), "expired_token", 400);
});

test("device codes are rejected after repeated wrong entries", {skip: !url, timeout: 120000}, async t => {
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url);
  t.after(async () => { await port.close(); });
  const auth = new Auth(port, [], Date.now, {}, {deviceVerificationBase: "https://app.example.test"});
  const user = await auth.signup(randomUUID() + "@example.test", password);
  // The caller budget is durable, so each run uses its own caller identity.
  const caller = callerId();
  const started = await auth.startDeviceAuthorization({}, caller);

  await rejected(auth.approveDeviceAuthorization({id: user.userId, sessionId: user.sessionId}, "AAAA-AAAA", dummyApprovalToken, caller), "device_code_invalid", 400);
  // The real code still works for the same approver within the attempt budget.
  const details = await auth.describeDeviceAuthorization(started.userCode, caller, {id: user.userId});
  const approved = await auth.approveDeviceAuthorization({id: user.userId, sessionId: user.sessionId}, started.userCode, details.approvalToken, caller);
  assert.equal(approved.status, "approved");

  const other = await auth.startDeviceAuthorization({}, caller);
  // Three attempts above (invalid approve + describe + approve) already consumed part of the ten-attempt caller budget.
  for (let attempt = 0; attempt < 7; attempt++) {
    await rejected(auth.denyDeviceAuthorization({id: user.userId}, "AAAA-AAAA", dummyApprovalToken, caller), "device_code_invalid", 400);
  }
  // The per-caller budget stops further guessing before the code space matters.
  await rejected(auth.denyDeviceAuthorization({id: user.userId}, other.userCode, dummyApprovalToken, caller), "rate_limited", 429);
});

// A second connection, so another request can run while the first one holds its transaction open.
async function otherConnection(t) {
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url);
  t.after(async () => { await port.close(); });
  return port;
}
const pause = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds));
const backend = async port => (await port.query("SELECT pg_backend_pid() AS pid"))[0].pid;
// True once the connection is waiting for a lock, false if its work finished without doing so.
async function waitsForLock(monitor, pid, work) {
  let finished = false;
  work.then(() => { finished = true; }, () => { finished = true; });
  while (!finished) {
    const [row] = await monitor.query("SELECT wait_event_type FROM pg_stat_activity WHERE pid = $1", [pid]);
    if (row?.wait_event_type === "Lock") return true;
    await pause(20);
  }
  return false;
}

test("a session that ended after it was checked cannot approve or deny", {skip: !url, timeout: 120000}, async t => {
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = await otherConnection(t);
  const mail = [], tasks = [];
  const auth = new Auth(port, [], Date.now, {}, {deviceVerificationBase: "https://app.example.test",
    email: {verification: "off"}, async sendMailTemplate(input) { mail.push(input); }},
    {waitUntil(work) { tasks.push(work); }, createPort(signal) { return createPostgresPort(url, signal); }});
  t.after(async () => { await Promise.all(tasks); });
  for (const [name, ending] of [
    ["logout", account => auth.logout(account.credential, "browser")],
    ["password reset", async account => {
      await auth.requestPasswordReset(account.email);
      await Promise.all(tasks);
      const sent = mail.findLast(message => message.to === account.email && message.template === "password_reset");
      await auth.resetPassword(sent.variables.token, "another correct horse battery");
    }],
    ["expiry", account => port.query("UPDATE public.app_auth_sessions SET expires_at = now() - interval '1 second' WHERE id = $1", [account.sessionId])],
  ]) {
    for (const decide of ["approveDeviceAuthorization", "denyDeviceAuthorization"]) {
      const email = randomUUID() + "@example.test";
      const {credential} = await auth.signup(email, password, "", "browser");
      const session = await auth.session(credential, "browser");
      const started = await auth.startDeviceAuthorization({}, callerId());
      const {approvalToken} = await auth.describeDeviceAuthorization(started.userCode, undefined, session);
      await ending({email, credential, sessionId: session.sessionId});
      await rejected(auth.session(credential, "browser"), "invalid_token", 401);
      await assert.rejects(auth[decide](session, started.userCode, approvalToken),
        error => error instanceof AuthError && error.code === "invalid_token" && error.status === 401, name + " then " + decide);
      const [row] = await port.query("SELECT status, user_id FROM public.app_auth_device_requests WHERE device_code_hash = $1", [hashToken(started.deviceCode)]);
      assert.deepEqual(row, {status: "pending", user_id: null}, name + " then " + decide);
    }
  }
});

for (const name of ["logout", "password reset"]) {
  test(name + " waits for an approval that already holds the session", {skip: !url, timeout: 120000}, async t => {
    const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
    const other = await otherConnection(t), monitor = await otherConnection(t);
    const mail = [], tasks = [];
    let hold;
    const holding = {query: (sql, parameters) => other.query(sql, parameters),
      transaction: async work => { await hold?.(); return other.transaction(work); }};
    const outside = new Auth(holding, [], Date.now, {}, {email: {verification: "off"}, async sendMailTemplate(input) { mail.push(input); }},
      {waitUntil(work) { tasks.push(work); }, createPort(signal) { return createPostgresPort(url, signal); }});
    t.after(async () => { await Promise.all(tasks); });
    let end, ended, waited;
    const device = await guardedDevice(t, {async deviceAuthorizing() {
      ended = end();
      waited = await waitsForLock(monitor, pid, ended);
    }});
    if (name === "logout") end = () => outside.logout(device.account.accessToken);
    else {
      await outside.requestPasswordReset(device.email);
      await Promise.all(tasks);
      const sent = mail.findLast(message => message.template === "password_reset");
      // Hashing the password can take longer than the hook may run, so it finishes before the approval starts
      // and the reset waits at its transaction.
      let release, hashed;
      const gate = new Promise(resolve => { release = resolve; });
      const ready = new Promise(resolve => { hashed = resolve; });
      hold = () => { hold = undefined; hashed(); return gate; };
      const reset = outside.resetPassword(sent.variables.token, "another correct horse battery");
      reset.catch(() => {});
      await Promise.race([ready, reset]);
      end = () => { release(); return reset; };
    }
    const pid = await backend(other);
    assert.equal((await device.approve()).status, "approved");
    await ended;
    assert.equal(waited, true);
    await rejected(outside.session(device.account.accessToken), "invalid_token", 401);
    if (name === "password reset") await rejected(device.poll(), "access_denied", 400);
  });
}

test("an account cannot be disabled while a hook decides issuance", {skip: !url, timeout: 120000}, async t => {
  const other = await otherConnection(t), monitor = await otherConnection(t);
  const pid = await backend(other);
  let waited, disabled, issuing = false;
  const device = await guardedDevice(t, {async deviceAuthorizing(tx, user) {
    if (!issuing) return;
    disabled = other.query("UPDATE public.app_auth_users SET disabled_at = now() WHERE id = $1", [user.id]);
    waited = await waitsForLock(monitor, pid, disabled);
  }});
  assert.equal((await device.approve()).status, "approved");
  issuing = true;
  const tokens = await device.poll();
  await disabled;
  assert.equal(waited, true, "disabling must wait for the issuance");
  await rejected(device.auth.session(tokens.accessToken), "invalid_token", 401);
});

for (const [name, code, during] of [
  ["disables the account", "access_denied", (tx, user) => tx.query("UPDATE public.app_auth_users SET disabled_at = now() WHERE id = $1", [user.id])],
  ["outlives the device code", "expired_token", (tx, user, device) => { for (let step = 0; step < 121; step++) device.wait(); }],
]) {
  test("a hook that " + name + " gets no session", {skip: !url, timeout: 120000}, async t => {
    let issuing = false;
    const device = await guardedDevice(t, {async deviceAuthorizing(tx, user) {
      if (issuing) await during(tx, user, device);
    }});
    assert.equal((await device.approve()).status, "approved");
    const approved = await device.state();
    issuing = true;
    await rejected(device.poll(), code, 400);
    assert.deepEqual(await device.state(), approved);
  });
}

test("issuance locks the account before the device request", {skip: !url, timeout: 120000}, async t => {
  const other = await otherConnection(t), monitor = await otherConnection(t);
  const device = await guardedDevice(t, {});
  assert.equal((await device.approve()).status, "approved");
  const pid = await backend(device.port);
  let polling;
  // Another writer holds the account, as a sign-in merge does before it touches device requests.
  await other.transaction(async tx => {
    await tx.query("UPDATE public.app_auth_users SET session_version = session_version WHERE id = $1", [device.user.id]);
    polling = device.poll();
    polling.catch(() => {});
    assert.equal(await waitsForLock(monitor, pid, polling), true, "issuance must wait for the account");
    await tx.query("SELECT id FROM public.app_auth_device_requests WHERE device_code_hash = $1 FOR UPDATE NOWAIT",
      [hashToken(device.started.deviceCode)]);
  });
  assert.equal((await polling).userId, device.user.id);
});

test("the request row id never leaves the server", {skip: !url, timeout: 120000}, async t => {
  const {invokeRuntime} = await import("../dist/auth/host.js");
  let mode = "pass";
  const device = await guardedDevice(t, {async deviceAuthorizing() {
    if (mode === "throw") throw new Error("account lookup failed");
    if (mode === "reject") return {reject: "This account is suspended."};
  }});
  const [{id}] = await device.port.query("SELECT id FROM public.app_auth_device_requests WHERE device_code_hash = $1",
    [hashToken(device.started.deviceCode)]);
  const seen = [];
  t.mock.method(console, "error", (...parts) => seen.push(parts.join(" ")));
  const record = async work => {
    try { seen.push(JSON.stringify(await work)); }
    catch (error) { seen.push(JSON.stringify(error), String(error.stack)); }
  };
  const call = (operation, input) => record(invokeRuntime(device.auth, "auth." + operation + "_device_authorization", input,
    new Request("https://app.example.test/auth", {method: "POST"}), {protected: false, callerIp: callerId(), invoke() {}}));
  await record(device.auth.describeDeviceAuthorization(device.started.userCode, undefined, device.user));
  await call("describe", {user_code: device.started.userCode});
  await call("poll", {device_code: device.started.deviceCode});
  mode = "throw";
  await record(device.approve());
  mode = "pass";
  await record(device.approve());
  mode = "reject";
  device.wait();
  await call("poll", {device_code: device.started.deviceCode});
  await call("poll", {device_code: device.started.deviceCode});
  assert.ok(seen.length >= 7);
  assert.equal(seen.join("\n").includes(id), false);
});

test("an approval value matches only its own device code, request and account", () => {
  const mine = {deviceCodeHash: hashToken(randomToken()), requestId: randomUUID(), userId: randomUUID()};
  const value = deviceApprovalToken(mine.deviceCodeHash, mine.requestId, mine.userId);
  assert.equal(verifyDeviceApprovalToken(mine.deviceCodeHash, mine.requestId, mine.userId, value), true);
  for (const [field, other] of [["deviceCodeHash", hashToken(randomToken())], ["requestId", randomUUID()], ["userId", randomUUID()]]) {
    const changed = {...mine, [field]: other};
    assert.notEqual(deviceApprovalToken(changed.deviceCodeHash, changed.requestId, changed.userId), value, field);
    assert.equal(verifyDeviceApprovalToken(changed.deviceCodeHash, changed.requestId, changed.userId, value), false, field);
  }
});

test("the commit itself refuses a forged approval value and an ended session", async () => {
  const now = Date.parse("2026-12-20T00:00:00.000Z");
  const store = memoryDeviceStore();
  const flows = createMemoryFlows(store, () => now);
  const alice = store.addUser(randomUUID(), "alice@example.test");
  const session = store.addSession(randomUUID(), alice.id, new Date(now).toISOString());
  const user = {id: alice.id, sessionId: session.id, authenticatedAt: session.authenticatedAt};
  const started = await flows.startDevice({}, "198.51.100.3");
  const {approvalToken} = await flows.describeDevice(started.userCode, undefined, alice.id);
  const candidate = await flows.prepareDeviceApproval(user, started.userCode, approvalToken);
  await rejected(flows.commitDeviceApproval(store, user, candidate, randomToken()), "device_account_mismatch", 409);
  // A value issued to the session's account does not let the caller approve under another name.
  const bob = store.addUser(randomUUID(), "bob@example.test");
  const bobSession = store.addSession(randomUUID(), bob.id, new Date(now).toISOString());
  const bobValue = (await flows.describeDevice(started.userCode, undefined, bob.id)).approvalToken;
  await rejected(flows.commitDeviceApproval(store, {...user, sessionId: bobSession.id}, candidate, bobValue), "device_account_mismatch", 409);
  for (const ended of [{revokedAt: new Date(now).toISOString()}, {expiresAt: new Date(now).toISOString()}]) {
    store.sessions.set(session.id, {...session, ...ended});
    await rejected(flows.commitDeviceApproval(store, user, candidate, approvalToken), "invalid_token", 401);
    await rejected(flows.lockSessionUser(store, session.id), "invalid_token", 401);
  }
  assert.equal(store.requests.get(candidate.id).status, "pending");
});

// An application decides suspension from its own rows. This table stands in for them and is dropped afterwards,
// so the migration plans that later share the database never see it.
async function suspendableApplication(t) {
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url);
  const table = "public.verify_accounts_" + randomUUID().replaceAll("-", "");
  await port.query(`CREATE TABLE ${table} (user_id uuid PRIMARY KEY, suspended boolean NOT NULL)`, []);
  t.after(async () => {
    // Closed first: a query here would queue behind a transaction that never ends, and so would the drop behind
    // its lock. Closing does not wait, and ends that transaction.
    await port.close();
    const cleanup = createPostgresPort(url);
    try { await cleanup.query(`DROP TABLE ${table}`, []); }
    finally { await cleanup.close(); }
  });
  const mail = [], tasks = [];
  const auth = new Auth(port, [], Date.now, {}, {deviceVerificationBase: "https://app.example.test",
    email: {verification: "off"}, async sendMailTemplate(input) { mail.push(input); }},
    {waitUntil(work) { tasks.push(work); }, createPort(signal) { return createPostgresPort(url, signal); }});
  t.after(async () => { await Promise.all(tasks); });
  const setSuspended = (db, id, suspended) => db.query(`INSERT INTO ${table} (user_id, suspended) VALUES ($1, $2)
    ON CONFLICT (user_id) DO UPDATE SET suspended = EXCLUDED.suspended`, [id, suspended]);
  const suspended = async id => (await port.query(`SELECT suspended FROM ${table} WHERE user_id = $1`, [id]))[0]?.suspended === true;
  // Calls that join a transaction of `port` come from an Auth on another connection. One that ignored the handle
  // would then commit on its own and fail an assertion, instead of waiting for the transaction around it.
  const revoker = new Auth(await otherConnection(t));
  const suspend = id => port.transaction(async tx => {
    await revoker.revokeUserSessions(id, tx);
    await setSuspended(tx, id, true);
  });
  const account = async () => {
    const email = randomUUID() + "@example.test";
    const browser = await auth.signup(email, password, "", "browser");
    return {email, id: browser.id, browser, native: await auth.signin(email, password)};
  };
  const approvedDevice = async owner => {
    const session = await auth.session(owner.browser.credential, "browser");
    const started = await auth.startDeviceAuthorization({}, callerId());
    const {approvalToken} = await auth.describeDeviceAuthorization(started.userCode, undefined, session);
    await auth.approveDeviceAuthorization(session, started.userCode, approvalToken);
    return started;
  };
  const resetPassword = async (owner, next) => {
    await auth.requestPasswordReset(owner.email);
    await Promise.all(tasks);
    const sent = mail.findLast(message => message.to === owner.email && message.template === "password_reset");
    await auth.resetPassword(sent.variables.token, next);
  };
  return {port, auth, revoker, setSuspended, suspended, suspend, account, approvedDevice, resetPassword, mail, tasks};
}

/** Names the credentials that still work. A refusal other than an authentication one fails the test. */
async function stillAccepted(uses) {
  const accepted = [];
  for (const [name, use] of Object.entries(uses)) {
    try { await use(); accepted.push(name); }
    catch (error) { if (!(error instanceof AuthError) || error.status !== 401) throw error; }
  }
  return accepted;
}

test("credentials issued before a suspension stay refused after it is lifted", {skip: !url, timeout: 120000}, async t => {
  const app = await suspendableApplication(t);
  const owner = await app.account();
  const device = await app.auth.pollDeviceAuthorization((await app.approvedDevice(owner)).deviceCode);
  const approved = await app.approvedDevice(owner);
  const bystander = await app.account();
  const browserSession = await app.auth.session(owner.browser.credential, "browser");
  const nativeSession = await app.auth.session(owner.native.accessToken);
  await app.auth.revalidateSession(browserSession.sessionId, owner.id, "browser");
  await app.auth.revalidateSession(nativeSession.sessionId, owner.id);

  await app.suspend(owner.id);
  await app.setSuspended(app.port, owner.id, false);

  assert.deepEqual(await stillAccepted({
    "browser session": () => app.auth.session(owner.browser.credential, "browser"),
    "native access token": () => app.auth.session(owner.native.accessToken),
    "native refresh token": () => app.auth.refresh(owner.native.refreshToken),
    "device access token": () => app.auth.session(device.accessToken),
    "device refresh token": () => app.auth.refresh(device.refreshToken),
    "browser connection": () => app.auth.revalidateSession(browserSession.sessionId, owner.id, "browser"),
    "native connection": () => app.auth.revalidateSession(nativeSession.sessionId, owner.id),
  }), []);
  await rejected(app.auth.pollDeviceAuthorization(approved.deviceCode), "access_denied", 400);
  assert.equal((await app.auth.session(bystander.native.accessToken)).id, bystander.id, "another account keeps its sessions");

  // Signing in again works on every transport, including a new device sign-in.
  const browser = await app.auth.signin(owner.email, password, "browser");
  assert.equal((await app.auth.session(browser.credential, "browser")).id, owner.id);
  const native = await app.auth.signin(owner.email, password);
  assert.equal((await app.auth.session((await app.auth.refresh(native.refreshToken)).accessToken)).id, owner.id);
  const again = await app.auth.pollDeviceAuthorization((await app.approvedDevice({...owner, browser})).deviceCode);
  assert.equal((await app.auth.session(again.accessToken)).id, owner.id);
});

test("a device approved before a password reset gets no session", {skip: !url, timeout: 120000}, async t => {
  const app = await suspendableApplication(t);
  const owner = await app.account();
  const started = await app.approvedDevice(owner);
  const status = async () => (await app.port.query(
    "SELECT status FROM public.app_auth_device_requests WHERE device_code_hash = $1", [hashToken(started.deviceCode)]))[0].status;
  assert.equal(await status(), "approved");
  await app.resetPassword(owner, "another correct horse battery");
  assert.equal(await status(), "denied", "the reset cancels the approval with the sessions");
  await rejected(app.auth.pollDeviceAuthorization(started.deviceCode), "access_denied", 400);
  // Nothing brings the cancelled approval back, and the new password still signs a new device in.
  await rejected(app.auth.pollDeviceAuthorization(started.deviceCode), "access_denied", 400);
  const native = await app.auth.signin(owner.email, "another correct horse battery");
  assert.equal((await app.auth.session(native.accessToken)).id, owner.id);
  const browser = await app.auth.signin(owner.email, "another correct horse battery", "browser");
  const again = await app.auth.pollDeviceAuthorization((await app.approvedDevice({...owner, native, browser})).deviceCode);
  assert.equal((await app.auth.session(again.accessToken)).id, owner.id);
});

test("a password reset asked for before the account was disabled is refused and changes nothing", {skip: !url, timeout: 120000}, async t => {
  const app = await suspendableApplication(t);
  const owner = await app.account();
  const started = await app.approvedDevice(owner);
  const account = async () => (await app.port.query(
    "SELECT password_hash, session_version FROM public.app_auth_users WHERE id = $1", [owner.id]))[0];
  const disable = value => app.port.query(`UPDATE public.app_auth_users SET disabled_at = ${value} WHERE id = $1`, [owner.id]);
  const approval = async () => (await app.port.query(
    "SELECT status FROM public.app_auth_device_requests WHERE device_code_hash = $1", [hashToken(started.deviceCode)]))[0].status;
  await app.auth.requestPasswordReset(owner.email);
  await Promise.all(app.tasks);
  const sent = app.mail.findLast(message => message.to === owner.email && message.template === "password_reset");
  const before = await account();
  assert.equal(await approval(), "approved");

  await disable("now()");
  await rejected(app.auth.resetPassword(sent.variables.token, "another correct horse battery"), "invalid_token", 400);
  assert.deepEqual(await account(), before);
  assert.equal(await approval(), "approved");

  // The token was neither used nor replaced, so it still serves once the account is enabled again.
  await disable("NULL");
  await app.auth.resetPassword(sent.variables.token, "another correct horse battery");
  const after = await account();
  assert.equal(after.session_version, before.session_version + 1);
  assert.notEqual(after.password_hash, before.password_hash);
  await rejected(app.auth.pollDeviceAuthorization(started.deviceCode), "access_denied", 400);
});

test("a revocation is saved or rolled back with the application's own change", {skip: !url, timeout: 120000}, async t => {
  const app = await suspendableApplication(t);
  const owner = await app.account();
  const approved = await app.approvedDevice(owner);
  const version = async () => (await app.port.query("SELECT session_version FROM public.app_auth_users WHERE id = $1", [owner.id]))[0].session_version;
  const before = await version();

  await assert.rejects(app.port.transaction(async tx => {
    await app.setSuspended(tx, owner.id, true);
    await app.revoker.revokeUserSessions(owner.id, tx);
    throw new Error("the application gives up");
  }), /gives up/);
  assert.equal(await app.suspended(owner.id), false);
  assert.equal(await version(), before);
  // The root handle is not a transaction, so nothing is written through it.
  await assert.rejects(app.auth.revokeUserSessions(owner.id, app.port), /open transaction/);
  assert.equal(await version(), before);
  assert.equal((await app.auth.session(owner.native.accessToken)).id, owner.id);
  const device = await app.auth.pollDeviceAuthorization(approved.deviceCode);
  assert.equal((await app.auth.session(device.accessToken)).id, owner.id);

  // An unknown user is an error, so a mistyped id does not leave the application's mark behind.
  const unknown = randomUUID();
  await rejected(app.port.transaction(async tx => {
    await app.setSuspended(tx, unknown, true);
    await app.revoker.revokeUserSessions(unknown, tx);
  }), "not_found", 404);
  assert.equal(await app.suspended(unknown), false);
  await rejected(app.auth.revokeUserSessions(unknown), "not_found", 404);
  await rejected(app.auth.revokeUserSessions("someone@example.test"), "invalid_input", 400);
  await rejected(app.auth.revokeUserSessions(undefined), "invalid_input", 400);

  await app.suspend(owner.id);
  assert.equal(await app.suspended(owner.id), true);
  await rejected(app.auth.session(owner.native.accessToken), "invalid_token", 401);
});

test("a failed session version write is reported as that failure, in and outside a transaction", {skip: !url, timeout: 120000}, async t => {
  const app = await suspendableApplication(t);
  const owner = await app.account();
  const approved = await app.approvedDevice(owner);
  const version = async () => (await app.port.query("SELECT session_version FROM public.app_auth_users WHERE id = $1", [owner.id]))[0].session_version;
  const before = await version();
  const failure = Object.assign(new Error("connection to db.internal.example lost"), {code: "08006"});
  // Only the statement that raises the session version fails, on whichever connection runs it.
  let broken = true;
  const held = await otherConnection(t);
  const through = connection => async (sql, parameters) => {
    if (broken && /^update "public"\."app_auth_users" set "session_version"/.test(sql)) throw failure;
    return connection.query(sql, parameters);
  };
  const intercept = connection => ({transaction: connection.transaction, query: through(connection)});
  const revoker = new Auth({...held, query: through(held), transaction: work => held.transaction(tx => work(intercept(tx)))});

  await assert.rejects(revoker.revokeUserSessions(owner.id), error => error === failure);
  await assert.rejects(held.transaction(async tx => {
    await app.setSuspended(tx, owner.id, true);
    await revoker.revokeUserSessions(owner.id, intercept(tx));
  }), error => error === failure);
  // Nothing was written, and the application's own change went with it.
  assert.equal(await app.suspended(owner.id), false);
  assert.equal(await version(), before);
  assert.equal((await app.auth.session(owner.native.accessToken)).id, owner.id);

  // A missing account is still told apart once the statement runs.
  broken = false;
  await rejected(revoker.revokeUserSessions(randomUUID()), "not_found", 404);
  await revoker.revokeUserSessions(owner.id);
  assert.equal(await version(), before + 1);
  await rejected(app.auth.pollDeviceAuthorization(approved.deviceCode), "access_denied", 400);
});

test("revoking works outside a transaction, again, and on a disabled account", {skip: !url, timeout: 120000}, async t => {
  const app = await suspendableApplication(t);
  const owner = await app.account();
  const started = await app.approvedDevice(owner);
  const disable = value => app.port.query(`UPDATE public.app_auth_users SET disabled_at = ${value} WHERE id = $1`, [owner.id]);
  await disable("now()");
  await app.auth.revokeUserSessions(owner.id);
  await app.auth.revokeUserSessions(owner.id);
  await app.auth.revokeUserSessions(owner.id.toUpperCase());
  await disable("NULL");
  assert.deepEqual(await stillAccepted({
    "browser session": () => app.auth.session(owner.browser.credential, "browser"),
    "native access token": () => app.auth.session(owner.native.accessToken),
    "native refresh token": () => app.auth.refresh(owner.native.refreshToken),
  }), []);
  // Enabling the account again brings back neither the sessions nor the device sign-in it approved.
  await rejected(app.auth.pollDeviceAuthorization(started.deviceCode), "access_denied", 400);
  const native = await app.auth.signin(owner.email, password);
  assert.equal((await app.auth.session(native.accessToken)).id, owner.id);
  const browser = await app.auth.signin(owner.email, password, "browser");
  const again = await app.auth.pollDeviceAuthorization((await app.approvedDevice({...owner, native, browser})).deviceCode);
  assert.equal((await app.auth.session(again.accessToken)).id, owner.id);
});

/** Holds the caller after its first matching statement, inside or outside a transaction, until released. */
function pausing(port, pattern) {
  let reach, release, held = false;
  const reached = new Promise(resolve => { reach = resolve; });
  const gate = new Promise(resolve => { release = resolve; });
  const through = connection => async (sql, parameters) => {
    const rows = await connection.query(sql, parameters);
    if (!held && pattern.test(sql)) { held = true; reach(); await gate; }
    return rows;
  };
  return {reached, release, port: {
    query: through(port),
    transaction: work => port.transaction(tx => work({transaction: tx.transaction, query: through(tx)})),
  }};
}

const reachedPause = (gate, work) => Promise.race([gate.reached,
  work.then(() => { throw new Error("the pause point was never reached"); })]);

// Every way to get or extend a session, each paused after the statement that decides what it issues.
const issuers = [
  {name: "a password sign-in", pauseAfter: /insert into "public"\."app_auth_sessions"/, blocks: true,
    prepare: async ({account}) => auth => auth.signin(account.email, password), refusal: ["invalid_credentials", 401]},
  {name: "a refresh", pauseAfter: /from "public"\."app_auth_users"/, blocks: false,
    prepare: async ({account}) => auth => auth.refresh(account.native.refreshToken)},
  {name: "an identity sign-in", pauseAfter: /from "public"\."app_auth_users"/, blocks: false,
    prepare: async ({auth, provider}) => {
      await auth.signinIdentity(provider.id, provider.subject);
      return racer => racer.signinIdentity(provider.id, provider.subject);
    }},
  // The exchange first records its attempt outside any transaction; the revocation opens after that.
  {name: "a device token exchange", pauseAfter: /insert into "public"\."app_auth_sessions"/, blocks: true,
    openAfter: /^update "public"\."app_auth_device_requests" set "last_polled_at"/,
    prepare: async ({account, approve}) => {
      const started = await approve(account);
      return auth => auth.pollDeviceAuthorization(started.deviceCode);
    }, refusal: ["access_denied", 400]},
];

async function racing(t, pauseAfter) {
  const app = await suspendableApplication(t);
  const subject = randomUUID(), email = subject + "@example.test";
  const provider = {id: "directory", subject, async verify() { return {subject, verifiedEmail: email}; }};
  const other = await otherConnection(t), monitor = await otherConnection(t), held = await otherConnection(t);
  const gate = pauseAfter && pausing(held, pauseAfter);
  const options = {deviceVerificationBase: "https://app.example.test"};
  return {auth: new Auth(app.port, [provider], Date.now, {}, options), provider, gate, monitor, other,
    base: app, account: await app.account(),
    racer: new Auth(gate ? gate.port : held, [provider], Date.now, {}, options), pid: await backend(held)};
}

const refusedAfterwards = async (auth, tokens) => assert.deepEqual(await stillAccepted({
  "access token": () => auth.session(tokens.accessToken),
  "refresh token": () => auth.refresh(tokens.refreshToken),
}), []);

for (const issuer of issuers) {
  test(issuer.name + " that is under way does not survive a revocation", {skip: !url, timeout: 120000}, async t => {
    const race = await racing(t, issuer.pauseAfter);
    const start = await issuer.prepare({...race, approve: race.base.approvedDevice});
    const issuing = start(race.racer);
    issuing.catch(() => {});
    await reachedPause(race.gate, issuing);
    const revokerPid = await backend(race.other);
    const revoking = new Auth(race.other).revokeUserSessions((await userOf(race, issuer)).id);
    revoking.catch(() => {});
    try {
      // An issuance that holds the account makes the revocation wait; one that does not is stamped with the old version.
      if (issuer.blocks) assert.equal(await waitsForLock(race.monitor, revokerPid, revoking), true);
      else await revoking;
    } finally { race.gate.release(); }
    const tokens = await issuing;
    await revoking;
    await refusedAfterwards(race.auth, tokens);
  });

  test(issuer.name + " that meets an open revocation gets nothing usable", {skip: !url, timeout: 120000}, async t => {
    const race = await racing(t, issuer.openAfter);
    const start = await issuer.prepare({...race, approve: race.base.approvedDevice});
    const {id} = await userOf(race, issuer);
    let issuing;
    const begin = () => {
      issuing = start(race.racer);
      issuing.catch(() => {});
    };
    if (issuer.openAfter) {
      begin();
      await reachedPause(race.gate, issuing);
    }
    await race.other.transaction(async tx => {
      await race.base.revoker.revokeUserSessions(id, tx);
      if (issuer.openAfter) race.gate.release();
      else begin();
      if (issuer.blocks) assert.equal(await waitsForLock(race.monitor, race.pid, issuing), true);
      else await issuing;
    });
    if (issuer.refusal) await rejected(issuing, ...issuer.refusal);
    else await refusedAfterwards(race.auth, await issuing);
  });
}

test("a poll that arrives during an open revocation gets no session then or later", {skip: !url, timeout: 120000}, async t => {
  const race = await racing(t);
  const started = await race.base.approvedDevice(race.account);
  let polling;
  await race.other.transaction(async tx => {
    await race.base.revoker.revokeUserSessions(race.account.id, tx);
    polling = race.racer.pollDeviceAuthorization(started.deviceCode);
    polling.catch(() => {});
    assert.equal(await waitsForLock(race.monitor, race.pid, polling), true);
  });
  // It waited for the request row, so it could not record its attempt; the next poll learns the outcome.
  await rejected(polling, "slow_down", 400);
  await rejected(race.racer.pollDeviceAuthorization(started.deviceCode), "access_denied", 400);
});

/** The identity sign-in creates its own account; every other issuer acts on the password account. */
async function userOf(race, issuer) {
  if (issuer.name !== "an identity sign-in") return race.account;
  const [row] = await race.monitor.query("SELECT user_id AS id FROM public.app_auth_identities WHERE provider = $1 AND subject = $2",
    [race.provider.id, race.provider.subject]);
  return row;
}

test("a device approval that holds the session is cancelled by the revocation waiting for it", {skip: !url, timeout: 120000}, async t => {
  const race = await racing(t, /^update "public"\."app_auth_device_requests" set/);
  const session = await race.auth.session(race.account.browser.credential, "browser");
  const started = await race.auth.startDeviceAuthorization({}, callerId());
  const {approvalToken} = await race.auth.describeDeviceAuthorization(started.userCode, undefined, session);
  const held = race.racer.approveDeviceAuthorization(session, started.userCode, approvalToken);
  held.catch(() => {});
  await race.gate.reached;
  const revokerPid = await backend(race.other);
  const revoking = new Auth(race.other).revokeUserSessions(race.account.id);
  revoking.catch(() => {});
  try { assert.equal(await waitsForLock(race.monitor, revokerPid, revoking), true); }
  finally { race.gate.release(); }
  assert.equal((await held).status, "approved");
  await revoking;
  await rejected(race.auth.pollDeviceAuthorization(started.deviceCode), "access_denied", 400);
});

test("a device approval that meets an open revocation is refused", {skip: !url, timeout: 120000}, async t => {
  const race = await racing(t);
  const session = await race.auth.session(race.account.browser.credential, "browser");
  const started = await race.auth.startDeviceAuthorization({}, callerId());
  const {approvalToken} = await race.auth.describeDeviceAuthorization(started.userCode, undefined, session);
  let approving;
  await race.other.transaction(async tx => {
    await race.base.revoker.revokeUserSessions(race.account.id, tx);
    approving = race.racer.approveDeviceAuthorization(session, started.userCode, approvalToken);
    approving.catch(() => {});
    assert.equal(await waitsForLock(race.monitor, race.pid, approving), true);
  });
  await rejected(approving, "invalid_token", 401);
  await rejected(race.auth.pollDeviceAuthorization(started.deviceCode), "authorization_pending", 400);
});

// Sign-in locks an account and then an old session, approval the other way round. A revocation must add to
// neither order, so it takes no session lock.
test("a revocation does not wait for a session that another request holds", {skip: !url, timeout: 120000}, async t => {
  const race = await racing(t, /^update "public"\."app_auth_sessions" set "revoked_at"/);
  const session = await race.auth.session(race.account.browser.credential, "browser");
  const started = await race.auth.startDeviceAuthorization({}, callerId());
  const {approvalToken} = await race.auth.describeDeviceAuthorization(started.userCode, undefined, session);
  // Paused with the session row locked and the account row not yet locked.
  const approving = race.racer.approveDeviceAuthorization(session, started.userCode, approvalToken);
  approving.catch(() => {});
  await reachedPause(race.gate, approving);
  const revokerPid = await backend(race.other);
  const revoking = new Auth(race.other).revokeUserSessions(race.account.id);
  revoking.catch(() => {});
  try { assert.equal(await waitsForLock(race.monitor, revokerPid, revoking), false); }
  finally { race.gate.release(); }
  await revoking;
  await rejected(approving, "invalid_token", 401);
});
