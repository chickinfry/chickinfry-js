import assert from "node:assert/strict";
import test from "node:test";
import { createServer } from "node:http";
import { randomUUID, generateKeyPairSync, createHash } from "node:crypto";
import { Auth, AuthError } from "../dist/auth/runtime.js";
import { pkceChallenge } from "../dist/auth/oauth.js";
import { handleOAuthRoute, invokeAuth, browserRequest } from "../dist/auth/router.js";
import { authMailerWithIssuance } from "../dist/auth/private/mail-issuance.js";
const url = process.env.CHIK_TEST_DATABASE_URL;
const PK = generateKeyPairSync("rsa", {modulusLength: 2048});
const pubJwk = PK.publicKey.export({format: "jwk"});
async function sign(payload){
  const {SignJWT} = await import("jose");
  const now = Math.floor(Date.now()/1000);
  // jose SignJWT from private key imported via jwk
  const {importJWK} = await import("jose");
  const priv = PK.privateKey.export({format: "jwk"});
  const key = await importJWK(priv, "RS256");
  return new SignJWT({...payload, iat: now, exp: now+600}).setProtectedHeader({alg:"RS256", kid:"test1"}).sign(key);
}
function mockServer(state){
  return createServer(async (req,res)=>{
    const u = new URL(req.url, "http://localhost");
    res.setHeader("content-type","application/json");
    if(u.pathname==="/jwks" && state.jwksStatus){ res.statusCode=state.jwksStatus; res.end("{}"); return; }
    if(u.pathname==="/jwks"){ res.end(JSON.stringify({keys:[{...pubJwk, kid:"test1", alg:"RS256", use:"sig"}]})); return; }
    if(u.pathname==="/token" && req.method==="POST"){
      let b=""; req.on("data",c=>b+=c); req.on("end", async ()=>{
        const p=new URLSearchParams(b);
        const expected = createHash("sha256").update(p.get("code_verifier")||"").digest("base64url");
        if(state.expectedChallenge && expected!==state.expectedChallenge){ res.statusCode=400; res.end(JSON.stringify({error:"bad_verifier"})); return; }
        if(p.get("code")!=="goodcode"){ res.statusCode=400; res.end(JSON.stringify({error:"bad_code"})); return; }
        if(state.provider==="google"){ const id = await sign(state.googlePayload); res.end(JSON.stringify({access_token:"at", id_token:id})); }
        else res.end(JSON.stringify({access_token:"at"}));
      }); return; }
    if(u.pathname==="/user"){ res.end(JSON.stringify(state.githubUser)); return; }
    if(u.pathname==="/emails"){ res.end(JSON.stringify(state.githubEmails)); return; }
    if(u.pathname==="/userinfo"){ res.end(JSON.stringify(state.googlePayload)); return; }
    res.statusCode=404; res.end("{}");
  });
}
async function listen(s){ await new Promise(r=>s.listen(0,"127.0.0.1",r)); return "http://127.0.0.1:"+s.address().port; }
const clientVerifier = "client-verifier-0123456789abcdefghijklmnop";
const clientChallenge = pkceChallenge(clientVerifier);
const requestOrigin = "https://api.example.test";
const codeIn = mail => mail.text.match(/(\d{3}) (\d{3})/).slice(1).join("");
async function openPort(t, address = url) {
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(address);
  t.after(() => port.close());
  return port;
}
/** One provider account signing in to one project through the mock provider server. */
async function oauthClient(t, port, {provider, email, subject = randomUUID(), verified = true}, {hooks = {}, options = {}, oauth = {}, identityProviders = [], cleanup, mfa} = {}) {
  const numericSubject = parseInt(subject.slice(0, 8), 16);
  const state = provider === "google"
    ? {provider, googlePayload: {sub: subject, email, email_verified: verified, iss: "https://accounts.google.com", aud: "cid", nonce: ""}}
    : {provider, githubUser: {id: numericSubject, email: null}, githubEmails: [{email, primary: true, verified}]};
  const server = mockServer(state), base = await listen(server);
  t.after(() => server.close());
  const auth = new Auth(port, identityProviders, Date.now, hooks, {...options, oauth: {origins: ["https://app.example.test"], projectId: randomUUID(), ...oauth,
    providers: {[provider]: {clientId: "cid", clientSecret: "sec", tokenUrl: base + "/token", jwksUrl: base + "/jwks", userinfoUrl: base + "/user", emailsUrl: base + "/emails"}}}}, cleanup, mfa);
  const start = async (input = {}) => {
    const started = await auth.startOAuth(provider, {requestUrl: requestOrigin + "/auth/signin/" + provider, transport: "browser", ...input});
    const target = new URL(started.redirectUrl);
    state.expectedChallenge = target.searchParams.get("code_challenge");
    if (provider === "google") state.googlePayload.nonce = target.searchParams.get("nonce");
    return started;
  };
  const finish = started => auth.handleOAuthCallback(provider, {code: "goodcode", state: started.state, cookieState: started.state, requestUrl: requestOrigin + "/auth/callback/" + provider});
  return {auth, state, start, finish, subject: provider === "google" ? subject : String(numericSubject), signIn: async input => finish(await start(input))};
}
/** Someone else registers the owner's address and links a provider; the owner then signs in with Google. */
async function preparedTakeover(t, port, options = {}, ownerPort = port) {
  const email = "takeover-" + randomUUID() + "@example.test";
  options = {...options, options: {deviceVerificationBase: "https://app.example.test"}};
  const squatter = await oauthClient(t, port, {provider: "github", email}, options);
  const account = await squatter.auth.signup(email, "correct-horse-123");
  await port.query("insert into app_auth_identities(provider,subject,user_id,email,email_verified,profile) values('github',$1,$2,$3,false,'{}'::jsonb)", [squatter.subject, account.userId, email]);
  const owner = await oauthClient(t, ownerPort, {provider: "google", email}, options);
  return {squatter, account, owner};
}
/** Runs interrupt once, right after the first statement matching the pattern returns. */
function interruptAfter(port, pattern, interrupt) {
  let pending = true;
  const wrap = target => ({
    async query(sql, parameters) {
      const rows = await target.query(sql, parameters);
      if (pending && pattern.test(sql)) { pending = false; await interrupt(); }
      return rows;
    },
    transaction: work => target.transaction(inner => work(wrap(inner))),
  });
  return wrap(port);
}
/** Ages the last send of an email-code attempt so that a resend is due. */
const passResendInterval = (port, attempt) => port.query(
  "update app_auth_flow_states set nonce=jsonb_set(nonce::jsonb, '{lastSentAt}', '1')::text where kind='oauth_email' and state_hash=$1",
  [createHash("sha256").update(attempt).digest("hex")]);
/** Sets a new password the way the owner of the address does, then signs in with it. */
async function resetByMail(auth, mails, email, password) {
  await auth.requestPasswordReset(email);
  await new Promise(resolve => setImmediate(resolve));
  const address = mails.at(-1).text.split("\n").find(line => line.startsWith("https://"));
  await auth.resetPassword(new URLSearchParams(new URL(address).hash.slice(1)).get("token"), password);
  return auth.signin(email, password);
}
const rejectsWith = (work, code) => assert.rejects(work, error => error instanceof AuthError && error.code === code);
test("oauth starts share a caller budget across providers and ignore forwarded headers", {skip: !url}, async t => {
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url);
  t.after(() => port.close());
  const auth = new Auth(port, [], Date.now, {}, {lookupEnv: name => name.startsWith("AUTH_GOOGLE_") || name.startsWith("AUTH_GITHUB_") ? "test" : undefined,
    oauth: {providers: {github: {}, google: {}}, origins: ["https://app.example.test"]}});
  const address = () => "2001:db8::" + randomUUID().slice(0, 8).match(/.{4}/g).join(":");
  const caller = address();
  const start = (provider, ip) => handleOAuthRoute(auth, new Request("https://api.example.test/auth/signin/" + provider,
    {headers: {"x-forwarded-for": address()}}), ip);
  // More people than a device-start budget allows can sign in from one office address.
  for (let i = 0; i < 12; i++) assert.equal((await start("github", caller)).status, 302);
  await port.query("update app_auth_rate_limits set attempt_count=600 where action='oauth_start' and key_hash=$1", [createHash("sha256").update("ip:" + caller).digest("hex")]);
  await assert.rejects(start("google", caller), e => e.code === "rate_limited" && e.status === 429);
  assert.equal((await start("google", address())).status, 302);
  await assert.rejects(auth.startOAuth("google", {requestUrl: "https://api.example.test/auth/signin/google"}),
    e => e.code === "invalid_input");
});
test("oauth google happy path, merge takeover, csrf, expiry, redirect rejection", {skip: !url}, async (t)=>{
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url); t.after(()=>port.close());
  const email = "oauth-"+randomUUID()+"@example.test";
  const state = {provider:"google", expectedChallenge:null, googlePayload:{sub:"g-"+randomUUID(), email, email_verified:true, iss:"https://accounts.google.com", aud:"cid", nonce:""}};
  const srv = mockServer(state); const base = await listen(srv); t.after(()=>srv.close());
  const hooks=[];
  const auth = new Auth(port, [], Date.now, {async creating(_tx,user){hooks.push(["creating",user.email]);}, async committed(user){hooks.push(["created",user.email]);}}, {oauth:{origins:["https://app.example.test"], projectId: randomUUID(), providers:{google:{clientId:"cid", clientSecret:"sec", tokenUrl: base+"/token", jwksUrl: base+"/jwks", issuer:"https://accounts.google.com", authorizationUrl: "https://accounts.google.com/o/oauth2/v2/auth"}}}});
  // redirect rejection
  await assert.rejects(auth.startOAuth("google", {redirectTo:"https://evil.example/phish", requestUrl:"https://api.example.test/auth/signin/google"}), (e)=>e.code==="origin_denied");
  const started = await auth.startOAuth("google", {redirectTo:"https://app.example.test/welcome", requestUrl:"https://api.example.test/auth/signin/google", transport:"browser"});
  assert.ok(started.cookie.includes("__Host-chik_oauth_")); assert.ok(started.cookie.includes("SameSite=Lax"));
  const authUrl = new URL(started.redirectUrl); state.expectedChallenge = authUrl.searchParams.get("code_challenge");
  state.googlePayload.nonce = authUrl.searchParams.get("nonce");
  assert.equal(authUrl.searchParams.get("response_type"), "code");
  assert.equal(authUrl.searchParams.get("scope"), "openid email"); assert.equal(authUrl.searchParams.get("code_challenge_method"), "S256");
  // CSRF mismatch
  await assert.rejects(auth.handleOAuthCallback("google", {code:"goodcode", state: started.state, cookieState:"wrong", requestUrl:"https://api.example.test/auth/callback/google"}), (e)=>e.code==="invalid_state");
  const cb = await auth.handleOAuthCallback("google", {code:"goodcode", state: started.state, cookieState: started.state, requestUrl:"https://api.example.test/auth/callback/google"});
  assert.equal(cb.kind,"session"); assert.ok(cb.exchangeCode); assert.equal(cb.redirectTo,"https://app.example.test/welcome");
  assert.deepEqual(hooks.map(h=>h[0]), ["creating","created"]);
  // reuse state rejected
  await assert.rejects(auth.handleOAuthCallback("google", {code:"goodcode", state: started.state, cookieState: started.state, requestUrl:"https://api.example.test/auth/callback/google"}), (e)=>e.code==="invalid_state");
  // exchange code once
  const tokens = await auth.exchangeOAuthCode(cb.exchangeCode, "browser", "", cb.exchangeBinding); assert.ok(tokens.credential);
  await assert.rejects(auth.exchangeOAuthCode(cb.exchangeCode, "browser"), (e)=>e.code==="invalid_code");
  // Concurrent exchange regression: exchanging the same code twice concurrently must succeed only once.
  const s3 = await auth.startOAuth("google", {requestUrl:"https://api.example.test/auth/signin/google", transport:"browser"});
  state.expectedChallenge = new URL(s3.redirectUrl).searchParams.get("code_challenge");
  state.googlePayload.nonce = new URL(s3.redirectUrl).searchParams.get("nonce");
  const cb3 = await auth.handleOAuthCallback("google", {code:"goodcode", state:s3.state, cookieState:s3.state, requestUrl:"https://api.example.test/auth/callback/google"});
  const concurrent = await Promise.allSettled([auth.exchangeOAuthCode(cb3.exchangeCode,"browser","",cb3.exchangeBinding), auth.exchangeOAuthCode(cb3.exchangeCode,"browser","",cb3.exchangeBinding)]);
  assert.equal(concurrent.filter(r=>r.status==="fulfilled").length, 1);
  assert.equal(concurrent.filter(r=>r.status==="rejected").length, 1);
  // existing verified login (second flow, same subject)
  const s2 = await auth.startOAuth("google", {requestUrl:"https://api.example.test/auth/signin/google", transport:"browser"});
  state.expectedChallenge = new URL(s2.redirectUrl).searchParams.get("code_challenge");
  state.googlePayload.nonce = new URL(s2.redirectUrl).searchParams.get("nonce");
  const cb2 = await auth.handleOAuthCallback("google", {code:"goodcode", state:s2.state, cookieState:s2.state, requestUrl:"https://api.example.test/auth/callback/google"});
  assert.equal(cb2.userId, cb.userId);
  // router route smoke
  const routeRes = await handleOAuthRoute(auth, new Request("https://api.example.test/auth/signin/google"));
  assert.equal(routeRes.status,302); assert.ok(routeRes.headers.get("location")?.includes("accounts.google.com"));
  assert.equal(routeRes.headers.get("cache-control"), "no-store");
  assert.equal(routeRes.headers.get("referrer-policy"), "no-referrer");
});
test("oauth github unverified email rejected from auto-link, then email code path", {skip: !url}, async (t)=>{
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url); t.after(()=>port.close());
  const email = "gh-"+randomUUID()+"@example.test";
  const state = {provider:"github", expectedChallenge:null, githubUser:{id: 700000+Math.floor(Math.random()*100000), email:null}, githubEmails:[{email, primary:true, verified:false}]};
  const srv = mockServer(state); const base = await listen(srv); t.after(()=>srv.close());
  const mails=[];
  const auth = new Auth(port, [], Date.now, {}, {email:{verification:"required"}, mailer:{async send(m){mails.push(m);}}, emailLinkBase:"https://app.example.test", oauth:{origins:["https://app.example.test"], projectId: randomUUID(), providers:{github:{clientId:"cid", clientSecret:"sec", tokenUrl: base+"/token", userinfoUrl: base+"/user", emailsUrl: base+"/emails", authorizationUrl: "https://github.com/login/oauth/authorize"}}}});
  const started = await auth.startOAuth("github", {requestUrl:"https://api.example.test/auth/signin/github", transport:"browser"});
  state.expectedChallenge = new URL(started.redirectUrl).searchParams.get("code_challenge");
  assert.equal(new URL(started.redirectUrl).searchParams.get("scope"), "user:email");
  const cb = await auth.handleOAuthCallback("github", {code:"goodcode", state: started.state, cookieState: started.state, requestUrl:"https://api.example.test/auth/callback/github"});
  assert.equal(cb.kind,"email_code_required"); assert.ok(cb.attempt);
  await new Promise(r=>setTimeout(r,50)); assert.equal(mails.length,1);
  const code = mails[0].text.match(/(\d{3}) (\d{3})/); assert.ok(code); const joined = code[1]+code[2];
  const tokens = await auth.verifyOAuthEmail(cb.attempt, joined, "browser"); assert.ok(tokens.credential);
});
test("oauth email code resend is per-attempt and succeeds after 60s without unique violation", {skip: !url}, async (t)=>{
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url); t.after(()=>port.close());
  const mailsA=[]; const mailsB=[];
  // Drive the email-code path through the mock provider server per user.
  async function startAttempt(mails, subjectId, email){
    const state = {provider:"github", expectedChallenge:null, githubUser:{id: subjectId, email:null}, githubEmails:[{email, primary:true, verified:false}]};
    const srv = mockServer(state); const base = await listen(srv); t.after(()=>srv.close());
    const auth = new Auth(port, [], Date.now, {}, {email:{verification:"required"}, mailer:{async send(m){mails.push(m);}}, emailLinkBase:"https://app.example.test", oauth:{origins:["https://app.example.test"], projectId: randomUUID(), providers:{github:{clientId:"cid", clientSecret:"sec", tokenUrl: base+"/token", userinfoUrl: base+"/user", emailsUrl: base+"/emails", authorizationUrl: "https://github.com/login/oauth/authorize"}}}});
    const started = await auth.startOAuth("github", {requestUrl:"https://api.example.test/auth/signin/github", transport:"browser"});
    state.expectedChallenge = new URL(started.redirectUrl).searchParams.get("code_challenge");
    const cb = await auth.handleOAuthCallback("github", {code:"goodcode", state: started.state, cookieState: started.state, requestUrl:"https://api.example.test/auth/callback/github"});
    assert.equal(cb.kind,"email_code_required");
    return {auth, attempt: cb.attempt};
  }
  const emailA = "resend-a-"+randomUUID()+"@example.test";
  const emailB = "resend-b-"+randomUUID()+"@example.test";
  const a = await startAttempt(mailsA, Math.floor(Math.random()*2000000000), emailA);
  const b = await startAttempt(mailsB, Math.floor(Math.random()*2000000000), emailB);
  await new Promise(r=>setTimeout(r,50));
  assert.equal(mailsA.length,1); assert.equal(mailsB.length,1);
  const codeOf = m => { const mm = m.text.match(/(\d{3}) (\d{3})/); return mm[1]+mm[2]; };
  const codeA1 = codeOf(mailsA[0]);
  // B resends immediately: blocked (<60s) and must not invalidate A's code.
  await b.auth.sendOAuthEmailCode(b.attempt); await new Promise(r=>setTimeout(r,50));
  assert.equal(mailsB.length,1);
  // Once the interval passes B may resend; A's code must survive.
  await passResendInterval(port, b.attempt);
  await b.auth.sendOAuthEmailCode(b.attempt); await new Promise(r=>setTimeout(r,50));
  assert.equal(mailsB.length,2);
  const tokensA = await a.auth.verifyOAuthEmail(a.attempt, codeA1, "browser"); assert.ok(tokensA.credential);
});
test("oauth client PKCE challenge is enforced on exchange and link, never the provider verifier", {skip: !url}, async (t)=>{
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url); t.after(()=>port.close());
  const email = "pkce-"+randomUUID()+"@example.test";
  const state = {provider:"google", expectedChallenge:null, googlePayload:{sub:"g-pkce-"+randomUUID(), email, email_verified:true, iss:"https://accounts.google.com", aud:"cid", nonce:""}};
  const srv = mockServer(state); const base = await listen(srv); t.after(()=>srv.close());
  const auth = new Auth(port, [], Date.now, {}, {oauth:{origins:["https://app.example.test"], projectId: randomUUID(), providers:{google:{clientId:"cid", clientSecret:"sec", tokenUrl: base+"/token", jwksUrl: base+"/jwks", issuer:"https://accounts.google.com", authorizationUrl: "https://accounts.google.com/o/oauth2/v2/auth"}}}});
  const started = await auth.startOAuth("google", {requestUrl:"https://api.example.test/auth/signin/google", codeChallenge: clientChallenge, transport:"native"});
  state.expectedChallenge = new URL(started.redirectUrl).searchParams.get("code_challenge");
  state.googlePayload.nonce = new URL(started.redirectUrl).searchParams.get("nonce");
  const cb = await auth.handleOAuthCallback("google", {code:"goodcode", state: started.state, cookieState: started.state, requestUrl:"https://api.example.test/auth/callback/google"});
  assert.equal(cb.kind,"session");
  await assert.rejects(auth.exchangeOAuthCode(cb.exchangeCode), (e)=>e.code==="invalid_code");
  await assert.rejects(auth.exchangeOAuthCode(cb.exchangeCode, "native", "", "wrong-verifier"), (e)=>e.code==="invalid_code");
  const tokens = await auth.exchangeOAuthCode(cb.exchangeCode, "native", "", clientVerifier); assert.ok(tokens.accessToken);
});
test("oauth takeover of unverified password account invalidates old password and session", {skip: !url}, async (t)=>{
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url); t.after(()=>port.close());
  const email = "victim-"+randomUUID()+"@example.test";
  const legacy = new Auth(port, [], Date.now, {}, {});
  const password = "correct-horse-123";
  const signed = await legacy.signup(email, password);
  const oldToken = signed.accessToken;
  // make account unverified (simulate pre-verification account): directly clear verified flag via query? New signup without verification option is verified-agnostic; use direct SQL through port
  await port.query("update app_auth_users set email_verified_at=null where email=$1", [email]);
  const state = {provider:"github", expectedChallenge:null, githubUser:{id: 800000+Math.floor(Math.random()*100000), email:null}, githubEmails:[{email, primary:true, verified:true}]};
  const srv = mockServer(state); const base = await listen(srv); t.after(()=>srv.close());
  const auth = new Auth(port, [], Date.now, {}, {oauth:{origins:["https://app.example.test"], projectId: randomUUID(), providers:{github:{clientId:"cid", clientSecret:"sec", tokenUrl: base+"/token", userinfoUrl: base+"/user", emailsUrl: base+"/emails", authorizationUrl: "https://github.com/login/oauth/authorize"}}}});
  const started = await auth.startOAuth("github", {requestUrl:"https://api.example.test/auth/signin/github", transport:"browser"});
  state.expectedChallenge = new URL(started.redirectUrl).searchParams.get("code_challenge");
  const cb = await auth.handleOAuthCallback("github", {code:"goodcode", state: started.state, cookieState: started.state, requestUrl:"https://api.example.test/auth/callback/github"});
  assert.equal(cb.kind,"session"); assert.equal(cb.userId, signed.userId);
  await assert.rejects(auth.signin(email, password), (e)=>e.code==="invalid_credentials");
  await assert.rejects(auth.session(oldToken), (e)=>e.code==="invalid_token");
});

test("oauth email code locks after five wrong attempts and rejects the valid code", {skip: !url}, async (t)=>{
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url); t.after(()=>port.close());
  const email = "lockout-"+randomUUID()+"@example.test";
  const state = {provider:"github", expectedChallenge:null, githubUser:{id: Math.floor(Math.random()*2000000000), email:null}, githubEmails:[{email, primary:true, verified:false}]};
  const srv = mockServer(state); const base = await listen(srv); t.after(()=>srv.close());
  const mails=[];
  const auth = new Auth(port, [], Date.now, {}, {email:{verification:"required"}, mailer:{async send(m){mails.push(m);}}, emailLinkBase:"https://app.example.test", oauth:{origins:["https://app.example.test"], projectId: randomUUID(), providers:{github:{clientId:"cid", clientSecret:"sec", tokenUrl: base+"/token", userinfoUrl: base+"/user", emailsUrl: base+"/emails", authorizationUrl: "https://github.com/login/oauth/authorize"}}}});
  const started = await auth.startOAuth("github", {requestUrl:"https://api.example.test/auth/signin/github", transport:"browser"});
  state.expectedChallenge = new URL(started.redirectUrl).searchParams.get("code_challenge");
  const cb = await auth.handleOAuthCallback("github", {code:"goodcode", state: started.state, cookieState: started.state, requestUrl:"https://api.example.test/auth/callback/github"});
  assert.equal(cb.kind,"email_code_required");
  await new Promise(r=>setTimeout(r,50));
  assert.equal(mails.length,1);
  const valid = mails[0].text.match(/(\d{3}) (\d{3})/); assert.ok(valid); const validCode = valid[1]+valid[2];
  const wrong = validCode === "000000" ? "111111" : "000000";
  await rejectsWith(auth.verifyOAuthEmail(cb.attempt, " \n", "browser"), "invalid_code");
  for (let i=0;i<5;i++) {
    await assert.rejects(auth.verifyOAuthEmail(cb.attempt, wrong, "browser"), (e)=>e.code==="invalid_code");
  }
  // The fifth failure must have committed: the attempt is consumed, so even the valid code is rejected.
  await assert.rejects(auth.verifyOAuthEmail(cb.attempt, validCode, "browser"), (e)=>e.code==="invalid_code");
  // Resend is also blocked once the attempt is locked/consumed.
  await auth.sendOAuthEmailCode(cb.attempt); await new Promise(r=>setTimeout(r,50));
  assert.equal(mails.length,1);
});
test("oauth native PKCE binding survives email confirmation and one-time exchange", {skip: !url}, async (t)=>{
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url); t.after(()=>port.close());
  const email = "native-"+randomUUID()+"@example.test";
  const state = {provider:"github", expectedChallenge:null, githubUser:{id: Math.floor(Math.random()*2000000000), email:null}, githubEmails:[{email, primary:true, verified:false}]};
  const srv = mockServer(state); const base = await listen(srv); t.after(()=>srv.close());
  const mails=[];
  const auth = new Auth(port, [], Date.now, {}, {email:{verification:"required"}, mailer:{async send(m){mails.push(m);}}, emailLinkBase:"https://app.example.test", oauth:{origins:["https://app.example.test"], projectId: randomUUID(), providers:{github:{clientId:"cid", clientSecret:"sec", tokenUrl: base+"/token", userinfoUrl: base+"/user", emailsUrl: base+"/emails", authorizationUrl: "https://github.com/login/oauth/authorize"}}}});
  const started = await auth.startOAuth("github", {requestUrl:"https://api.example.test/auth/signin/github", transport:"native", codeChallenge: clientChallenge});
  state.expectedChallenge = new URL(started.redirectUrl).searchParams.get("code_challenge");
  const cb = await auth.handleOAuthCallback("github", {code:"goodcode", state: started.state, cookieState: started.state, requestUrl:"https://api.example.test/auth/callback/github"});
  assert.equal(cb.kind,"email_code_required");
  await new Promise(r=>setTimeout(r,50)); assert.equal(mails.length,1);
  const mm = mails[0].text.match(/(\d{3}) (\d{3})/); assert.ok(mm); const code = mm[1]+mm[2];
  await assert.rejects(auth.verifyOAuthEmail(cb.attempt, code, "native", "", "wrong-verifier"), (e)=>e.code==="invalid_code");
  const tokens = await auth.verifyOAuthEmail(cb.attempt, code, "native", "", clientVerifier); assert.ok(tokens.accessToken);
});
test("oauth concurrent resend leaves only the latest code valid", {skip: !url}, async (t)=>{
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url); t.after(()=>port.close());
  const email = "race-"+randomUUID()+"@example.test";
  const state = {provider:"github", expectedChallenge:null, githubUser:{id: Math.floor(Math.random()*2000000000), email:null}, githubEmails:[{email, primary:true, verified:false}]};
  const srv = mockServer(state); const base = await listen(srv); t.after(()=>srv.close());
  const mails=[];
  const auth = new Auth(port, [], Date.now, {}, {email:{verification:"required"}, mailer:{async send(m){mails.push(m);}}, emailLinkBase:"https://app.example.test", oauth:{origins:["https://app.example.test"], projectId: randomUUID(), providers:{github:{clientId:"cid", clientSecret:"sec", tokenUrl: base+"/token", userinfoUrl: base+"/user", emailsUrl: base+"/emails", authorizationUrl: "https://github.com/login/oauth/authorize"}}}});
  const started = await auth.startOAuth("github", {requestUrl:"https://api.example.test/auth/signin/github", transport:"browser"});
  state.expectedChallenge = new URL(started.redirectUrl).searchParams.get("code_challenge");
  const cb = await auth.handleOAuthCallback("github", {code:"goodcode", state: started.state, cookieState: started.state, requestUrl:"https://api.example.test/auth/callback/github"});
  assert.equal(cb.kind,"email_code_required");
  await passResendInterval(port, cb.attempt);
  await Promise.all([auth.sendOAuthEmailCode(cb.attempt), auth.sendOAuthEmailCode(cb.attempt)]);
  await new Promise(r=>setTimeout(r,100)); assert.equal(mails.length,2);
  await rejectsWith(auth.verifyOAuthEmail(cb.attempt, codeIn(mails[0]), "browser"), "invalid_code");
  const tokens = await auth.verifyOAuthEmail(cb.attempt, codeIn(mails[1]), "browser"); assert.ok(tokens.credential || tokens.accessToken);
});
test("oauth invite-only signup consumes a bound invite once and rejects a wrong email", {skip: !url}, async (t)=>{
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url); t.after(()=>port.close());
  const ownerAuth = new Auth(port, [], Date.now, {async inviteManaging(_tx, actor, projectId){ if (!projectId) throw new Error("no project"); }}, {signup:"invite-only", projectId: randomUUID()});
  const owner = await new Auth(port, [], Date.now, {}, {}).signup("inv-owner-"+randomUUID()+"@example.test", "correct-horse-123");
  const goodEmail = "inv-good-"+randomUUID()+"@example.test";
  const badEmail = "inv-bad-"+randomUUID()+"@example.test";
  const invite = await ownerAuth.inviteIssue(owner.accessToken, randomUUID(), goodEmail);
  const state = {provider:"github", expectedChallenge:null, githubUser:{id: Math.floor(Math.random()*2000000000), email:null}, githubEmails:[{email: goodEmail, primary:true, verified:true}]};
  const srv = mockServer(state); const base = await listen(srv); t.after(()=>srv.close());
  const projectId = randomUUID();
  const auth = new Auth(port, [], Date.now, {}, {signup:"invite-only", projectId, oauth:{origins:["https://app.example.test"], projectId, providers:{github:{clientId:"cid", clientSecret:"sec", tokenUrl: base+"/token", userinfoUrl: base+"/user", emailsUrl: base+"/emails", authorizationUrl: "https://github.com/login/oauth/authorize"}}}});
  // Wrong-email invite is rejected.
  const badState = {provider:"github", expectedChallenge:null, githubUser:{id: Math.floor(Math.random()*2000000000), email:null}, githubEmails:[{email: badEmail, primary:true, verified:true}]};
  const srv2 = mockServer(badState); const base2 = await listen(srv2); t.after(()=>srv2.close());
  const authBad = new Auth(port, [], Date.now, {}, {signup:"invite-only", projectId, oauth:{origins:["https://app.example.test"], projectId, providers:{github:{clientId:"cid", clientSecret:"sec", tokenUrl: base2+"/token", userinfoUrl: base2+"/user", emailsUrl: base2+"/emails", authorizationUrl: "https://github.com/login/oauth/authorize"}}}});
  const sb = await authBad.startOAuth("github", {requestUrl:"https://api.example.test/auth/signin/github", transport:"browser", inviteCode: invite.code});
  badState.expectedChallenge = new URL(sb.redirectUrl).searchParams.get("code_challenge");
  await assert.rejects(authBad.handleOAuthCallback("github", {code:"goodcode", state: sb.state, cookieState: sb.state, requestUrl:"https://api.example.test/auth/callback/github"}), (e)=>e.code==="invite_invalid");
  const started = await auth.startOAuth("github", {requestUrl:"https://api.example.test/auth/signin/github", transport:"browser", inviteCode: invite.code});
  state.expectedChallenge = new URL(started.redirectUrl).searchParams.get("code_challenge");
  const cb = await auth.handleOAuthCallback("github", {code:"goodcode", state: started.state, cookieState: started.state, requestUrl:"https://api.example.test/auth/callback/github"});
  assert.equal(cb.kind,"session"); assert.ok(cb.exchangeCode);
  const listed = await ownerAuth.inviteList(owner.accessToken, "");
  const row = listed.items.find(i=>i.id===invite.id); assert.equal(row?.status,"redeemed");
  // Second use of the same code is rejected.
  const state3 = {provider:"github", expectedChallenge:null, githubUser:{id: Math.floor(Math.random()*2000000000), email:null}, githubEmails:[{email: goodEmail, primary:true, verified:true}]};
  const srv3 = mockServer(state3); const base3 = await listen(srv3); t.after(()=>srv3.close());
  const replayEmail = "inv-replay-"+randomUUID()+"@example.test";
  state3.githubEmails = [{email: replayEmail, primary:true, verified:true}];
  const auth2 = new Auth(port, [], Date.now, {}, {signup:"invite-only", projectId, oauth:{origins:["https://app.example.test"], projectId, providers:{github:{clientId:"cid", clientSecret:"sec", tokenUrl: base3+"/token", userinfoUrl: base3+"/user", emailsUrl: base3+"/emails", authorizationUrl: "https://github.com/login/oauth/authorize"}}}});
  const s3 = await auth2.startOAuth("github", {requestUrl:"https://api.example.test/auth/signin/github", transport:"browser", inviteCode: invite.code});
  state3.expectedChallenge = new URL(s3.redirectUrl).searchParams.get("code_challenge");
  await assert.rejects(auth2.handleOAuthCallback("github", {code:"goodcode", state: s3.state, cookieState: s3.state, requestUrl:"https://api.example.test/auth/callback/github"}), (e)=>e.code==="invite_invalid");
});
test("oauth unlink protects the last usable login method", {skip: !url}, async (t)=>{
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url); t.after(()=>port.close());
  const email = "unlink-"+randomUUID()+"@example.test";
  const password = "correct-horse-123";
  const legacy = new Auth(port, [], Date.now, {}, {});
  const signed = await legacy.signup(email, password);
  const state = {provider:"github", expectedChallenge:null, githubUser:{id: Math.floor(Math.random()*2000000000), email:null}, githubEmails:[{email, primary:true, verified:true}]};
  const srv = mockServer(state); const base = await listen(srv); t.after(()=>srv.close());
  const oauthOnly = new Auth(port, [], Date.now, {}, {oauthPasswordEnabled:false, oauth:{origins:["https://app.example.test"], projectId: randomUUID(), providers:{github:{clientId:"cid", clientSecret:"sec", tokenUrl: base+"/token", userinfoUrl: base+"/user", emailsUrl: base+"/emails", authorizationUrl: "https://github.com/login/oauth/authorize"}}}});
  const started = await oauthOnly.startOAuth("github", {requestUrl:"https://api.example.test/auth/signin/github", transport:"browser"});
  state.expectedChallenge = new URL(started.redirectUrl).searchParams.get("code_challenge");
  const cb = await oauthOnly.handleOAuthCallback("github", {code:"goodcode", state: started.state, cookieState: started.state, requestUrl:"https://api.example.test/auth/callback/github"});
  assert.equal(cb.kind,"session");
  const tokens = await oauthOnly.exchangeOAuthCode(cb.exchangeCode, "browser", "", cb.exchangeBinding);
  await assert.rejects(oauthOnly.unlinkIdentity(tokens.credential, "github", String(state.githubUser.id), "browser"), (e)=>e.code==="invalid_input");
});
test("oauth persisted native challenge cannot be waived by browser exchange", {skip: !url}, async (t)=>{
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url); t.after(()=>port.close());
  const email = "native-waive-"+randomUUID()+"@example.test";
  const state = {provider:"google", expectedChallenge:null, googlePayload:{sub:"g-waive-"+randomUUID(), email, email_verified:true, iss:"https://accounts.google.com", aud:"cid", nonce:""}};
  const srv = mockServer(state); const base = await listen(srv); t.after(()=>srv.close());
  const auth = new Auth(port, [], Date.now, {}, {oauth:{origins:["https://app.example.test"], projectId: randomUUID(), providers:{google:{clientId:"cid", clientSecret:"sec", tokenUrl: base+"/token", jwksUrl: base+"/jwks", issuer:"https://accounts.google.com", authorizationUrl: "https://accounts.google.com/o/oauth2/v2/auth"}}}});
  const started = await auth.startOAuth("google", {requestUrl:"https://api.example.test/auth/signin/google", transport:"native", codeChallenge: clientChallenge});
  state.expectedChallenge = new URL(started.redirectUrl).searchParams.get("code_challenge");
  state.googlePayload.nonce = new URL(started.redirectUrl).searchParams.get("nonce");
  const cb = await auth.handleOAuthCallback("google", {code:"goodcode", state: started.state, cookieState: started.state, requestUrl:"https://api.example.test/auth/callback/google"});
  assert.equal(cb.kind,"session");
  await assert.rejects(auth.exchangeOAuthCode(cb.exchangeCode, "browser"), (e)=>e.code==="invalid_code");
  await assert.rejects(auth.exchangeOAuthCode(cb.exchangeCode, "browser", "", "wrong-verifier"), (e)=>e.code==="invalid_code");
  const tokens = await auth.exchangeOAuthCode(cb.exchangeCode, "native", "", clientVerifier); assert.ok(tokens.accessToken);
});
test("oauth email transport mismatch rejects before user creation", {skip: !url}, async (t)=>{
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url); t.after(()=>port.close());
  const email = "mismatch-"+randomUUID()+"@example.test";
  const state = {provider:"github", expectedChallenge:null, githubUser:{id: Math.floor(Math.random()*2000000000), email:null}, githubEmails:[{email, primary:true, verified:false}]};
  const srv = mockServer(state); const base = await listen(srv); t.after(()=>srv.close());
  const mails=[];
  const auth = new Auth(port, [], Date.now, {}, {email:{verification:"required"}, mailer:{async send(m){mails.push(m);}}, emailLinkBase:"https://app.example.test", oauth:{origins:["https://app.example.test"], projectId: randomUUID(), providers:{github:{clientId:"cid", clientSecret:"sec", tokenUrl: base+"/token", userinfoUrl: base+"/user", emailsUrl: base+"/emails", authorizationUrl: "https://github.com/login/oauth/authorize"}}}});
  const started = await auth.startOAuth("github", {requestUrl:"https://api.example.test/auth/signin/github", transport:"browser"});
  state.expectedChallenge = new URL(started.redirectUrl).searchParams.get("code_challenge");
  const cb = await auth.handleOAuthCallback("github", {code:"goodcode", state: started.state, cookieState: started.state, requestUrl:"https://api.example.test/auth/callback/github"});
  assert.equal(cb.kind,"email_code_required");
  await new Promise(r=>setTimeout(r,50)); assert.equal(mails.length,1);
  const mm = mails[0].text.match(/(\d{3}) (\d{3})/); assert.ok(mm); const code = mm[1]+mm[2];
  await assert.rejects(auth.verifyOAuthEmail(cb.attempt, code, "native", "", clientVerifier), (e)=>e.code==="invalid_code");
  const {hashToken} = await import("../dist/auth/core/crypto.js");
  const attemptRow = await auth["db"].flowStateByHash(hashToken(cb.attempt)); assert.ok(attemptRow, "attempt must remain usable after transport mismatch");
  const tokens = await auth.verifyOAuthEmail(cb.attempt, ` \n${code}\t`, "browser"); assert.ok(tokens.credential);
});
test("oauth unlink honors oauth.passwordMethodEnabled policy", {skip: !url}, async (t)=>{
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url); t.after(()=>port.close());
  const email = "unlink-policy-"+randomUUID()+"@example.test";
  const legacy = new Auth(port, [], Date.now, {}, {});
  const signed = await legacy.signup(email, "correct-horse-123");
  const state = {provider:"github", expectedChallenge:null, githubUser:{id: Math.floor(Math.random()*2000000000), email:null}, githubEmails:[{email, primary:true, verified:true}]};
  const srv = mockServer(state); const base = await listen(srv); t.after(()=>srv.close());
  const auth = new Auth(port, [], Date.now, {}, {oauth:{passwordMethodEnabled:false, origins:["https://app.example.test"], projectId: randomUUID(), providers:{github:{clientId:"cid", clientSecret:"sec", tokenUrl: base+"/token", userinfoUrl: base+"/user", emailsUrl: base+"/emails", authorizationUrl: "https://github.com/login/oauth/authorize"}}}});
  const started = await auth.startOAuth("github", {requestUrl:"https://api.example.test/auth/signin/github", transport:"browser"});
  state.expectedChallenge = new URL(started.redirectUrl).searchParams.get("code_challenge");
  const cb = await auth.handleOAuthCallback("github", {code:"goodcode", state: started.state, cookieState: started.state, requestUrl:"https://api.example.test/auth/callback/github"});
  assert.equal(cb.kind,"session");
  const tokens = await auth.exchangeOAuthCode(cb.exchangeCode, "native", "", clientVerifier).catch(()=>auth.exchangeOAuthCode(cb.exchangeCode, "browser", "", cb.exchangeBinding));
  const credential = tokens.credential || tokens.accessToken;
  const transport = tokens.credential ? "browser" : "native";
  await assert.rejects(auth.unlinkIdentity(credential, "github", String(state.githubUser.id), transport), (e)=>e.code==="invalid_input");
});
test("oauth link start requires a session and the link code redeems only for that account", {skip: !url}, async (t)=>{
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url); t.after(()=>port.close());
  const legacy = new Auth(port, [], Date.now, {}, {});
  const attacker = await legacy.signup("attacker-"+randomUUID()+"@example.test", "correct-horse-123");
  const victim = await legacy.signup("victim-"+randomUUID()+"@example.test", "correct-horse-123");
  const state = {provider:"github", expectedChallenge:null, githubUser:{id: 950000+Math.floor(Math.random()*100000), email:null}, githubEmails:[{email:"attacker-gh-"+randomUUID()+"@example.test", primary:true, verified:true}]};
  const srv = mockServer(state); const base = await listen(srv); t.after(()=>srv.close());
  const projectId = randomUUID();
  const auth = new Auth(port, [], Date.now, {}, {oauth:{origins:["https://app.example.test"], projectId, providers:{github:{clientId:"cid", clientSecret:"sec", tokenUrl: base+"/token", userinfoUrl: base+"/user", emailsUrl: base+"/emails", authorizationUrl: "https://github.com/login/oauth/authorize"}}}});
  // An unauthenticated link start is rejected on the route and on the runtime API.
  await assert.rejects(handleOAuthRoute(auth, new Request("https://api.example.test/auth/signin/github?intent=link")), (e)=>e.code==="unauthenticated");
  await assert.rejects(auth.startOAuth("github", {requestUrl:"https://api.example.test/auth/signin/github", intent:"link", transport:"browser"}), (e)=>e.code==="unauthenticated");
  // The route resolves the bearer session and binds the flow to that account.
  const res = await handleOAuthRoute(auth, new Request("https://api.example.test/auth/signin/github?intent=link", {headers:{authorization:"Bearer "+attacker.accessToken}}));
  assert.equal(res.status, 302);
  const started = await auth.startOAuth("github", {requestUrl:"https://api.example.test/auth/signin/github", intent:"link", transport:"browser", linkSessionId: attacker.sessionId});
  state.expectedChallenge = new URL(started.redirectUrl).searchParams.get("code_challenge");
  const cb = await auth.handleOAuthCallback("github", {code:"goodcode", state: started.state, cookieState: started.state, requestUrl:"https://api.example.test/auth/callback/github"});
  assert.equal(cb.kind, "link"); assert.ok(cb.linkCode);
  // A different signed-in session cannot redeem the bound code, and the code is not consumed.
  await assert.rejects(auth.linkIdentity(victim.accessToken, {code: cb.linkCode}), (e)=>e.code==="invalid_code");
  const linked = await auth.linkIdentity(attacker.accessToken, {code: cb.linkCode});
  assert.deepEqual(linked, {linked: true, provider: "github", subject: String(state.githubUser.id)});
});
test("oauth new-user creation honors checkSignup and the signup rate limit", {skip: !url}, async (t)=>{
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url); t.after(()=>port.close());
  const mailer = {async send(){}};
  const projectId = randomUUID();
  // checkSignup rejection closes registration for the OAuth new-user branch too.
  const deniedEmail = "denied-"+randomUUID()+"@example.test";
  const deniedState = {provider:"github", expectedChallenge:null, githubUser:{id: 960000+Math.floor(Math.random()*100000), email:null}, githubEmails:[{email: deniedEmail, primary:true, verified:true}]};
  const deniedSrv = mockServer(deniedState); const deniedBase = await listen(deniedSrv); t.after(()=>deniedSrv.close());
  const closed = new Auth(port, [], Date.now, {checkSignup(input){ assert.equal(input.email, deniedEmail); return {reject:"Registration is closed."}; }},
    {email:{verification:"required"}, mailer, emailLinkBase:"https://app.example.test", oauth:{origins:["https://app.example.test"], projectId, providers:{github:{clientId:"cid", clientSecret:"sec", tokenUrl: deniedBase+"/token", userinfoUrl: deniedBase+"/user", emailsUrl: deniedBase+"/emails", authorizationUrl: "https://github.com/login/oauth/authorize"}}}});
  const s0 = await closed.startOAuth("github", {requestUrl:"https://api.example.test/auth/signin/github", transport:"browser"});
  deniedState.expectedChallenge = new URL(s0.redirectUrl).searchParams.get("code_challenge");
  await assert.rejects(closed.handleOAuthCallback("github", {code:"goodcode", state: s0.state, cookieState: s0.state, requestUrl:"https://api.example.test/auth/callback/github"}), (e)=>e.code==="signup_rejected");
  const [{count}] = await port.query("select count(*)::int as count from app_auth_users where email=$1", [deniedEmail]);
  assert.equal(count, 0);
  // The signup rate limit binds OAuth creation: one new account per configured window.
  // Earlier suite scripts may have consumed the shared global bucket; reset it for this fixture.
  await port.query("delete from app_auth_rate_limits where action='signup'");
  const limited = {signupRateLimit:{signal:"global", max:1, windowSeconds:900}};
  const first = {provider:"github", expectedChallenge:null, githubUser:{id: 970000+Math.floor(Math.random()*100000), email:null}, githubEmails:[{email:"rate-one-"+randomUUID()+"@example.test", primary:true, verified:true}]};
  const srv1 = mockServer(first); const base1 = await listen(srv1); t.after(()=>srv1.close());
  const auth1 = new Auth(port, [], Date.now, {}, {...limited, oauth:{origins:["https://app.example.test"], projectId, providers:{github:{clientId:"cid", clientSecret:"sec", tokenUrl: base1+"/token", userinfoUrl: base1+"/user", emailsUrl: base1+"/emails", authorizationUrl: "https://github.com/login/oauth/authorize"}}}});
  const s1 = await auth1.startOAuth("github", {requestUrl:"https://api.example.test/auth/signin/github", transport:"browser"});
  first.expectedChallenge = new URL(s1.redirectUrl).searchParams.get("code_challenge");
  const cb1 = await auth1.handleOAuthCallback("github", {code:"goodcode", state: s1.state, cookieState: s1.state, requestUrl:"https://api.example.test/auth/callback/github"});
  assert.equal(cb1.kind, "session");
  const second = {provider:"github", expectedChallenge:null, githubUser:{id: 980000+Math.floor(Math.random()*100000), email:null}, githubEmails:[{email:"rate-two-"+randomUUID()+"@example.test", primary:true, verified:true}]};
  const srv2 = mockServer(second); const base2 = await listen(srv2); t.after(()=>srv2.close());
  const auth2 = new Auth(port, [], Date.now, {}, {...limited, oauth:{origins:["https://app.example.test"], projectId, providers:{github:{clientId:"cid", clientSecret:"sec", tokenUrl: base2+"/token", userinfoUrl: base2+"/user", emailsUrl: base2+"/emails", authorizationUrl: "https://github.com/login/oauth/authorize"}}}});
  const s2 = await auth2.startOAuth("github", {requestUrl:"https://api.example.test/auth/signin/github", transport:"browser"});
  second.expectedChallenge = new URL(s2.redirectUrl).searchParams.get("code_challenge");
  await assert.rejects(auth2.handleOAuthCallback("github", {code:"goodcode", state: s2.state, cookieState: s2.state, requestUrl:"https://api.example.test/auth/callback/github"}), (e)=>e.code==="rate_limited");
  // An existing identity sign-in is not a new signup and still succeeds.
  const s3 = await auth1.startOAuth("github", {requestUrl:"https://api.example.test/auth/signin/github", transport:"browser"});
  first.expectedChallenge = new URL(s3.redirectUrl).searchParams.get("code_challenge");
  const cb3 = await auth1.handleOAuthCallback("github", {code:"goodcode", state: s3.state, cookieState: s3.state, requestUrl:"https://api.example.test/auth/callback/github"});
  assert.equal(cb3.kind, "session"); assert.equal(cb3.userId, cb1.userId);
});
test("oauth browser exchange code requires the cookie-bound secret", {skip: !url}, async (t)=>{
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url); t.after(()=>port.close());
  const projectId = randomUUID();
  const state = {provider:"github", expectedChallenge:null, githubUser:{id: 900000+Math.floor(Math.random()*50000), email:null}, githubEmails:[{email:"bound-"+randomUUID()+"@example.test", primary:true, verified:true}]};
  const srv = mockServer(state); const base = await listen(srv); t.after(()=>srv.close());
  const auth = new Auth(port, [], Date.now, {}, {oauth:{origins:["https://app.example.test"], projectId, providers:{github:{clientId:"cid", clientSecret:"sec", tokenUrl: base+"/token", userinfoUrl: base+"/user", emailsUrl: base+"/emails", authorizationUrl: "https://github.com/login/oauth/authorize"}}}});
  const started = await auth.startOAuth("github", {redirectTo:"https://app.example.test/welcome", requestUrl:"https://api.example.test/auth/signin/github", transport:"browser"});
  state.expectedChallenge = new URL(started.redirectUrl).searchParams.get("code_challenge");
  // The callback route delivers the code in the URL and the binding secret in a same-site HttpOnly cookie.
  const res = await handleOAuthRoute(auth, new Request("https://api.example.test/auth/callback/github?code=goodcode&state="+started.state, {headers:{cookie:"__Host-chik_oauth_"+projectId+"="+started.state}}));
  assert.equal(res.status, 302);
  assert.equal(res.headers.get("cache-control"), "no-store");
  assert.equal(res.headers.get("referrer-policy"), "no-referrer");
  const bindCookie = res.headers.getSetCookie().find(c => c.startsWith("__Host-chik_oauth_bind_"+projectId+"="));
  assert.ok(bindCookie);
  const binding = bindCookie.split(";")[0].split("=",2)[1];
  const code = new URL(res.headers.get("location")).searchParams.get("code");
  assert.ok(code);
  // Possession of the leaked URL code alone cannot redeem it, with no or a wrong verifier.
  await assert.rejects(auth.exchangeOAuthCode(code, "browser"), (e)=>e.code==="invalid_code");
  await assert.rejects(auth.exchangeOAuthCode(code, "browser", "", "x".repeat(43)), (e)=>e.code==="invalid_code");
  const origins = new Set(["https://app.example.test"]);
  const browserHeaders = {"content-type":"application/json", "x-chik-browser":"1", "origin":"https://app.example.test"};
  const bareReq = new Request("https://api.example.test", {method:"POST", headers: browserHeaders});
  const bareBrowser = {...browserRequest(bareReq, projectId, origins), headers: new Headers()};
  await assert.rejects(invokeAuth(auth, "auth.exchange_code", {code}, bareReq, bareBrowser), (e)=>e.code==="invalid_code");
  // The exchange route forwards the cookie-carried secret and issues the session.
  const req = new Request("https://api.example.test", {method:"POST", headers: {...browserHeaders, cookie:"__Host-chik_oauth_bind_"+projectId+"="+binding}});
  const browser = {...browserRequest(req, projectId, origins), headers: new Headers()};
  const out = await invokeAuth(auth, "auth.exchange_code", {code}, req, browser);
  assert.ok(out.session_id);
});
test("oauth unlink ignores identities of unconfigured providers", {skip: !url}, async (t)=>{
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url); t.after(()=>port.close());
  const email = "unlink-cfg-"+randomUUID()+"@example.test";
  const state = {provider:"github", expectedChallenge:null, githubUser:{id: 910000+Math.floor(Math.random()*50000), email:null}, githubEmails:[{email, primary:true, verified:true}]};
  const srv = mockServer(state); const base = await listen(srv); t.after(()=>srv.close());
  const oauthOnly = new Auth(port, [], Date.now, {}, {oauthPasswordEnabled:false, oauth:{origins:["https://app.example.test"], projectId: randomUUID(), providers:{github:{clientId:"cid", clientSecret:"sec", tokenUrl: base+"/token", userinfoUrl: base+"/user", emailsUrl: base+"/emails", authorizationUrl: "https://github.com/login/oauth/authorize"}}}});
  const started = await oauthOnly.startOAuth("github", {requestUrl:"https://api.example.test/auth/signin/github", transport:"browser"});
  state.expectedChallenge = new URL(started.redirectUrl).searchParams.get("code_challenge");
  const cb = await oauthOnly.handleOAuthCallback("github", {code:"goodcode", state: started.state, cookieState: started.state, requestUrl:"https://api.example.test/auth/callback/github"});
  const session = await oauthOnly.exchangeOAuthCode(cb.exchangeCode, "browser", "", cb.exchangeBinding);
  // Seed an identity for a provider this runtime does not configure.
  await port.query("insert into app_auth_identities(provider,subject,user_id,email,email_verified,profile,last_sign_in_at,created_at,updated_at) values('google','stale-subject',$1,$2,true,'{}'::jsonb,now(),now(),now())", [session.id, email]);
  // The stale identity does not make unlinking the only usable method safe.
  await assert.rejects(oauthOnly.unlinkIdentity(session.credential, "github", String(state.githubUser.id), "browser"), (e)=>e.code==="invalid_input");
  // Removing the unusable identity itself is allowed.
  assert.deepEqual(await oauthOnly.unlinkIdentity(session.credential, "google", "stale-subject", "browser"), {unlinked: true});
});
test("oauth unlink counts the identity providers the host registered", {skip: !url}, async t => {
  const identity = {subject: randomUUID(), verifiedEmail: "host-unlink-" + randomUUID() + "@example.test"};
  const {auth, signIn, subject} = await oauthClient(t, await openPort(t), {provider: "github", email: "linked-" + randomUUID() + "@example.test"},
    {identityProviders: [{id: "company", verify: async credential => credential}]});
  const account = await auth.signinIdentity("company", identity);
  const unlink = (provider, id) => auth.unlinkIdentity(account.accessToken, provider, id);
  await rejectsWith(unlink("company", identity.subject), "invalid_input");

  await auth.linkIdentity(account.accessToken, {code: (await signIn({intent: "link", linkSessionId: account.sessionId})).linkCode});
  assert.deepEqual(await unlink("github", subject), {unlinked: true});
  await rejectsWith(unlink("company", identity.subject), "invalid_input");
  assert.equal((await auth.signinIdentity("company", identity)).userId, account.userId);
});
test("oauth email verify runs the committed hook before the code exchange", {skip: !url}, async (t)=>{
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url); t.after(()=>port.close());
  const email = "hook-order-"+randomUUID()+"@example.test";
  const state = {provider:"github", expectedChallenge:null, githubUser:{id: 920000+Math.floor(Math.random()*50000), email:null}, githubEmails:[{email, primary:true, verified:false}]};
  const srv = mockServer(state); const base = await listen(srv); t.after(()=>srv.close());
  const mails=[]; const committed=[];
  // Simulate any post-commit exchange failure; the user is created inside the first transaction.
  class FlakyExchangeAuth extends Auth { async exchangeOAuthCode(){ throw new AuthError("invalid_code", 400); } }
  const auth = new FlakyExchangeAuth(port, [], Date.now, {async committed(user){committed.push(user.email);}}, {email:{verification:"required"}, mailer:{async send(m){mails.push(m);}}, emailLinkBase:"https://app.example.test", oauth:{origins:["https://app.example.test"], projectId: randomUUID(), providers:{github:{clientId:"cid", clientSecret:"sec", tokenUrl: base+"/token", userinfoUrl: base+"/user", emailsUrl: base+"/emails", authorizationUrl: "https://github.com/login/oauth/authorize"}}}});
  const started = await auth.startOAuth("github", {requestUrl:"https://api.example.test/auth/signin/github", transport:"browser"});
  state.expectedChallenge = new URL(started.redirectUrl).searchParams.get("code_challenge");
  const cb = await auth.handleOAuthCallback("github", {code:"goodcode", state: started.state, cookieState: started.state, requestUrl:"https://api.example.test/auth/callback/github"});
  assert.equal(cb.kind, "email_code_required");
  await new Promise(r=>setTimeout(r,50));
  const code = mails[0].text.match(/(\d{3}) (\d{3})/); assert.ok(code); const joined = code[1]+code[2];
  await assert.rejects(auth.verifyOAuthEmail(cb.attempt, joined, "browser"), (e)=>e.code==="invalid_code");
  // The committed hook ran and the account exists even though the exchange failed.
  assert.deepEqual(committed, [email]);
  const [{count}] = await port.query("select count(*)::int as count from app_auth_users where email=$1", [email]);
  assert.equal(count, 1);
});
test("oauth provider denial returns to the app with oauth_error=cancelled", {skip: !url}, async (t)=>{
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url); t.after(()=>port.close());
  const projectId = randomUUID();
  const auth = new Auth(port, [], Date.now, {}, {oauth:{origins:["https://app.example.test"], projectId, providers:{github:{clientId:"cid", clientSecret:"sec", authorizationUrl: "https://github.com/login/oauth/authorize"}}}});
  const started = await auth.startOAuth("github", {redirectTo:"https://app.example.test/welcome", requestUrl:"https://api.example.test/auth/signin/github", transport:"browser"});
  const res = await handleOAuthRoute(auth, new Request("https://api.example.test/auth/callback/github?error=access_denied&state="+started.state, {headers:{cookie:"__Host-chik_oauth_"+projectId+"="+started.state}}));
  assert.equal(res.status, 302);
  const loc = new URL(res.headers.get("location"));
  assert.equal(loc.origin, "https://app.example.test"); assert.equal(loc.searchParams.get("oauth_error"), "cancelled");
  // State is consumed: a second denial callback falls through to invalid_state.
  await assert.rejects(handleOAuthRoute(auth, new Request("https://api.example.test/auth/callback/github?error=access_denied&state="+started.state, {headers:{cookie:"__Host-chik_oauth_"+projectId+"="+started.state}})), (e)=>e.code==="invalid_state" || e.code==="invalid_input");
});
test("oauth unlink protects the last method when the provider is env-only configured", {skip: !url}, async (t)=>{
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url); t.after(()=>port.close());
  const email = "unlink-env-"+randomUUID()+"@example.test";
  const state = {provider:"github", expectedChallenge:null, githubUser:{id: Math.floor(Math.random()*2000000000), email:null}, githubEmails:[{email, primary:true, verified:true}]};
  const srv = mockServer(state); const base = await listen(srv); t.after(()=>srv.close());
  const envAuth = new Auth(port, [], Date.now, {}, {oauthPasswordEnabled:false, lookupEnv: n => n.startsWith("AUTH_GITHUB_") ? "env-val" : undefined, oauth:{origins:["https://app.example.test"], projectId: randomUUID(), providers:{github:{tokenUrl: base+"/token", userinfoUrl: base+"/user", emailsUrl: base+"/emails", authorizationUrl: "https://github.com/login/oauth/authorize"}}}});
  const started = await envAuth.startOAuth("github", {requestUrl:"https://api.example.test/auth/signin/github", transport:"browser"});
  state.expectedChallenge = new URL(started.redirectUrl).searchParams.get("code_challenge");
  const cb = await envAuth.handleOAuthCallback("github", {code:"goodcode", state: started.state, cookieState: started.state, requestUrl:"https://api.example.test/auth/callback/github"});
  const tokens = await envAuth.exchangeOAuthCode(cb.exchangeCode, "browser", "", cb.exchangeBinding);
  await assert.rejects(envAuth.unlinkIdentity(tokens.credential, "github", String(state.githubUser.id), "browser"), (e)=>e.code==="invalid_input");
});
test("oauth callback mails the first code for an unverified provider email", {skip: !url}, async t => {
  const port = await openPort(t), {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const background = [], deliveries = [], projectId = randomUUID(), callerIp = "caller-" + randomUUID();
  t.after(() => Promise.all(background));
  const email = "oauth-first-code-" + randomUUID() + "@example.test";
  const {auth, start} = await oauthClient(t, port, {provider: "github", email, verified: false}, {
    cleanup: {waitUntil(work) { background.push(work); }, createPort: signal => createPostgresPort(url, signal)},
    oauth: {projectId}, options: {email: {verification: "required"}, emailLinkBase: "https://app.example.test", abuseLimits: {mailIpMax: 1},
      mailer: authMailerWithIssuance(async (mail, issuance) => { deliveries.push({mail, issuance}); })}});
  const returnToApp = async () => {
    const {state} = await start();
    const response = await handleOAuthRoute(auth, new Request(requestOrigin + "/auth/callback/github?code=goodcode&state=" + state,
      {headers: {cookie: "__Host-chik_oauth_" + projectId + "=" + state}}), callerIp);
    await Promise.all(background);
    return new URL(response.headers.get("location")).searchParams.get("oauth_attempt");
  };
  const attempt = await returnToApp();
  assert.deepEqual(deliveries.map(({mail}) => mail.to), [email]);
  assert.equal(await deliveries[0].issuance.isCurrent(new AbortController().signal), true);

  // An app that requests a code as soon as it opens does not send a second one.
  assert.equal((await auth.sendOAuthEmailCode(attempt)).accepted, true);
  // The first code spends the caller's mail budget, so another sign-in from the same address sends nothing.
  assert.ok(await returnToApp());
  await Promise.all(background);
  assert.equal(deliveries.length, 1);
  assert.ok((await auth.verifyOAuthEmail(attempt, codeIn(deliveries[0].mail), "browser")).credential);
});
test("oauth callback for an unverified address tells the app when no code can be mailed", {skip: !url}, async t => {
  const {auth, start} = await oauthClient(t, await openPort(t), {provider: "github", email: "oauth-no-mailer-" + randomUUID() + "@example.test", verified: false});
  const started = await start({redirectTo: "https://app.example.test/welcome"});
  const response = await handleOAuthRoute(auth, new Request(requestOrigin + "/auth/callback/github?" + new URLSearchParams({code: "goodcode", state: started.state}),
    {headers: {cookie: "__Host-chik_oauth_" + auth.oauthRouteInfo().projectId + "=" + started.state}}));
  assert.equal(response.status, 302);
  assert.equal(response.headers.get("location"), "https://app.example.test/welcome?oauth_error=email_not_verified");
});
test("oauth callback returns the attempt when the first code could not be prepared", {skip: !url}, async t => {
  const mails = [];
  const port = interruptAfter(await openPort(t), /^SELECT .* FROM public\.app_auth_flow_states WHERE id = \$1 FOR UPDATE/, () => { throw new Error("connection lost"); });
  const {auth, signIn} = await oauthClient(t, port, {provider: "github", email: "oauth-first-code-" + randomUUID() + "@example.test", verified: false},
    {options: {email: {verification: "required"}, emailLinkBase: "https://app.example.test", mailer: {async send(mail) { mails.push(mail); }}}});
  const pending = await signIn();
  assert.equal(pending.kind, "email_code_required");
  assert.equal(mails.length, 0);
  await auth.sendOAuthEmailCode(pending.attempt);
  await new Promise(resolve => setImmediate(resolve));
  assert.ok((await auth.verifyOAuthEmail(pending.attempt, codeIn(mails[0]), "browser")).credential);
});
test("oauth email code mail carries an issuance that only the newest code satisfies", {skip: !url}, async t => {
  const port = await openPort(t), {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const background = [], deliveries = [];
  t.after(() => Promise.all(background));
  const {auth, signIn} = await oauthClient(t, port, {provider: "github", email: "oauth-issuance-" + randomUUID() + "@example.test", verified: false}, {
    cleanup: {waitUntil(work) { background.push(work); }, createPort: signal => createPostgresPort(url, signal)},
    options: {email: {verification: "required"}, emailLinkBase: "https://app.example.test",
      mailer: authMailerWithIssuance(async (mail, issuance) => { deliveries.push({mail, issuance}); })}});
  const pending = await signIn();
  assert.equal(pending.kind, "email_code_required");
  await Promise.all(background);
  const signal = new AbortController().signal, [first] = deliveries;
  assert.ok(first.issuance.id);
  assert.ok(Date.parse(first.issuance.expiresAt) > Date.now());
  assert.equal(await first.issuance.isCurrent(signal), true);

  await passResendInterval(port, pending.attempt);
  await auth.sendOAuthEmailCode(pending.attempt);
  await Promise.all(background);
  assert.equal(deliveries.length, 2);
  const second = deliveries[1];
  assert.notEqual(second.issuance.id, first.issuance.id);
  assert.equal(await first.issuance.isCurrent(signal), false);
  assert.equal(await second.issuance.isCurrent(signal), true);

  await rejectsWith(auth.verifyOAuthEmail(pending.attempt, codeIn(first.mail), "browser"), "invalid_code");
  assert.ok((await auth.verifyOAuthEmail(pending.attempt, codeIn(second.mail), "browser")).credential);
  assert.equal(await second.issuance.isCurrent(signal), false);
});
test("oauth callback failures return to the app once the state is consumed", {skip: !url}, async t => {
  const port = await openPort(t), projectId = randomUUID();
  const {auth, start} = await oauthClient(t, port, {provider: "github", email: "returns-" + randomUUID() + "@example.test"},
    {options: {signup: "invite-only"}, oauth: {projectId}});
  const callback = (query, cookie) => handleOAuthRoute(auth, new Request(requestOrigin + "/auth/callback/github?" + new URLSearchParams(query),
    {headers: {cookie: "__Host-chik_oauth_" + projectId + "=" + cookie}}));
  const started = await start({redirectTo: "https://app.example.test/welcome?from=mail#plans"});

  // An unproven state has no address to trust, so it stays an error and leaves the flow usable.
  const sameLength = "\u00e9" + started.state.slice(1);
  for (const query of [{error: "access_denied", state: sameLength}, {error: "access_denied", state: ""}, {code: "goodcode", state: sameLength}]) {
    await assert.rejects(callback(query, started.state), e => e.code === "invalid_state" && e.status === 400);
  }

  const response = await callback({code: "goodcode", state: started.state}, started.state);
  assert.equal(response.status, 302);
  assert.equal(response.headers.get("location"), "https://app.example.test/welcome?from=mail&oauth_error=invite_required#plans");
  assert.match(response.headers.getSetCookie().join(), new RegExp("^__Host-chik_oauth_" + projectId + "=;.*Max-Age=0"));
  await rejectsWith(callback({code: "goodcode", state: started.state}, started.state), "invalid_state");
});
test("oauth callback returns to the app when the provider cannot be reached or understood", {skip: !url}, async t => {
  const projectId = randomUUID(), port = await openPort(t);
  const silent = createServer(() => {}), silentBase = await listen(silent);
  t.after(() => { silent.closeAllConnections(); silent.close(); });
  const {timeout} = AbortSignal;
  t.mock.method(AbortSignal, "timeout", () => timeout.call(AbortSignal, 1_000));
  const emails = answer => (address, init) => address.endsWith("/emails") ? answer() : fetch(address, init);
  let provider;
  const {start, auth} = await oauthClient(t, port, {provider: "github", email: "outage-" + randomUUID() + "@example.test"},
    {oauth: {projectId, fetch: (address, init) => provider(address, init)}});
  const returned = async (auth, name, start) => {
    const {state} = await start({redirectTo: "https://app.example.test/welcome"});
    const response = await handleOAuthRoute(auth, new Request(requestOrigin + "/auth/callback/" + name + "?" + new URLSearchParams({code: "goodcode", state}),
      {headers: {cookie: "__Host-chik_oauth_" + projectId + "=" + state}}));
    return response.headers.get("location");
  };
  const outages = {
    "unreachable": () => { throw new TypeError("fetch failed"); },
    "unreadable token answer": () => new Response("<html>Unavailable</html>"),
    "no answer": (_address, init) => fetch(silentBase, init),
    "email list refused": emails(() => new Response("{}", {status: 503})),
    "email list unreadable": emails(() => new Response("<html>Unavailable</html>")),
    "email list of another shape": emails(() => Response.json({message: "Unavailable"})),
  };
  for (const [name, outage] of Object.entries(outages)) await t.test(name, {timeout: 10_000}, async () => {
    provider = outage;
    assert.equal(await returned(auth, "github", start), "https://app.example.test/welcome?oauth_error=oauth_token_failed");
  });
  await t.test("Google signing keys refused", async t => {
    const google = await oauthClient(t, port, {provider: "google", email: "outage-" + randomUUID() + "@example.test"}, {oauth: {projectId}});
    google.state.jwksStatus = 503;
    assert.equal(await returned(google.auth, "google", google.start), "https://app.example.test/welcome?oauth_error=oauth_token_failed");
  });
});
test("oauth start bounds the consent versions it stores", {skip: !url}, async t => {
  const port = await openPort(t);
  const {auth} = await oauthClient(t, port, {provider: "github", email: "bounds-" + randomUUID() + "@example.test"});
  const start = version => handleOAuthRoute(auth, new Request(requestOrigin + "/auth/signin/github?" + new URLSearchParams({terms_version: version, privacy_version: "1"})));
  assert.equal((await start("a".repeat(64))).status, 302);
  for (const version of ["a".repeat(129), "line\nbreak"]) await rejectsWith(start(version), "invalid_input");
});
test("oauth unverified merge removes pre-linked identities", {skip: !url}, async (t)=>{
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url); t.after(()=>port.close());
  const email = "prehijack-"+randomUUID()+"@example.test";
  const legacy = new Auth(port, [], Date.now, {}, {});
  const signed = await legacy.signup(email, "correct-horse-123");
  await port.query("update app_auth_users set email_verified_at=null where email=$1", [email]);
  const attackerSubject = String(900000+Math.floor(Math.random()*90000));
  await port.query("insert into app_auth_identities(provider,subject,user_id,email,email_verified,profile,created_at,updated_at) values('github',$1,$2,$3,true,'{}'::jsonb,now(),now())", [attackerSubject, signed.userId, email]);
  const state = {provider:"google", expectedChallenge:null, googlePayload:{sub:"g-proof-"+randomUUID(), email, email_verified:true, iss:"https://accounts.google.com", aud:"cid", nonce:""}};
  const srv = mockServer(state); const base = await listen(srv); t.after(()=>srv.close());
  const auth = new Auth(port, [], Date.now, {}, {oauth:{origins:["https://app.example.test"], projectId: randomUUID(), providers:{google:{clientId:"cid", clientSecret:"sec", tokenUrl: base+"/token", jwksUrl: base+"/jwks", issuer:"https://accounts.google.com", authorizationUrl: "https://accounts.google.com/o/oauth2/v2/auth"}}}});
  const started = await auth.startOAuth("google", {requestUrl:"https://api.example.test/auth/signin/google", transport:"browser"});
  state.expectedChallenge = new URL(started.redirectUrl).searchParams.get("code_challenge");
  state.googlePayload.nonce = new URL(started.redirectUrl).searchParams.get("nonce");
  const cb = await auth.handleOAuthCallback("google", {code:"goodcode", state: started.state, cookieState: started.state, requestUrl:"https://api.example.test/auth/callback/google"});
  assert.equal(cb.kind,"session"); assert.equal(cb.userId, signed.userId);
  const [{count}] = await port.query("select count(*)::int as count from app_auth_identities where provider='github' and subject=$1", [attackerSubject]);
  assert.equal(count, 0, "pre-linked identity must be removed on unverified merge");
});
test("oauth new-user creation receives signup consent from the start flow", {skip: !url}, async (t)=>{
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url); t.after(()=>port.close());
  const email = "consent-"+randomUUID()+"@example.test";
  const consents=[];
  const auth = new Auth(port, [], Date.now, {async creating(_tx, user, info){ consents.push([user.email, info?.signupConsent]); }}, {oauth:{origins:["https://app.example.test"], projectId: randomUUID(), providers:{google:{clientId:"cid", clientSecret:"sec", tokenUrl: "https://example.test/token", jwksUrl: "https://example.test/jwks", issuer:"https://accounts.google.com", authorizationUrl: "https://accounts.google.com/o/oauth2/v2/auth"}}}});
  const state = {provider:"google", expectedChallenge:null, googlePayload:{sub:"g-consent-"+randomUUID(), email, email_verified:true, iss:"https://accounts.google.com", aud:"cid", nonce:""}};
  const srv = mockServer(state); const base = await listen(srv); t.after(()=>srv.close());
  auth.options.oauth.providers.google.tokenUrl = base+"/token"; auth.options.oauth.providers.google.jwksUrl = base+"/jwks";
  const started = await auth.startOAuth("google", {requestUrl:"https://api.example.test/auth/signin/google", transport:"browser", signupConsent:{termsVersion:"terms-1", privacyVersion:"privacy-1"}});
  state.expectedChallenge = new URL(started.redirectUrl).searchParams.get("code_challenge");
  state.googlePayload.nonce = new URL(started.redirectUrl).searchParams.get("nonce");
  const cb = await auth.handleOAuthCallback("google", {code:"goodcode", state: started.state, cookieState: started.state, requestUrl:"https://api.example.test/auth/callback/google"});
  assert.equal(cb.kind, "session");
  assert.deepEqual(consents, [[email, {termsVersion:"terms-1", privacyVersion:"privacy-1"}]]);
});
test("oauth email-code creation receives signup consent from the start flow", {skip: !url}, async (t)=>{
  const {createPostgresPort} = await import("../internal/database/dist/postgres.js");
  const port = createPostgresPort(url); t.after(()=>port.close());
  const email = "consent-mail-"+randomUUID()+"@example.test";
  const consents=[]; const mails=[];
  const state = {provider:"github", expectedChallenge:null, githubUser:{id: Math.floor(Math.random()*2000000000), email:null}, githubEmails:[{email, primary:true, verified:false}]};
  const srv = mockServer(state); const base = await listen(srv); t.after(()=>srv.close());
  const auth = new Auth(port, [], Date.now, {async creating(_tx, user, info){ consents.push([user.email, info?.signupConsent]); }}, {email:{verification:"required"}, mailer:{async send(m){mails.push(m);}}, emailLinkBase:"https://app.example.test", oauth:{origins:["https://app.example.test"], projectId: randomUUID(), providers:{github:{clientId:"cid", clientSecret:"sec", tokenUrl: base+"/token", userinfoUrl: base+"/user", emailsUrl: base+"/emails", authorizationUrl: "https://github.com/login/oauth/authorize"}}}});
  const started = await auth.startOAuth("github", {requestUrl:"https://api.example.test/auth/signin/github", transport:"browser", signupConsent:{termsVersion:"terms-2", privacyVersion:"privacy-2"}});
  state.expectedChallenge = new URL(started.redirectUrl).searchParams.get("code_challenge");
  const cb = await auth.handleOAuthCallback("github", {code:"goodcode", state: started.state, cookieState: started.state, requestUrl:"https://api.example.test/auth/callback/github"});
  assert.equal(cb.kind, "email_code_required");
  await new Promise(r=>setTimeout(r,50)); assert.equal(mails.length, 1);
  const code = mails[0].text.match(/(\d{3}) (\d{3})/); assert.ok(code);
  await auth.verifyOAuthEmail(cb.attempt, code[1]+code[2], "browser");
  assert.deepEqual(consents, [[email, {termsVersion:"terms-2", privacyVersion:"privacy-2"}]]);
});

test("oauth merge of an unverified account refuses access prepared before the owner arrived", {skip: !url}, async t => {
  const port = await openPort(t);
  await t.test("exchange code", async t => {
    const {squatter, account, owner} = await preparedTakeover(t, port);
    const prepared = await squatter.signIn({transport: "native", codeChallenge: clientChallenge});
    assert.equal(prepared.userId, account.userId);
    const merged = await owner.signIn();
    assert.equal(merged.userId, account.userId);
    await rejectsWith(squatter.auth.exchangeOAuthCode(prepared.exchangeCode, "native", "", clientVerifier), "invalid_code");
    const session = await owner.auth.exchangeOAuthCode(merged.exchangeCode, "browser", "", merged.exchangeBinding);
    assert.equal((await owner.auth.session(session.credential, "browser")).id, account.userId);
  });
  await t.test("link code", async t => {
    const {account, owner} = await preparedTakeover(t, port);
    const extra = await oauthClient(t, port, {provider: "github", email: "extra-" + randomUUID() + "@example.test"});
    const {linkCode} = await extra.signIn({intent: "link", linkSessionId: account.sessionId});
    const merged = await owner.signIn();
    const session = await owner.auth.exchangeOAuthCode(merged.exchangeCode, "browser", "", merged.exchangeBinding);
    await rejectsWith(extra.auth.linkIdentity(session.credential, {code: linkCode}, "browser"), "invalid_code");
    const {identities} = await owner.auth.listIdentities(session.credential, "browser");
    assert.deepEqual(identities.map(identity => identity.provider), ["google"]);
  });
  await t.test("approved device", async t => {
    const {squatter, account, owner} = await preparedTakeover(t, port);
    const device = await squatter.auth.startDeviceAuthorization({}, "2001:db8::" + randomUUID().slice(0, 4));
    const session = await squatter.auth.session(account.accessToken);
    const described = await squatter.auth.describeDeviceAuthorization(device.userCode, undefined, session);
    await squatter.auth.approveDeviceAuthorization(session, device.userCode, described.approvalToken);
    await owner.signIn();
    await rejectsWith(squatter.auth.pollDeviceAuthorization(device.deviceCode), "access_denied");
  });
  await t.test("second factor", async t => {
    const mfa = async () => ({sealTotp: async () => "sealed", verifyTotp: async () => 1});
    const {squatter, account, owner} = await preparedTakeover(t, port, {mfa});
    const enrolled = await squatter.auth.enrollMfa(account.accessToken, "native");
    await squatter.auth.verifyMfa(account.accessToken, "native", "totp", "123456", enrolled.factor_id);
    const merged = await owner.signIn();
    const session = await owner.auth.exchangeOAuthCode(merged.exchangeCode, "browser", "", merged.exchangeBinding);
    assert.ok((await owner.auth.enrollMfa(session.credential, "browser")).factor_id);
  });
});
test("oauth merge refuses sign-in steps that overlap it", {skip: !url}, async t => {
  const port = await openPort(t);
  const ownerPort = await openPort(t);
  const overlapping = async (t, pattern, options) => {
    const {squatter, account, owner} = await preparedTakeover(t, port, options, ownerPort);
    const during = interruptAfter(port, pattern, async () => { await owner.signIn(); });
    const auth = Reflect.construct(Auth, [during, options?.identityProviders ?? [], Date.now, {}, squatter.auth.options]);
    return {squatter, account, auth};
  };
  await t.test("provider callback", async t => {
    const {squatter, auth} = await overlapping(t, /FROM public\.app_auth_identities WHERE provider/);
    const started = await squatter.start();
    await rejectsWith(auth.handleOAuthCallback("github", {code: "goodcode", state: started.state, cookieState: started.state, requestUrl: requestOrigin + "/auth/callback/github"}), "invalid_credentials");
  });
  await t.test("identity adapter", async t => {
    const identityProviders = [{id: "github", verify: async credential => credential}];
    const {squatter, auth} = await overlapping(t, /^select .*app_auth_identities/is, {identityProviders});
    await rejectsWith(auth.signinIdentity("github", {subject: squatter.subject, verifiedEmail: "unused@example.test"}), "invalid_credentials");
  });
  await t.test("device approval", async t => {
    const {squatter, account, auth} = await overlapping(t, /^select .*app_auth_device_requests/is);
    const device = await squatter.auth.startDeviceAuthorization({}, "2001:db8::" + randomUUID().slice(0, 4));
    const session = await squatter.auth.session(account.accessToken);
    const described = await squatter.auth.describeDeviceAuthorization(device.userCode, undefined, session);
    await rejectsWith(auth.approveDeviceAuthorization(session, device.userCode, described.approvalToken), "invalid_token");
    await rejectsWith(squatter.auth.pollDeviceAuthorization(device.deviceCode), "authorization_pending");
  });
  await t.test("account link", async t => {
    const {squatter, account, auth} = await overlapping(t, /^DELETE FROM public\.app_auth_flow_states WHERE kind/);
    const extra = await oauthClient(t, port, {provider: "github", email: "extra-" + randomUUID() + "@example.test"});
    const {linkCode} = await extra.signIn({intent: "link", linkSessionId: account.sessionId});
    await rejectsWith(auth.linkIdentity(account.accessToken, {code: linkCode}), "invalid_token");
    assert.deepEqual(await port.query("select subject from app_auth_identities where provider='github' and subject=any($1)", [[extra.subject, squatter.subject]]), []);
  });
  await t.test("second factor enrollment", async t => {
    const mfa = async () => ({sealTotp: async () => "sealed", verifyTotp: async () => 1});
    let enrolled;
    // The merge has removed the factors it can see and has not committed, so the old session still reads as valid.
    const merging = interruptAfter(ownerPort, /^DELETE FROM public\.app_auth_mfa_factors/, async () => {
      enrolled = squatter.auth.enrollMfa(account.accessToken, "native")
        .then(factor => squatter.auth.verifyMfa(account.accessToken, "native", "totp", "123456", factor.factor_id));
      await Promise.race([enrolled.catch(() => {}), new Promise(resolve => setTimeout(resolve, 500))]);
    });
    const {squatter, account, owner} = await preparedTakeover(t, port, {mfa}, merging);
    const merged = await owner.signIn();
    const session = await owner.auth.exchangeOAuthCode(merged.exchangeCode, "browser", "", merged.exchangeBinding);
    assert.ok((await owner.auth.enrollMfa(session.credential, "browser")).factor_id);
    await rejectsWith(enrolled, "invalid_token");
  });
});
test("password reset by the owner ends provider sign-in linked before the address was verified", {skip: !url}, async t => {
  const port = await openPort(t), mails = [];
  const email = "reset-" + randomUUID() + "@example.test", linkedEmail = "linked-" + randomUUID() + "@example.test";
  const {auth, signIn, subject} = await oauthClient(t, port, {provider: "github", email: linkedEmail},
    {options: {emailLinkBase: "https://app.example.test", mailer: {send: async mail => { mails.push(mail); }}}});
  const link = async session => auth.linkIdentity(session.accessToken, {code: (await signIn({intent: "link", linkSessionId: session.sessionId})).linkCode});
  const squatter = await auth.signup(email, "correct-horse-123");
  await link(squatter);
  assert.equal((await signIn()).userId, squatter.userId);

  const owner = await resetByMail(auth, mails, email, "owner-horse-456");
  assert.equal(owner.userId, squatter.userId);
  const returned = await signIn();
  const session = await auth.exchangeOAuthCode(returned.exchangeCode, "browser", "", returned.exchangeBinding);
  assert.notEqual((await auth.session(session.credential, "browser")).id, owner.userId);
  assert.deepEqual((await auth.listIdentities(owner.accessToken)).identities, []);

  // The address is verified now, so a later reset keeps what its owner linked.
  await port.query("delete from app_auth_identities where provider='github' and subject=$1", [subject]);
  await link(owner);
  const again = await resetByMail(auth, mails, email, "owner-horse-789");
  assert.deepEqual((await auth.listIdentities(again.accessToken)).identities.map(identity => identity.subject), [subject]);
});
test("email verification ends provider sign-in linked before the address was verified", {skip: !url}, async t => {
  const port = await openPort(t), mails = [];
  const email = "verify-" + randomUUID() + "@example.test", linkedEmail = "linked-" + randomUUID() + "@example.test";
  const options = {emailLinkBase: "https://app.example.test", mailer: {send: async mail => { mails.push(mail); }}};
  const {auth, signIn, subject} = await oauthClient(t, port, {provider: "github", email: linkedEmail}, {options});
  const link = async session => auth.linkIdentity(session.accessToken, {code: (await signIn({intent: "link", linkSessionId: session.sessionId})).linkCode});
  const squatter = await auth.signup(email, "correct-horse-123");
  await link(squatter);

  // The project starts to require verified addresses, and the owner enters the code that a password sign-in mails.
  const strict = new Auth(port, [], Date.now, {}, {...options, email: {verification: "required"}});
  await rejectsWith(strict.signin(email, "correct-horse-123"), "email_not_verified");
  await new Promise(resolve => setImmediate(resolve));
  const verified = await strict.verifyEmail(email, codeIn(mails.at(-1)));
  assert.equal(verified.userId, squatter.userId);
  assert.deepEqual((await strict.listIdentities(verified.accessToken)).identities, []);

  // What the owner links after that stays through a later reset.
  await link(verified);
  const again = await resetByMail(strict, mails, email, "owner-horse-456");
  assert.deepEqual((await strict.listIdentities(again.accessToken)).identities.map(identity => identity.subject), [subject]);
});
test("password reset keeps the host provider of an account that never had a password", {skip: !url}, async t => {
  const mails = [], email = "host-" + randomUUID() + "@example.test", identity = {subject: randomUUID(), verifiedEmail: email};
  const {auth} = await oauthClient(t, await openPort(t), {provider: "github", email}, {
    identityProviders: [{id: "company", verify: async credential => credential}],
    options: {emailLinkBase: "https://app.example.test", mailer: {send: async mail => { mails.push(mail); }}}});
  const account = await auth.signinIdentity("company", identity);
  await resetByMail(auth, mails, email, "owner-horse-456");
  assert.equal((await auth.signinIdentity("company", identity)).userId, account.userId);
});
test("oauth merge works where device authorization and MFA were never installed", {skip: !process.env.CHIK_TEST_OAUTH_DATABASE_URL}, async t => {
  const port = await openPort(t, process.env.CHIK_TEST_OAUTH_DATABASE_URL);
  const {account, owner} = await preparedTakeover(t, port);
  const merged = await owner.signIn();
  assert.equal(merged.userId, account.userId);
  await rejectsWith(owner.auth.session(account.accessToken), "invalid_token");
});
test("revocation and password reset work where device authorization was never installed", {skip: !process.env.CHIK_TEST_OAUTH_DATABASE_URL}, async t => {
  const port = await openPort(t, process.env.CHIK_TEST_OAUTH_DATABASE_URL);
  assert.deepEqual(await port.query("select to_regclass('public.app_auth_device_requests') as found"), [{found: null}]);
  const mails = [], email = "no-device-" + randomUUID() + "@example.test";
  const {auth} = await oauthClient(t, port, {provider: "github", email}, {
    options: {emailLinkBase: "https://app.example.test", mailer: {send: async mail => { mails.push(mail); }}}});
  const first = await auth.signup(email, "correct-horse-123");
  await auth.revokeUserSessions(first.userId);
  await rejectsWith(auth.session(first.accessToken), "invalid_token");
  const second = await auth.signin(email, "correct-horse-123");
  await port.transaction(tx => auth.revokeUserSessions(second.userId, tx));
  await rejectsWith(auth.refresh(second.refreshToken), "session_revoked");
  const third = await auth.signin(email, "correct-horse-123");
  const reset = await resetByMail(auth, mails, email, "owner-horse-456");
  await rejectsWith(auth.session(third.accessToken), "invalid_token");
  assert.equal((await auth.session(reset.accessToken)).id, first.userId);
});
test("oauth exchange codes issued before a user's sessions are revoked are refused", {skip: !url}, async t => {
  const port = await openPort(t), other = await openPort(t), monitor = await openPort(t);
  const client = await oauthClient(t, port, {provider: "github", email: "revoke-" + randomUUID() + "@example.test"});
  const exchange = held => client.auth.exchangeOAuthCode(held.exchangeCode, "browser", "", held.exchangeBinding);

  const issued = await client.signIn();
  await client.auth.revokeUserSessions(issued.userId);
  await rejectsWith(exchange(issued), "invalid_code");

  // An exchange that arrives while the revocation is still open waits for the account and is refused.
  const pending = await client.signIn();
  const [{pid}] = await port.query("select pg_backend_pid() as pid");
  let exchanging;
  await other.transaction(async tx => {
    await client.auth.revokeUserSessions(pending.userId, tx);
    exchanging = exchange(pending);
    exchanging.catch(() => {});
    for (let attempt = 0; ; attempt++) {
      const [row] = await monitor.query("select wait_event_type from pg_stat_activity where pid = $1", [pid]);
      if (row?.wait_event_type === "Lock") break;
      assert.ok(attempt < 500, "the exchange must wait for the account");
      await new Promise(resolve => setTimeout(resolve, 20));
    }
  });
  await rejectsWith(exchanging, "invalid_code");

  assert.equal((await exchange(await client.signIn())).id, issued.userId);
});
