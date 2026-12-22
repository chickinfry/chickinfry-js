// Alpha flow case AF-01: a browser client signs up, confirms the verification
// email, signs in, saves a record, reads it back in a separate request, and
// observes the queued job. The driver reports what each step returned. It does
// not read the suite's expected values; the shared runner owns assertions.
//
// Commands arrive as one JSON line on stdin, so a password never travels in
// them. The runner sends a passwordRef and passes the value on fd 3 with the
// other credentials.

export const alphaFlowVersion = "typescript-alpha-flow-v1";
export const alphaFlowCase = "AF-01";
export const alphaFlowCapabilities = ["client.create", "client.call", "alpha-flow"];

// alphaFlowSteps is the observation order. Every language driver reports the
// same keys in the same order so the runner can compare languages directly.
export const alphaFlowSteps = Object.freeze([
  "signup", "verify", "sessionAfterVerify", "logout", "sessionAfterLogout",
  "signin", "sessionAfterSignin", "save", "fetch", "fetchMissing",
]);

// alphaFlowFields lists what a step may report. SDK responses hold emails,
// session ids and record bodies, so only these named facts leave the driver.
const alphaFlowFields = Object.freeze({
  logout: [],
  signup: ["accepted", "attempt"],
  verify: ["codeShape", "acceptedAsMailed", "emailVerified"],
  sessionAfterVerify: ["emailMatches", "emailVerified", "sessionPresent"],
  sessionAfterSignin: ["emailMatches", "emailVerified", "sessionPresent"],
  signin: ["emailMatches", "emailVerified"],
  save: ["id", "bodyMatches"],
  fetch: ["idMatches", "bodyMatches"],
});

// alphaFlowMustFail lists steps whose success is a contract failure. They
// report one fixed value so a leaked response never reaches the report.
const alphaFlowMustFail = Object.freeze(["sessionAfterLogout", "fetchMissing"]);

const spaced = /^[0-9]{3} [0-9]{3}$/;
const compact = /^[0-9]{6}$/;

export class AlphaFlow {
  steps = new Map();

  constructor(client, credentials = new Map()) {
    if (!client?.auth || !client?.notes) throw new Error("invalid_args");
    this.client = client;
    this.credentials = credentials;
    this.email = "";
    this.passwordRef = "";
    this.saved = undefined;
  }

  // password reads one credential that arrived on fd 3.
  password(ref) {
    if (typeof ref !== "string" || ref === "") throw new Error("invalid_args");
    const value = this.credentials.get(ref);
    if (typeof value !== "string" || value === "") throw new Error("invalid_reference");
    return value;
  }

  async step(name, work) {
    try {
      const value = await work();
      if (alphaFlowMustFail.includes(name)) return this.record(name, {status: "unexpected-ok"});
      const facts = {};
      for (const key of alphaFlowFields[name]) if (key in value) facts[key] = value[key];
      return this.record(name, {status: "ok", ...facts});
    } catch (error) {
      // An SDK error carries an HTTP status. Anything else is a driver or
      // transport failure and stops the case.
      if (typeof error?.status !== "number" || typeof error.code !== "string") throw error;
      return this.record(name, {status: "sdk-error", httpStatus: error.status, code: error.code});
    }
  }

  record(name, observation) {
    this.steps.set(name, observation);
    return observation;
  }

  async command(command, args) {
    switch (command) {
      case "handshake":
        if (!args.protocolVersions?.includes(2)) throw new Error("protocol_mismatch");
        return {protocolVersion: 2, driverVersion: alphaFlowVersion, caseId: alphaFlowCase, capabilities: alphaFlowCapabilities};
      case "alpha-flow.signup": {
        if (typeof args.email !== "string" || args.email === "" || this.steps.has("signup")) throw new Error("invalid_args");
        this.email = args.email;
        const password = this.password(args.passwordRef);
        this.passwordRef = args.passwordRef;
        return this.step("signup", async () => {
          const output = await this.client.auth.signup({email: this.email, password});
          this.attempt = output.attempt;
          return {accepted: output.accepted === true, attempt: typeof output.attempt === "string" && output.attempt !== ""};
        });
      }
      case "alpha-flow.verify": {
        // The runner passes the code exactly as the mail shows it.
        if (this.steps.get("signup")?.status !== "ok" || typeof args.code !== "string" ||
            !spaced.test(args.code) && !compact.test(args.code) || this.steps.has("verify")) throw new Error("invalid_args");
        return this.step("verify", async () => {
          const codeShape = spaced.test(args.code) ? "spaced" : "compact";
          const accept = (code) => this.client.auth.verifyEmail({attempt: this.attempt, code});
          try {
            const output = await accept(args.code);
            return {codeShape, acceptedAsMailed: true, emailVerified: output.emailVerified === true};
          } catch (error) {
            // One more try with the mail's grouping removed. A server that
            // counts attempts sees two; the report shows that as
            // acceptedAsMailed false.
            if (error?.code !== "invalid_code" || codeShape !== "spaced") throw error;
            const output = await accept(args.code.replace(" ", ""));
            return {codeShape, acceptedAsMailed: false, emailVerified: output.emailVerified === true};
          }
        });
      }
      case "alpha-flow.session": {
        if (!["sessionAfterVerify", "sessionAfterSignin"].includes(args.as) || !["verify", "signin"].includes(args.after) || this.steps.get(args.after)?.status !== "ok") throw new Error("invalid_args");
        return this.step(args.as, async () => {
          const output = await this.client.auth.session({});
          return {emailMatches: output.email === this.email, emailVerified: output.emailVerified === true, sessionPresent: typeof output.sessionId === "string" && output.sessionId !== ""};
        });
      }
      case "alpha-flow.logout": {
        if (this.steps.get("sessionAfterVerify")?.status !== "ok" || this.steps.has("logout")) throw new Error("invalid_args");
        return this.step("logout", async () => this.client.auth.logout({}));
      }
      case "alpha-flow.session-after-logout": {
        if (this.steps.get("logout")?.status !== "ok" || this.steps.has("sessionAfterLogout")) throw new Error("invalid_args");
        return this.step("sessionAfterLogout", async () => this.client.auth.session({}));
      }
      case "alpha-flow.signin": {
        if (this.steps.get("logout")?.status !== "ok" || this.steps.has("signin")) throw new Error("invalid_args");
        const password = this.password(args.passwordRef ?? this.passwordRef);
        return this.step("signin", async () => {
          const output = await this.client.auth.signin({email: this.email, password});
          return {emailMatches: output.email === this.email, emailVerified: output.emailVerified === true};
        });
      }
      case "alpha-flow.save": {
        if (typeof args.body !== "string" || args.body === "" || this.steps.get("signin")?.status !== "ok" || this.steps.has("save")) throw new Error("invalid_args");
        return this.step("save", async () => {
          this.saved = await this.client.notes.create({body: args.body});
          return {id: typeof this.saved.id === "string" && this.saved.id !== "", bodyMatches: this.saved.body === args.body};
        });
      }
      case "alpha-flow.fetch": {
        // A separate request reads the record saved by the previous step.
        const saved = this.steps.get("save");
        if (saved?.status !== "ok" || this.steps.has("fetch") || args.id !== undefined && args.id !== this.saved.id) throw new Error("invalid_args");
        return this.step("fetch", async () => {
          const output = await this.client.notes.get({id: this.saved.id});
          return {idMatches: output.id === this.saved.id, bodyMatches: output.body === this.saved.body};
        });
      }
      case "alpha-flow.fetch-missing": {
        if (typeof args.id !== "string" || args.id === "" || this.steps.get("save")?.status !== "ok" || this.steps.has("fetchMissing")) throw new Error("invalid_args");
        return this.step("fetchMissing", async () => this.client.notes.get({id: args.id}));
      }
      case "alpha-flow.queue-observe": {
        // The runner reads the queue table after save and passes one row per
        // queued job. The driver records the shape and leaves it unasserted.
        if (this.steps.get("save")?.status !== "ok" || !Array.isArray(args.rows) || this.steps.has("queue")) throw new Error("invalid_args");
        const rows = args.rows.map((row) => {
          if (typeof row.operation !== "string" || !Number.isInteger(row.attempts) || typeof row.state !== "string" || !["pending", "leased", "completed", "failed"].includes(row.state)) throw new Error("invalid_args");
          return {operation: row.operation, attempts: row.attempts, state: row.state};
        });
        const queue = {status: "ok", accepted: rows.length, rows};
        this.steps.set("queue", queue);
        return queue;
      }
      case "alpha-flow.report": {
        const observations = {};
        for (const name of alphaFlowSteps) observations[name] = this.steps.get(name) ?? {status: "not-run"};
        if (this.steps.has("queue")) observations.queue = this.steps.get("queue");
        return {caseId: alphaFlowCase, driverVersion: alphaFlowVersion, observations};
      }
      default: throw new Error("unimplemented");
    }
  }
}
