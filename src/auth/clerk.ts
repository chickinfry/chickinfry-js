import { createRemoteJWKSet, customFetch, errors, jwtVerify } from "jose";
import { AuthError } from "./core/errors.js";
import { normalizeEmail } from "./core/rules.js";
import type { VendorSessionVerifier } from "./runtime.js";

/** Builds the Clerk adapter for a fixed connection; the JWKS cache is scoped to that connection. */
export function createClerkSessionVerifier({issuer, audience, origins}: {
  readonly issuer: string;
  readonly audience: string;
  readonly origins: readonly string[];
}): VendorSessionVerifier {
  const issuerURL = new URL(issuer);
  if (issuerURL.protocol !== "https:" || issuer !== issuerURL.origin || !audience || !origins.length) {
    throw new Error("Invalid Clerk connection.");
  }
  const keys = createRemoteJWKSet(new URL("/.well-known/jwks.json", issuerURL), {
    timeoutDuration: 2_000,
    async [customFetch](url, options) {
      try {
        const response = await fetch(url, options);
        if (response.status === 200) return response;
      } catch {}
      throw new AuthError("service_unavailable", 503);
    },
  });
  const allowedOrigins = new Set(origins);
  return async request => {
    const header = request.headers.get("authorization");
    if (header === null) return null;
    const invalid = () => new AuthError("invalid_token", 401);
    if (header.length > 8_192) throw invalid();
    const token = /^Bearer ([\w-]+\.[\w-]+\.[\w-]+)$/i.exec(header)?.[1];
    if (!token) throw invalid();
    try {
      const {payload, protectedHeader} = await jwtVerify(token, keys, {
        algorithms: ["RS256"], issuer, audience, maxTokenAge: 300,
        requiredClaims: ["aud", "azp", "exp", "iat", "nbf", "sub", "sid", "v"],
      });
      if (typeof protectedHeader.kid !== "string" || !protectedHeader.kid ||
          payload.v !== 2 || payload.aud !== audience || payload.exp! <= payload.iat! ||
          payload.exp! - payload.iat! > 300 || payload.act !== undefined ||
          (payload.sts !== undefined && payload.sts !== "active") ||
          typeof payload.azp !== "string" || !allowedOrigins.has(payload.azp) ||
          typeof payload.sub !== "string" || !/^user_[A-Za-z0-9]{1,128}$/.test(payload.sub) ||
          typeof payload.sid !== "string" || !/^sess_[A-Za-z0-9]{1,128}$/.test(payload.sid) ||
          typeof payload.email !== "string" || payload.email_verified !== true) throw invalid();
      return {provider: "clerk:" + issuer, subject: payload.sub, sessionId: payload.sid,
        email: normalizeEmail(payload.email), expiresAt: new Date(payload.exp! * 1000).toISOString()};
    } catch (error) {
      if (error instanceof AuthError && error.code === "service_unavailable") throw error;
      if (error instanceof errors.JOSEError &&
          ["ERR_JOSE_GENERIC", "ERR_JWKS_INVALID", "ERR_JWKS_TIMEOUT"].includes(error.code)) {
        throw new AuthError("service_unavailable", 503);
      }
      throw invalid();
    }
  };
}
