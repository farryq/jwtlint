import { describe, expect, it } from "vitest";
import { auditRawJwtToken, lintJwtSource } from "../src/auditor.js";

function makeJwt(header: Record<string, unknown>, payload: Record<string, unknown>): string {
  const b64 = (obj: Record<string, unknown>) => Buffer.from(JSON.stringify(obj)).toString("base64url");
  return `${b64(header)}.${b64(payload)}.sig`;
}

describe("jwtlint v0.5.0 jku/x5u & kid injection rules", () => {
  it("flags jku/x5u and kid path traversal in raw JWT tokens", () => {
    const tok = makeJwt({ alg: "RS256", jku: "https://evil.test/jwks.json", kid: "../../etc/passwd" }, { sub: "1", exp: 9999999999 });
    const findings = auditRawJwtToken(tok);
    expect(findings.some((f) => f.rule === "JWT009-UNTRUSTED-JKU-X5U")).toBe(true);
    expect(findings.some((f) => f.rule === "JWT010-KID-INJECTION")).toBe(true);
  });

  it("flags fetching untrusted header.jku in source code", () => {
    const src = "const jwks = await fetch(decoded.header.jku);\n";
    expect(lintJwtSource(src, "auth.ts").some((f) => f.rule === "JWT009-UNTRUSTED-JKU-X5U")).toBe(true);
  });
});
