import { describe, expect, it } from "vitest";
import { auditRawJwtToken, buildDemoReport } from "../src/auditor.js";
import { renderSarif } from "../src/reporter.js";

describe("jwtlint", () => {
  it("catches all major JWT code misconfigurations and emits valid SARIF 2.1.0", () => {
    const rep = buildDemoReport();
    const rules = new Set(rep.findings.map((f) => f.rule));
    expect(rules.has("JWT001-ALG-NONE")).toBe(true);
    expect(rules.has("JWT002-DECODE-WITHOUT-VERIFY")).toBe(true);
    expect(rules.has("JWT003-WEAK-SECRET")).toBe(true);
    expect(rules.has("JWT004-MISSING-ALGORITHMS-OPTION")).toBe(true);
    expect(rules.has("JWT005-NO-EXPIRATION")).toBe(true);
    expect(rules.has("JWT006-EXCESSIVE-EXPIRATION")).toBe(true);
    expect(rules.has("JWT007-IGNORE-EXPIRATION")).toBe(true);
    expect(rules.has("JWT008-SENSITIVE-PAYLOAD-CLAIM")).toBe(true);
    const sarif = JSON.parse(renderSarif(rep));
    expect(sarif.version).toBe("2.1.0");
  });

  it("audits raw unsigned JWT tokens with sensitive claims", () => {
    const header = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url");
    const payload = Buffer.from(JSON.stringify({ sub: "u1", password: "demo" })).toString("base64url");
    const findings = auditRawJwtToken(`${header}.${payload}.`);
    expect(findings.some((f) => f.rule === "JWT001-ALG-NONE")).toBe(true);
    expect(findings.some((f) => f.rule === "JWT005-NO-EXPIRATION")).toBe(true);
    expect(findings.some((f) => f.rule === "JWT008-SENSITIVE-PAYLOAD-CLAIM")).toBe(true);
  });
});
