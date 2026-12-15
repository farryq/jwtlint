import fs from "node:fs";
import path from "node:path";

export type Severity = "critical" | "high" | "medium" | "low";

export interface JwtFinding {
  file: string;
  line: number;
  rule: string;
  severity: Severity;
  message: string;
  fix: string;
}

export interface JwtReport {
  scannedFiles: number;
  totalFindings: number;
  bySeverity: Record<Severity, number>;
  findings: JwtFinding[];
}

const SKIP_DIRS = new Set([".git", "node_modules", "dist", "build", ".venv", "__pycache__", ".next"]);
const CODE_EXTS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".rb", ".java", ".php"]);

export function auditRawJwtToken(token: string, fileLabel = "<token>"): JwtFinding[] {
  const findings: JwtFinding[] = [];
  const parts = token.trim().split(".");
  if (parts.length !== 3) return findings;
  try {
    const header = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8")) as Record<string, unknown>;
    const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")) as Record<string, unknown>;

    if (String(header.alg ?? "").toLowerCase() === "none") {
      findings.push({
        file: fileLabel,
        line: 1,
        rule: "JWT001-ALG-NONE",
        severity: "critical",
        message: 'JWT header specifies alg="none" (unsigned token bypass).',
        fix: "Reject unsigned tokens and enforce RS256, ES256, or HS256 with a strong secret.",
      });
    }
    if (typeof header.jku === "string" || typeof header.x5u === "string") {
      findings.push({
        file: fileLabel,
        line: 1,
        rule: "JWT009-UNTRUSTED-JKU-X5U",
        severity: "critical",
        message: "JWT header embeds remote jku/x5u key URL (risks SSRF and attacker-controlled key injection).",
        fix: "Ignore jku/x5u headers and fetch JWKS only from a hardcoded trusted issuer URL.",
      });
    }
    if (typeof header.kid === "string" && /(?:\.\.[/\\]|['";]|\bUNION\b|\bSELECT\b)/i.test(header.kid)) {
      findings.push({
        file: fileLabel,
        line: 1,
        rule: "JWT010-KID-INJECTION",
        severity: "critical",
        message: `Suspicious JWT 'kid' header "${header.kid.slice(0, 32)}" contains path-traversal or SQLi characters.`,
        fix: "Validate 'kid' against a strict alphanumeric allowlist (^[A-Za-z0-9_-]{1,64}$) before lookup.",
      });
    }
    if (payload.exp === undefined) {
      findings.push({
        file: fileLabel,
        line: 1,
        rule: "JWT005-NO-EXPIRATION",
        severity: "high",
        message: "JWT payload lacks an 'exp' expiration claim.",
        fix: "Always set a short-lived exp claim (e.g. 15m–1h) on issued tokens.",
      });
    }
    for (const k of Object.keys(payload)) {
      if (/^(?:password|passwd|secret|ssn|credit_?card|api_?key)$/i.test(k)) {
        findings.push({
          file: fileLabel,
          line: 1,
          rule: "JWT008-SENSITIVE-PAYLOAD-CLAIM",
          severity: "high",
          message: `Sensitive field "${k}" stored in base64-encoded JWT payload (readable by anyone).`,
          fix: "Never store secrets or PII in JWT payloads; keep only opaque subject/role identifiers.",
        });
      }
    }
  } catch {
    // ignore non-JSON token
  }
  return findings;
}

export function lintJwtSource(content: string, fileLabel = "auth.ts"): JwtFinding[] {
  const findings: JwtFinding[] = [];
  const lines = content.split(/\r?\n/);

  lines.forEach((raw, idx) => {
    const lineNo = idx + 1;
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("#")) return;

    if (/(?:algorithm|algorithms|alg)\s*[:=]\s*(?:\[\s*)?['"]none['"]/i.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "JWT001-ALG-NONE",
        severity: "critical",
        message: 'JWT configuration permits algorithm "none" (signature bypass vulnerability).',
        fix: 'Restrict algorithms explicitly to ["RS256"] or ["HS256"].',
      });
    }

    if (
      /\bjwt\.decode\s*\(/.test(raw) &&
      !/verify/i.test(raw)
    ) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "JWT002-DECODE-WITHOUT-VERIFY",
        severity: "critical",
        message: "jwt.decode() parses unverified token claims without checking the cryptographic signature.",
        fix: "Use jwt.verify() with an explicit secret/public key and algorithm allowlist.",
      });
    }

    if (/verify_signature['"]?\s*[:=]\s*False\b/i.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "JWT002-DECODE-WITHOUT-VERIFY",
        severity: "critical",
        message: "JWT signature verification is explicitly disabled (verify_signature=False).",
        fix: "Enable signature verification before trusting any JWT claims.",
      });
    }

    const weakSecret = raw.match(/\bjwt\.(?:sign|verify)\s*\([^,]+,\s*['"]([^'"]+)['"]/);
    if (weakSecret && (weakSecret[1].length < 16 || /^(?:secret|password|changeme|dev|test|jwt[_-]?secret)/i.test(weakSecret[1]))) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "JWT003-WEAK-SECRET",
        severity: "critical",
        message: `Weak or hardcoded JWT signing secret ("${weakSecret[1].slice(0, 12)}...") is vulnerable to offline brute-force.`,
        fix: "Load a >=256-bit random secret from environment/KMS or use asymmetric RS256/ES256 keys.",
      });
    }

    if (/\bjwt\.verify\s*\([^)]+\)/.test(raw) && !/\balgorithms\s*:/.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "JWT004-MISSING-ALGORITHMS-OPTION",
        severity: "high",
        message: "jwt.verify() called without an explicit algorithms allowlist (algorithm-confusion attack risk).",
        fix: 'Pass { algorithms: ["RS256"] } (or ["HS256"]) as the third argument to jwt.verify().',
      });
    }

    if (/\bjwt\.sign\s*\([^)]+\)/.test(raw) && !/\b(?:expiresIn|exp)\b/.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "JWT005-NO-EXPIRATION",
        severity: "high",
        message: "jwt.sign() issues a token without an expiresIn / exp expiration.",
        fix: 'Pass { expiresIn: "15m" } or include a short-lived exp timestamp.',
      });
    }

    const longExp = raw.match(/\bexpiresIn\s*:\s*['"](\d+)([dy])['"]/i);
    if (longExp) {
      const val = Number(longExp[1]);
      const unit = longExp[2].toLowerCase();
      if (unit === "y" || (unit === "d" && val > 30)) {
        findings.push({
          file: fileLabel,
          line: lineNo,
          rule: "JWT006-EXCESSIVE-EXPIRATION",
          severity: "medium",
          message: `JWT expiresIn="${longExp[1]}${longExp[2]}" exceeds 30 days, increasing stolen-token blast radius.`,
          fix: "Use short-lived access tokens (15m–1h) paired with rotatable refresh tokens.",
        });
      }
    }

    if (/\b(?:ignoreExpiration\s*:\s*true|verify_exp['"]?\s*:\s*False)\b/i.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "JWT007-IGNORE-EXPIRATION",
        severity: "critical",
        message: "JWT expiration checking is disabled (expired/revoked tokens remain valid forever).",
        fix: "Remove ignoreExpiration: true / verify_exp: False.",
      });
    }

    if (/\bjwt\.sign\s*\(\s*\{[^}]*\b(?:password|passwd|secret|ssn|creditCard|apiKey)\b/i.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "JWT008-SENSITIVE-PAYLOAD-CLAIM",
        severity: "high",
        message: "Sensitive field embedded inside jwt.sign() payload (JWTs are only base64-encoded, not encrypted).",
        fix: "Remove passwords/PII/secrets from JWT claims.",
      });
    }

    if (/\b(?:header|decoded\.header)\.(?:jku|x5u)\b/.test(raw) && /\b(?:fetch|axios|got|get)\s*\(/.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "JWT009-UNTRUSTED-JKU-X5U",
        severity: "critical",
        message: "Code fetches JWKS/certificate directly from untrusted JWT header.jku or header.x5u.",
        fix: "Never fetch signing keys from URLs inside an unverified JWT header; pin the issuer JWKS URL.",
      });
    }
  });

  return findings;
}

export function buildReport(findings: JwtFinding[], scannedFiles: number): JwtReport {
  const bySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) bySeverity[f.severity]++;
  return { scannedFiles, totalFindings: findings.length, bySeverity, findings };
}

export function auditPath(targetPath: string): JwtReport {
  const abs = path.resolve(targetPath);
  const stat = fs.statSync(abs);
  const files: string[] = [];

  if (stat.isFile()) {
    files.push(abs);
  } else {
    const walk = (dir: string) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        if (SKIP_DIRS.has(entry.name)) continue;
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(full);
        else if (entry.isFile() && CODE_EXTS.has(path.extname(entry.name).toLowerCase())) files.push(full);
      }
    };
    walk(abs);
  }

  const baseDir = stat.isDirectory() ? abs : path.dirname(abs);
  const findings: JwtFinding[] = [];
  for (const fp of files.sort()) {
    const rel = path.relative(baseDir, fp) || path.basename(fp);
    findings.push(...lintJwtSource(fs.readFileSync(fp, "utf8"), rel));
  }
  return buildReport(findings, files.length);
}

export function buildDemoReport(): JwtReport {
  const demoCode = `const payload = jwt.decode(req.headers.authorization);
const verified = jwt.verify(token, "secret");
const signed = jwt.sign({ sub: user.id, password: user.password }, "changeme");
const longLived = jwt.sign({ sub: user.id }, process.env.JWT_KEY, { expiresIn: "365d" });
const insecure = jwt.verify(token, pubKey, { algorithms: ["none"], ignoreExpiration: true });
`;
  return buildReport(lintJwtSource(demoCode, "src/auth.ts"), 1);
}
