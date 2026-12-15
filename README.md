# jwtlint

Zero-dependency local **JWT Security & Misconfiguration** static auditor — catches `alg: "none"`, `jwt.decode()` without verification, weak hardcoded secrets, missing `algorithms` allowlists (algorithm confusion), missing/excessive expiration, `ignoreExpiration: true`, and sensitive payload claims across codebases and raw JWT tokens.

## Quick Start

```bash
npx @farryq/jwtlint --demo
npx @farryq/jwtlint src/ --sarif > jwtlint.sarif
npx @farryq/jwtlint --token "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0."
```

## Rules (8)
- `JWT001-ALG-NONE` (Critical) — `alg: "none"` unsigned token acceptance
- `JWT002-DECODE-WITHOUT-VERIFY` (Critical) — `jwt.decode()` or `verify_signature=False`
- `JWT003-WEAK-SECRET` (Critical) — short or default hardcoded HMAC secret
- `JWT004-MISSING-ALGORITHMS-OPTION` (High) — `jwt.verify()` without explicit `algorithms` allowlist
- `JWT005-NO-EXPIRATION` (High) — `jwt.sign()` missing `expiresIn` / `exp`
- `JWT006-EXCESSIVE-EXPIRATION` (Medium) — token lifetime > 30 days
- `JWT007-IGNORE-EXPIRATION` (Critical) — `ignoreExpiration: true` / `verify_exp: False`
- `JWT008-SENSITIVE-PAYLOAD-CLAIM` (High) — password/SSN/API key stored in base64 payload

## License
MIT

## CI Baseline Diffing & PR Markdown (v0.2.0)

```bash
# Snapshot existing findings once
npx @farryq/jwtlint . --save-baseline .jwtlint-baseline.json

# Fail PRs only on newly introduced issues + emit Markdown summary
npx @farryq/jwtlint . --baseline .jwtlint-baseline.json --fail-on high --markdown
```

Supports optional `.jwtlintrc.json` config (`ignoreRules`, `failOn`, `baseline`).

## Inline Suppression & GitHub Action (v0.3.0)

Silence vetted exceptions right at the line of code:
```text
// jwtlint-disable-next-line RULE_ID
# jwtlint-disable-line
```

Write reports cleanly to disk with `--output report.sarif`, or use directly in GitHub Actions:
```yaml
- uses: farryq/jwtlint@v0.3.0
  with:
    path: .
    fail-on: high
    sarif-file: jwtlint.sarif
```


## Interactive Browser Companion (100% Offline)

Need to decode and inspect JWT headers & claims visually in your browser without sending tokens to any server?
- Try **[JWTLens — 100% Offline JWT Debugger](https://jwt.qufengyu.com)**
- Full-stack repo audit: `npx @farryq/repoguard .`
