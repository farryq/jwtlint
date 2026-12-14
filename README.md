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
