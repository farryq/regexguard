# regexguard

Zero-dependency local **ReDoS (Catastrophic Backtracking) & Regex Security Auditor** for JS/TS, Python, Go, Ruby, Java, and Rust — catches nested quantifiers, overlapping alternations, adjacent wildcards, dynamic `new RegExp(userInput)` injection, and unanchored validation regexes in CI.

## Quick Start

```bash
npx @farryq/regexguard --demo
npx @farryq/regexguard src/ --sarif > regexguard.sarif
npx @farryq/regexguard --pattern "(a+)+$"
```

## Rules (8)
- `RGX001-NESTED-QUANTIFIER` (Critical) — e.g. `(a+)+`, `(\w+)*` exponential ReDoS
- `RGX002-OVERLAPPING-ALTERNATION` (High) — e.g. `(foo|foobar)+`
- `RGX003-ADJACENT-WILDCARDS` (High) — `.*.*` or `.+.+` quadratic backtracking
- `RGX004-DYNAMIC-REGEXP-INPUT` (High) — unescaped variable in `new RegExp(input)`
- `RGX005-UNANCHORED-SENSITIVE-MATCH` (Medium) — email/origin/auth regex missing `^` / `$`
- `RGX006-POLYNOMIAL-WHITESPACE` (Medium) — `\s+.*\s+` polynomial backtracking
- `RGX007-EMPTY-ALTERNATION` (Low) — `(foo|)` unexpected empty match
- `RGX008-EXCESSIVE-QUANTIFIER-RANGE` (Medium) — `{1,50000}` huge repetition bound

## License
MIT
