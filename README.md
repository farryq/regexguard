# regexguard

[![npm version](https://img.shields.io/npm/v/@farryq/regexguard.svg)](https://www.npmjs.com/package/@farryq/regexguard)
[![CI](https://github.com/farryq/regexguard/actions/workflows/ci.yml/badge.svg)](https://github.com/farryq/regexguard/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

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

## CI Baseline Diffing & PR Markdown (v0.2.0)

```bash
# Snapshot existing findings once
npx @farryq/regexguard . --save-baseline .regexguard-baseline.json

# Fail PRs only on newly introduced issues + emit Markdown summary
npx @farryq/regexguard . --baseline .regexguard-baseline.json --fail-on high --markdown
```

Supports optional `.regexguardrc.json` config (`ignoreRules`, `failOn`, `baseline`).

## Inline Suppression & GitHub Action (v0.3.0)

Silence vetted exceptions right at the line of code:
```text
// regexguard-disable-next-line RULE_ID
# regexguard-disable-line
```

Write reports cleanly to disk with `--output report.sarif`, or use directly in GitHub Actions:
```yaml
- uses: farryq/regexguard@v0.3.0
  with:
    path: .
    fail-on: high
    sarif-file: regexguard.sarif
```


## Interactive Browser Companion (100% Offline)

Want to test, highlight, and debug regex patterns visually in your browser with zero uploads?
- Try **[RegexSnap — 100% Offline Regex Tester](https://regex.qufengyu.com)**
- Full-stack repo audit: `npx @farryq/repoguard .`
