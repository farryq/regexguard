import fs from "node:fs";
import path from "node:path";

export type Severity = "critical" | "high" | "medium" | "low";

export interface RegexFinding {
  file: string;
  line: number;
  rule: string;
  severity: Severity;
  pattern: string;
  message: string;
  fix: string;
}

export interface RegexReport {
  scannedFiles: number;
  patternsChecked: number;
  totalFindings: number;
  bySeverity: Record<Severity, number>;
  findings: RegexFinding[];
}

const SKIP_DIRS = new Set([".git", "node_modules", "dist", "build", ".venv", "__pycache__", "target"]);
const CODE_EXTS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".rb", ".java", ".rs"]);

export function auditRegexPattern(pattern: string, file = "app.ts", line = 1): RegexFinding[] {
  const findings: RegexFinding[] = [];

  if (/\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*]|\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)\{\d+,/.test(pattern)) {
    findings.push({
      file,
      line,
      rule: "RGX001-NESTED-QUANTIFIER",
      severity: "critical",
      pattern,
      message: `Nested quantifier in /${pattern}/ can trigger exponential ReDoS backtracking.`,
      fix: "Flatten nested quantifiers into a single linear character class or atomic/possessive structure.",
    });
  }

  const altMatch = pattern.match(/\(([^()|]+)\|([^()|]+)\)[+*]/);
  if (altMatch) {
    const [, a, b] = altMatch;
    if (a === b || a.startsWith(b) || b.startsWith(a) || (/\\w/.test(a) && /[a-z]/i.test(b)) || (/\\w/.test(b) && /[a-z]/i.test(a))) {
      findings.push({
        file,
        line,
        rule: "RGX002-OVERLAPPING-ALTERNATION",
        severity: "high",
        pattern,
        message: `Overlapping alternation "(${a}|${b})+" causes exponential backtracking on non-matching input.`,
        fix: "Factor out common prefixes or make alternation branches mutually exclusive.",
      });
    }
  }

  if (/\.\*[+*?]?\.\*|\.\+[+*?]?\.\+/.test(pattern)) {
    findings.push({
      file,
      line,
      rule: "RGX003-ADJACENT-WILDCARDS",
      severity: "high",
      pattern,
      message: `Adjacent unbounded wildcards (.*.* or .+.+) in /${pattern}/ cause quadratic backtracking.`,
      fix: "Collapse adjacent wildcards or replace with negated character classes (e.g. [^/]+).",
    });
  }

  if (/\\s\+\.\*\\s\+|\\s\+\$$/.test(pattern) && pattern.includes(".*")) {
    findings.push({
      file,
      line,
      rule: "RGX006-POLYNOMIAL-WHITESPACE",
      severity: "medium",
      pattern,
      message: `Polynomial whitespace backtracking pattern in /${pattern}/.`,
      fix: "Use String.prototype.trim() or bounded non-greedy matching instead of \\s+.*\\s+.",
    });
  }

  if (/\(\||\|\)/.test(pattern)) {
    findings.push({
      file,
      line,
      rule: "RGX007-EMPTY-ALTERNATION",
      severity: "low",
      pattern,
      message: `Empty alternation branch in /${pattern}/ matches empty strings unexpectedly.`,
      fix: "Use optional quantifier '?' instead of an empty alternation branch.",
    });
  }

  const boundMatch = pattern.match(/\{\d+,(\d+)\}/);
  if (boundMatch && Number(boundMatch[1]) >= 10000) {
    findings.push({
      file,
      line,
      rule: "RGX008-EXCESSIVE-QUANTIFIER-RANGE",
      severity: "medium",
      pattern,
      message: `Huge bounded quantifier {...,${boundMatch[1]}} can cause CPU/memory spikes.`,
      fix: "Lower the upper bound or validate input length before running the regex.",
    });
  }

  if (/\\[1-9][+*]/.test(pattern)) {
    findings.push({
      file,
      line,
      rule: "RGX009-QUANTIFIED-BACKREFERENCE",
      severity: "high",
      pattern,
      message: `Quantified backreference in /${pattern}/ can trigger super-linear/NP-complete backtracking.`,
      fix: "Avoid quantifiers on backreferences; validate repeated tokens in linear application code.",
    });
  }

  return findings;
}

export interface RedosRiskScore {
  pattern: string;
  score: number;
  risk: "safe" | "moderate" | "high" | "critical";
  findings: RegexFinding[];
}

export function scoreRedosRisk(pattern: string): RedosRiskScore {
  const findings = auditRegexPattern(pattern);
  const weights: Record<Severity, number> = { critical: 60, high: 35, medium: 15, low: 5 };
  const rawScore = findings.reduce((sum, f) => sum + weights[f.severity], 0);
  const score = Math.min(100, rawScore);
  const risk: RedosRiskScore["risk"] = score >= 60 ? "critical" : score >= 35 ? "high" : score >= 15 ? "moderate" : "safe";
  return { pattern, score, risk, findings };
}

export function lintSourceCode(content: string, fileLabel = "app.ts"): { count: number; findings: RegexFinding[] } {
  const findings: RegexFinding[] = [];
  const lines = content.split(/\r?\n/);
  let count = 0;

  lines.forEach((raw, idx) => {
    const lineNo = idx + 1;
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("#") || trimmed.startsWith("*")) return;

    // Detect dynamic new RegExp(var) without string literal
    if (/\bnew\s+RegExp\(\s*(?!['"`])[A-Za-z_$][A-Za-z0-9_$.[\]]*/.test(raw)) {
      count++;
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "RGX004-DYNAMIC-REGEXP-INPUT",
        severity: "high",
        pattern: trimmed.slice(0, 60),
        message: "Dynamic variable passed directly to new RegExp() without escaping (ReDoS / injection risk).",
        fix: "Escape untrusted input with RegExp.escape() or a literal pattern before constructing RegExp.",
      });
    }

    // Extract regex literals /.../flags or new RegExp("...") or re.compile(r"...")
    const patterns: string[] = [];
    const litRe = /(?:[=:(,\[]|\breturn)\s*\/((?:[^/\\\n]|\\.)+)\/[gimsuvy]*/g;
    let m: RegExpExecArray | null;
    while ((m = litRe.exec(raw)) !== null) {
      if (m[1] && !m[1].startsWith("*")) patterns.push(m[1]);
    }
    const ctorRe = /(?:new\s+RegExp|re\.compile)\(\s*r?['"]((?:[^'"\\]|\\.)+)['"]/g;
    while ((m = ctorRe.exec(raw)) !== null) {
      if (m[1]) patterns.push(m[1]);
    }

    for (const pat of patterns) {
      count++;
      findings.push(...auditRegexPattern(pat, fileLabel, lineNo));
      if (/(?:email|auth|token|url|domain|origin|admin)/i.test(raw) && !pat.startsWith("^") && !pat.endsWith("$")) {
        findings.push({
          file: fileLabel,
          line: lineNo,
          rule: "RGX005-UNANCHORED-SENSITIVE-MATCH",
          severity: "medium",
          pattern: pat,
          message: `Security/validation regex /${pat}/ lacks ^ and $ anchors (substring bypass risk).`,
          fix: "Anchor the full match with ^...$ when validating emails, URLs, origins, or auth tokens.",
        });
      }
    }
  });

  return { count, findings };
}

export function buildReport(findings: RegexFinding[], scannedFiles: number, patternsChecked: number): RegexReport {
  const bySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) bySeverity[f.severity]++;
  return { scannedFiles, patternsChecked, totalFindings: findings.length, bySeverity, findings };
}

export function auditPath(targetPath: string): RegexReport {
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
  const findings: RegexFinding[] = [];
  let patternsChecked = 0;

  for (const fp of files.sort()) {
    const rel = path.relative(baseDir, fp) || path.basename(fp);
    const res = lintSourceCode(fs.readFileSync(fp, "utf8"), rel);
    patternsChecked += res.count;
    findings.push(...res.findings);
  }

  return buildReport(findings, files.length, patternsChecked);
}

export function buildDemoReport(): RegexReport {
  const demoCode = `const emailCheck = /^([a-zA-Z0-9]+)+@example\\.com$/;
const overlap = /(foo|foobar)+/;
const wildcard = /.*.*end/;
const dynamicRe = new RegExp(req.query.search);
const originCheck = /trusted\\.example\\.com/;
`;
  const res = lintSourceCode(demoCode, "src/validator.ts");
  return buildReport(res.findings, 1, res.count);
}
