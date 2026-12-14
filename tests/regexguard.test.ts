import { describe, expect, it } from "vitest";
import { auditRegexPattern, lintSourceCode } from "../src/auditor.js";
import { renderSarif } from "../src/reporter.js";

describe("regexguard", () => {
  it("detects nested quantifiers, overlapping alternations, adjacent wildcards, and huge ranges", () => {
    expect(auditRegexPattern("(a+)+").some((f) => f.rule === "RGX001-NESTED-QUANTIFIER")).toBe(true);
    expect(auditRegexPattern("(foo|foobar)+").some((f) => f.rule === "RGX002-OVERLAPPING-ALTERNATION")).toBe(true);
    expect(auditRegexPattern(".*.*foo").some((f) => f.rule === "RGX003-ADJACENT-WILDCARDS")).toBe(true);
    expect(auditRegexPattern("(abc|)").some((f) => f.rule === "RGX007-EMPTY-ALTERNATION")).toBe(true);
    expect(auditRegexPattern("a{1,50000}").some((f) => f.rule === "RGX008-EXCESSIVE-QUANTIFIER-RANGE")).toBe(true);
  });

  it("detects dynamic RegExp input and unanchored auth/origin patterns", () => {
    const code = `const r = new RegExp(userInput);\nconst originRe = /acme\\.com/;\n`;
    const res = lintSourceCode(code, "auth.ts");
    expect(res.findings.some((f) => f.rule === "RGX004-DYNAMIC-REGEXP-INPUT")).toBe(true);
    expect(res.findings.some((f) => f.rule === "RGX005-UNANCHORED-SENSITIVE-MATCH")).toBe(true);
    const sarif = JSON.parse(renderSarif({ scannedFiles: 1, patternsChecked: res.count, totalFindings: res.findings.length, bySeverity: { critical: 0, high: 1, medium: 1, low: 0 }, findings: res.findings }));
    expect(sarif.version).toBe("2.1.0");
  });
});
