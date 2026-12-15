import { describe, expect, it } from "vitest";
import { auditRegexPattern, scoreRedosRisk } from "../src/auditor.js";

describe("regexguard v0.5.0 backreference rule & ReDoS scorer", () => {
  it("flags quantified backreferences", () => {
    const findings = auditRegexPattern("(\\w+)\\1+");
    expect(findings.some((f) => f.rule === "RGX009-QUANTIFIED-BACKREFERENCE")).toBe(true);
  });

  it("scores ReDoS risk accurately", () => {
    expect(scoreRedosRisk("^[a-z0-9_-]{3,16}$").risk).toBe("safe");
    expect(scoreRedosRisk("^(a+)+$").risk).toBe("critical");
    expect(scoreRedosRisk("^(a+)+$").score).toBeGreaterThanOrEqual(60);
  });
});
