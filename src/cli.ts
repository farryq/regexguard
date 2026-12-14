import { auditPath, auditRegexPattern, buildDemoReport, buildReport } from "./auditor.js";
import { renderSarif, renderTerminal } from "./reporter.js";

function main(): void {
  const args = process.argv.slice(2);
  if (args.includes("-h") || args.includes("--help")) {
    console.log(`regexguard v0.1.0 — Zero-dependency ReDoS & regex security auditor

Usage:
  regexguard [path] [--json | --sarif] [--fail-on critical|high|medium|low]
  regexguard --pattern "<regex>"
  regexguard --demo`);
    return;
  }

  const isDemo = args.includes("--demo");
  const isJson = args.includes("--json");
  const isSarif = args.includes("--sarif");
  const patIdx = args.indexOf("--pattern");
  const failIdx = args.indexOf("--fail-on");
  const failOn = failIdx >= 0 ? args[failIdx + 1] : undefined;

  let report;
  if (isDemo) {
    report = buildDemoReport();
  } else if (patIdx >= 0 && args[patIdx + 1]) {
    const findings = auditRegexPattern(args[patIdx + 1], "<cli>", 1);
    report = buildReport(findings, 1, 1);
  } else {
    const target = args.find((a) => !a.startsWith("-")) ?? ".";
    report = auditPath(target);
  }

  if (isSarif) console.log(renderSarif(report));
  else if (isJson) console.log(JSON.stringify(report, null, 2));
  else console.log(renderTerminal(report));

  if (!isDemo && failOn) {
    const order = ["low", "medium", "high", "critical"];
    const threshold = order.indexOf(failOn);
    if (threshold >= 0 && report.findings.some((f) => order.indexOf(f.severity) >= threshold)) {
      process.exitCode = 1;
    }
  }
}

main();
