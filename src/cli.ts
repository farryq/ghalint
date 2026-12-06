#!/usr/bin/env node
import fs from "node:fs";
import { auditPath, buildDemoReport } from "./auditor.js";
import { formatHtml, formatMarkdown, formatSarif, formatTable } from "./reporter.js";

function printHelp(): void {
  console.log(`
ghalint v0.2.0 — Zero-dependency GitHub Actions workflow security auditor

Usage:
  ghalint [path] [options]

Options:
  --format <fmt>        Output format: table | json | markdown | html | sarif (default: table)
  --out <file>          Write report to file
  --ignore-rule <list>  Comma-separated rule IDs to ignore
  --fail-on-high        Exit with code 1 if any critical or high finding is detected
  --fail-on-any         Exit with code 1 if any finding is detected
  --demo                Run a zero-config synthetic demo
  -h, --help            Show help
`);
}

function main(): void {
  const args = process.argv.slice(2);
  if (args.includes("-h") || args.includes("--help")) {
    printHelp();
    process.exit(0);
  }

  let target = ".";
  let format: "table" | "json" | "markdown" | "html" | "sarif" = "table";
  let outFile: string | undefined;
  let failOnHigh = false;
  let failOnAny = false;
  let demo = false;
  const ignoreRules: string[] = [];

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--fail-on-high") failOnHigh = true;
    else if (a === "--fail-on-any") failOnAny = true;
    else if (a === "--demo") demo = true;
    else if (a === "--ignore-rule" && args[i + 1]) {
      for (const r of args[++i].split(",")) {
        if (r.trim()) ignoreRules.push(r.trim());
      }
    } else if (a === "--format" && args[i + 1]) {
      const f = args[++i];
      if (f === "table" || f === "json" || f === "markdown" || f === "html" || f === "sarif") {
        format = f;
      }
    } else if (a === "--out" && args[i + 1]) {
      outFile = args[++i];
    } else if (!a.startsWith("-")) {
      target = a;
    }
  }

  const report = demo ? buildDemoReport() : auditPath(target, { ignoreRules });
  const rendered =
    format === "json"
      ? JSON.stringify(report, null, 2)
      : format === "markdown"
        ? formatMarkdown(report)
        : format === "html"
          ? formatHtml(report)
          : format === "sarif"
            ? formatSarif(report)
            : formatTable(report);

  if (outFile) {
    fs.writeFileSync(outFile, rendered, "utf8");
    console.log(`Wrote report to ${outFile}`);
  } else {
    console.log(rendered);
  }

  if (!demo) {
    if (failOnAny && report.totalFindings > 0) process.exit(1);
    if (failOnHigh && (report.bySeverity.critical > 0 || report.bySeverity.high > 0)) {
      process.exit(1);
    }
  }
}

main();
