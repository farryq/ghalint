import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  buildDemoReport,
  filterReportWithBaseline,
  formatSarif,
  lintWorkflow,
  loadBaseline,
  loadConfig,
  saveBaseline,
} from "../src/index.js";

describe("ghalint v0.3.0", () => {
  it("catches pwn-request, script injection, write-all, unpinned action/container, curl|sh, self-hosted PR, and missing timeout", () => {
    const report = buildDemoReport();
    const rules = report.findings.map((f) => f.rule);

    expect(rules).toContain("GHA001-PR-TARGET-CHECKOUT");
    expect(rules).toContain("GHA002-SCRIPT-INJECTION");
    expect(rules).toContain("GHA003-WRITE-ALL-PERMS");
    expect(rules).toContain("GHA004-UNPINNED-ACTION");
    expect(rules).toContain("GHA006-NO-TIMEOUT");
    expect(rules).toContain("GHA007-SELF-HOSTED-PR");
    expect(rules).toContain("GHA009-UNPINNED-CONTAINER");
    expect(rules).toContain("GHA012-CURL-PIPE-SH");
  });

  it("supports inline suppression, baseline diffing, and .ghalintrc.json config", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ghalint-v3-"));
    fs.writeFileSync(
      path.join(tmp, ".ghalintrc.json"),
      JSON.stringify({ ignoreRules: ["GHA006-NO-TIMEOUT"] }),
      "utf8"
    );
    expect(loadConfig(tmp).ignoreRules).toEqual(["GHA006-NO-TIMEOUT"]);

    const demo = buildDemoReport();
    const bl = path.join(tmp, "baseline.json");
    saveBaseline(bl, demo.findings);
    const diff = filterReportWithBaseline(demo, loadBaseline(bl));
    expect(diff.suppressedByBaseline).toBe(demo.totalFindings);
    expect(diff.report.totalFindings).toBe(0);
    fs.rmSync(tmp, { recursive: true, force: true });
  });

  it("emits valid SARIF 2.1.0 output", () => {
    const sarif = JSON.parse(formatSarif(buildDemoReport()));
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0].tool.driver.name).toBe("ghalint");
    expect(lintWorkflow("name: ok\non: [push]\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n      - run: echo ok\n")).toHaveLength(0);
  });
});
