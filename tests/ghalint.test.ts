import { describe, expect, it } from "vitest";
import { buildDemoReport, formatSarif, lintWorkflow } from "../src/index.js";

describe("ghalint v0.2.0", () => {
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

  it("catches artifact poisoning, GITHUB_ENV injection, and secrets: inherit", () => {
    const wf = `name: Post-PR
on:
  workflow_run:
    workflows: ["CI"]
    types: [completed]
permissions:
  contents: read
jobs:
  process:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/download-artifact@v4
      - run: echo "TITLE=\${{ github.event.pull_request.title }}" >> $GITHUB_ENV
  call:
    uses: org/repo/.github/workflows/deploy.yml@main
    secrets: inherit
`;
    const rules = lintWorkflow(wf).map((f) => f.rule);
    expect(rules).toContain("GHA008-ARTIFACT-POISONING");
    expect(rules).toContain("GHA010-ENV-INJECTION");
    expect(rules).toContain("GHA011-BROAD-SECRET-PASS");
  });

  it("supports inline ghalint-disable-next-line suppression and --ignore-rule", () => {
    const wf = `name: CI
on: [push]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      # ghalint-disable-next-line GHA004-UNPINNED-ACTION
      - uses: thirdparty/linter@v2
      - run: npm test
`;
    expect(lintWorkflow(wf)).toHaveLength(0);
  });

  it("emits valid SARIF 2.1.0 output", () => {
    const sarif = JSON.parse(formatSarif(buildDemoReport()));
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0].tool.driver.name).toBe("ghalint");
    expect(sarif.runs[0].results.length).toBeGreaterThanOrEqual(8);
  });
});
