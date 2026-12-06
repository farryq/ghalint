import { describe, expect, it } from "vitest";
import { buildDemoReport, lintWorkflow } from "../src/index.js";

describe("ghalint", () => {
  it("catches pwn-request checkout, script injection, write-all, unpinned third-party action, self-hosted PR, and missing timeout", () => {
    const report = buildDemoReport();
    const rules = report.findings.map((f) => f.rule);

    expect(rules).toContain("GHA001-PR-TARGET-CHECKOUT");
    expect(rules).toContain("GHA002-SCRIPT-INJECTION");
    expect(rules).toContain("GHA003-WRITE-ALL-PERMS");
    expect(rules).toContain("GHA004-UNPINNED-ACTION");
    expect(rules).toContain("GHA006-NO-TIMEOUT");
    expect(rules).toContain("GHA007-SELF-HOSTED-PR");
  });

  it("passes a hardened least-privilege workflow with zero findings", () => {
    const clean = `name: CI
on: [push, pull_request]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v4
      - uses: thirdparty/linter@aabbccddeeff00112233445566778899aabbccdd
      - run: npm test
`;
    expect(lintWorkflow(clean)).toHaveLength(0);
  });
});
