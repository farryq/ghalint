import { describe, expect, it } from "vitest";
import { lintWorkflow } from "../src/auditor.js";

describe("ghalint v0.5.0 rules", () => {
  it("flags GHA016-SELF-HOSTED-PR-RUNNER and GHA017-PERSIST-CREDENTIALS-WRITE", () => {
    const wf = `on: [pull_request]\npermissions:\n  contents: write\njobs:\n  ci:\n    runs-on: self-hosted\n    steps:\n      - uses: actions/checkout@v4\n`;
    const f = lintWorkflow(wf, ".github/workflows/pr.yml");
    expect(f.some((x) => x.rule === "GHA016-SELF-HOSTED-PR-RUNNER")).toBe(true);
    expect(f.some((x) => x.rule === "GHA017-PERSIST-CREDENTIALS-WRITE")).toBe(true);
  });
});
