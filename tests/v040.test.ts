import { describe, expect, it } from "vitest";
import { lintWorkflow } from "../src/index.js";

describe("ghalint v0.4.0 supply-chain & hygiene rules", () => {
  it("catches unpinned reusable workflow, persist-credentials default, and deprecated ::set-output", () => {
    const wf = `name: Release
on: [push]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v4
      - run: echo "::set-output name=ver::1.0.0"
  deploy:
    uses: org/repo/.github/workflows/deploy.yml@main
`;
    const rules = lintWorkflow(wf).map((f) => f.rule);
    expect(rules).toContain("GHA013-UNPINNED-REUSABLE-WF");
    expect(rules).toContain("GHA014-PERSIST-CREDENTIALS");
    expect(rules).toContain("GHA015-DEPRECATED-SETOUTPUT");
  });
});
