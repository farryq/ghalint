import { describe, expect, it } from "vitest";
import { hardenWorkflowYaml } from "../src/index.js";

describe("ghalint v0.6.0 hardenWorkflowYaml", () => {
  it("injects least-privilege permissions and concurrency cancel-in-progress before jobs:", () => {
    const raw = `name: CI\non: [push, pull_request]\n\njobs:\n  test:\n    runs-on: ubuntu-latest\n`;
    const res = hardenWorkflowYaml(raw);
    expect(res.changes).toHaveLength(2);
    expect(res.hardened).toContain("permissions:\n  contents: read");
    expect(res.hardened).toContain("cancel-in-progress: true");
    expect(res.hardened.indexOf("permissions:")).toBeLessThan(res.hardened.indexOf("jobs:"));
  });
});
