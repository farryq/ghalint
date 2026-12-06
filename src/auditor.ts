import fs from "node:fs";
import path from "node:path";

export type Severity = "critical" | "high" | "medium";

export interface GhaFinding {
  file: string;
  line: number;
  rule: string;
  severity: Severity;
  message: string;
  fix: string;
}

export interface GhaReport {
  scannedFiles: number;
  totalFindings: number;
  bySeverity: Record<Severity, number>;
  findings: GhaFinding[];
}

const UNTRUSTED_EXPRESSIONS = [
  /github\.event\.issue\.title/,
  /github\.event\.issue\.body/,
  /github\.event\.pull_request\.title/,
  /github\.event\.pull_request\.body/,
  /github\.event\.comment\.body/,
  /github\.event\.review\.body/,
  /github\.event\.head_commit\.message/,
  /github\.head_ref/,
];

const FIRST_PARTY_OWNERS = new Set(["actions", "github"]);

export function lintWorkflow(content: string, fileLabel = ".github/workflows/ci.yml"): GhaFinding[] {
  const findings: GhaFinding[] = [];
  const lines = content.split(/\r?\n/);

  const hasPrTarget = /\bpull_request_target\b/.test(content);
  const hasPr = /\bpull_request(?:_target)?\b/.test(content);
  const hasPermissions = /^\s*permissions\s*:/m.test(content);
  const hasTimeout = /^\s*timeout-minutes\s*:/m.test(content);

  if (!hasPermissions) {
    findings.push({
      file: fileLabel,
      line: 1,
      rule: "GHA003-MISSING-PERMISSIONS",
      severity: "high",
      message: "Workflow does not declare explicit least-privilege permissions.",
      fix: "Add top-level `permissions: { contents: read }` and elevate only specific jobs.",
    });
  }

  if (!hasTimeout) {
    findings.push({
      file: fileLabel,
      line: 1,
      rule: "GHA006-NO-TIMEOUT",
      severity: "medium",
      message: "No job declares timeout-minutes (default 360 min risks runaway CI billing).",
      fix: "Set `timeout-minutes: 15` (or appropriate cap) on each job.",
    });
  }

  let inRunBlock = false;
  let runBlockIndent = 0;

  lines.forEach((raw, idx) => {
    const lineNo = idx + 1;
    const trimmed = raw.trim();
    const indent = raw.length - raw.trimStart().length;

    if (!trimmed || trimmed.startsWith("#")) return;

    if (inRunBlock && indent <= runBlockIndent && !trimmed.startsWith("-")) {
      inRunBlock = false;
    }

    // Check write-all permissions
    if (/^permissions\s*:\s*write-all\b/i.test(trimmed)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "GHA003-WRITE-ALL-PERMS",
        severity: "critical",
        message: "permissions: write-all grants full write tokens to every step.",
        fix: "Replace write-all with minimal explicit scopes (e.g. contents: read).",
      });
    }

    // Check pwn-request: pull_request_target + checkout of PR head
    if (
      hasPrTarget &&
      /ref\s*:\s*\$\{\{\s*github\.event\.pull_request\.head\.(?:sha|ref)\s*\}\}/.test(trimmed)
    ) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "GHA001-PR-TARGET-CHECKOUT",
        severity: "critical",
        message: "Checking out untrusted PR head inside pull_request_target enables arbitrary secret exfiltration.",
        fix: "Use pull_request trigger instead, or never execute code from PR head under pull_request_target.",
      });
    }

    // Check self-hosted runner on PR
    if (hasPr && /^runs-on\s*:.*self-hosted/i.test(trimmed)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "GHA007-SELF-HOSTED-PR",
        severity: "high",
        message: "Running untrusted pull_request code on a self-hosted runner risks host compromise.",
        fix: "Use GitHub-hosted ephemeral runners for pull_request workflows.",
      });
    }

    // Check unpinned third-party action
    const usesMatch = trimmed.match(/^(?:-\s*)?uses\s*:\s*([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)(?:\/[^@]+)?@([^\s#]+)/);
    if (usesMatch) {
      const owner = usesMatch[1].toLowerCase();
      const ref = usesMatch[3];
      const isSha = /^[0-9a-f]{40}$/i.test(ref);
      if (!isSha && !FIRST_PARTY_OWNERS.has(owner)) {
        findings.push({
          file: fileLabel,
          line: lineNo,
          rule: "GHA004-UNPINNED-ACTION",
          severity: "high",
          message: `Third-party action "${usesMatch[1]}/${usesMatch[2]}@${ref}" is not pinned to a full 40-char commit SHA.`,
          fix: `Pin to an immutable commit SHA: uses: ${usesMatch[1]}/${usesMatch[2]}@<40-char-sha> # ${ref}`,
        });
      }
    }

    // Detect run: block start or single-line run:
    const isRunLine = /^(?:-\s*)?run\s*:/.test(trimmed);
    if (isRunLine && /[|>][-+]?\s*$/.test(trimmed)) {
      inRunBlock = true;
      runBlockIndent = indent;
    }

    if (isRunLine || inRunBlock) {
      for (const expr of UNTRUSTED_EXPRESSIONS) {
        if (/\$\{\{[^}]*\}\}/.test(trimmed) && expr.test(trimmed)) {
          findings.push({
            file: fileLabel,
            line: lineNo,
            rule: "GHA002-SCRIPT-INJECTION",
            severity: "critical",
            message: "Untrusted GitHub event expression interpolated directly into a shell command.",
            fix: "Bind the expression to a step env: variable and quote \"$VAR\" in shell.",
          });
          break;
        }
      }

      if (/(?:echo|printf)\s+.*\$\{\{\s*secrets\./i.test(trimmed)) {
        findings.push({
          file: fileLabel,
          line: lineNo,
          rule: "GHA005-SECRET-IN-ECHO",
          severity: "critical",
          message: "Directly printing ${{ secrets.* }} risks leaking secrets into logs or artifacts.",
          fix: "Pass secrets via env: variables and never echo them.",
        });
      }
    }
  });

  return findings;
}

export function buildReport(findings: GhaFinding[], scannedFiles: number): GhaReport {
  const bySeverity: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
  };
  for (const f of findings) bySeverity[f.severity]++;
  return {
    scannedFiles,
    totalFindings: findings.length,
    bySeverity,
    findings,
  };
}

export function auditPath(targetPath: string): GhaReport {
  const abs = path.resolve(targetPath);
  const stat = fs.statSync(abs);
  const files: string[] = [];

  if (stat.isFile()) {
    files.push(abs);
  } else {
    const wfDir = path.join(abs, ".github", "workflows");
    const scanDir = fs.existsSync(wfDir) && fs.statSync(wfDir).isDirectory() ? wfDir : abs;
    for (const entry of fs.readdirSync(scanDir, { withFileTypes: true })) {
      if (entry.isFile() && /\.ya?ml$/i.test(entry.name)) {
        files.push(path.join(scanDir, entry.name));
      }
    }
  }

  const baseDir = stat.isDirectory() ? abs : path.dirname(abs);
  const findings: GhaFinding[] = [];
  for (const fp of files.sort()) {
    const rel = path.relative(baseDir, fp) || path.basename(fp);
    findings.push(...lintWorkflow(fs.readFileSync(fp, "utf8"), rel));
  }
  return buildReport(findings, files.length);
}

export function buildDemoReport(): GhaReport {
  const demoYaml = `name: PR Review
on:
  pull_request_target:
permissions: write-all
jobs:
  review:
    runs-on: self-hosted
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - uses: thirdparty/ai-reviewer@main
      - name: Greet
        run: echo "PR: \${{ github.event.pull_request.title }}"
`;
  const findings = lintWorkflow(demoYaml, ".github/workflows/pr-review.yml");
  return buildReport(findings, 1);
}
