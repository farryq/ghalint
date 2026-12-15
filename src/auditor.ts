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

export interface GhaLintOptions {
  ignoreRules?: string[];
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

function parseDisabledRules(commentLine: string): Set<string> | null {
  const m = commentLine.match(/ghalint-disable(?:-next-line|-line)?(?:\s+([A-Z0-9,\s_-]+))?/i);
  if (!m) return null;
  if (!m[1] || !m[1].trim()) return new Set(["*"]);
  return new Set(
    m[1]
      .split(/[,\s]+/)
      .map((r) => r.trim().toUpperCase())
      .filter(Boolean)
  );
}

export function lintWorkflow(
  content: string,
  fileLabel = ".github/workflows/ci.yml",
  options: GhaLintOptions = {}
): GhaFinding[] {
  const rawFindings: GhaFinding[] = [];
  const lines = content.split(/\r?\n/);
  const ignoredSet = new Set((options.ignoreRules ?? []).map((r) => r.toUpperCase()));

  const hasPrTarget = /\bpull_request_target\b/.test(content);
  const hasPr = /\bpull_request(?:_target)?\b/.test(content);
  const hasWorkflowRun = /\bworkflow_run\b/.test(content);
  const hasPermissions = /^\s*permissions\s*:/m.test(content);
  const hasTimeout = /^\s*timeout-minutes\s*:/m.test(content);

  // Track inline suppressions per line number
  const suppressedAtLine = new Map<number, Set<string>>();
  lines.forEach((raw, idx) => {
    const lineNo = idx + 1;
    if (/ghalint-disable-next-line/i.test(raw)) {
      const rules = parseDisabledRules(raw);
      if (rules) suppressedAtLine.set(lineNo + 1, rules);
    } else if (/ghalint-disable-line/i.test(raw)) {
      const rules = parseDisabledRules(raw);
      if (rules) suppressedAtLine.set(lineNo, rules);
    }
  });

  const push = (f: GhaFinding) => {
    const ruleUpper = f.rule.toUpperCase();
    if (ignoredSet.has(ruleUpper)) return;
    const lineSup = suppressedAtLine.get(f.line);
    if (lineSup && (lineSup.has("*") || lineSup.has(ruleUpper))) return;
    rawFindings.push(f);
  };

  if (!hasPermissions) {
    push({
      file: fileLabel,
      line: 1,
      rule: "GHA003-MISSING-PERMISSIONS",
      severity: "high",
      message: "Workflow does not declare explicit least-privilege permissions.",
      fix: "Add top-level `permissions: { contents: read }` and elevate only specific jobs.",
    });
  }

  if (!hasTimeout) {
    push({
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

    if (/^permissions\s*:\s*write-all\b/i.test(trimmed)) {
      push({
        file: fileLabel,
        line: lineNo,
        rule: "GHA003-WRITE-ALL-PERMS",
        severity: "critical",
        message: "permissions: write-all grants full write tokens to every step.",
        fix: "Replace write-all with minimal explicit scopes (e.g. contents: read).",
      });
    }

    if (
      hasPrTarget &&
      /ref\s*:\s*\$\{\{\s*github\.event\.pull_request\.head\.(?:sha|ref)\s*\}\}/.test(trimmed)
    ) {
      push({
        file: fileLabel,
        line: lineNo,
        rule: "GHA001-PR-TARGET-CHECKOUT",
        severity: "critical",
        message: "Checking out untrusted PR head inside pull_request_target enables arbitrary secret exfiltration.",
        fix: "Use pull_request trigger instead, or never execute code from PR head under pull_request_target.",
      });
    }

    if (hasPr && /^runs-on\s*:.*self-hosted/i.test(trimmed)) {
      push({
        file: fileLabel,
        line: lineNo,
        rule: "GHA007-SELF-HOSTED-PR",
        severity: "high",
        message: "Running untrusted pull_request code on a self-hosted runner risks host compromise.",
        fix: "Use GitHub-hosted ephemeral runners for pull_request workflows.",
      });
    }

    if (hasWorkflowRun && /uses\s*:\s*actions\/download-artifact@/i.test(trimmed)) {
      push({
        file: fileLabel,
        line: lineNo,
        rule: "GHA008-ARTIFACT-POISONING",
        severity: "high",
        message: "Downloading untrusted artifacts in a privileged workflow_run trigger risks artifact poisoning.",
        fix: "Validate/parse downloaded artifacts as pure data in an isolated directory; never execute them.",
      });
    }

    if (/^secrets\s*:\s*inherit\b/i.test(trimmed)) {
      push({
        file: fileLabel,
        line: lineNo,
        rule: "GHA011-BROAD-SECRET-PASS",
        severity: "high",
        message: "secrets: inherit forwards every repository/org secret to the called reusable workflow.",
        fix: "Pass only the specific secrets required by the reusable workflow.",
      });
    }

    if (/^runs-on\s*:\s*.*self-hosted/i.test(trimmed) && /\bpull_request(?:_target)?\b/.test(content)) {
      push({
        file: fileLabel,
        line: lineNo,
        rule: "GHA016-SELF-HOSTED-PR-RUNNER",
        severity: "high",
        message: "Self-hosted runner triggered on pull_request risks executing untrusted fork code on internal infrastructure.",
        fix: "Use GitHub-hosted ephemeral runners for pull_request workflows or require maintainer approval.",
      });
    }

    if (/uses\s*:\s*actions\/checkout@/.test(trimmed) && /\bcontents\s*:\s*write\b/.test(content) && !/persist-credentials\s*:\s*false/.test(content)) {
      push({
        file: fileLabel,
        line: lineNo,
        rule: "GHA017-PERSIST-CREDENTIALS-WRITE",
        severity: "medium",
        message: "actions/checkout persists write-scoped GITHUB_TOKEN in .git/config unless persist-credentials: false is set.",
        fix: "Set with: { persist-credentials: false } on actions/checkout when contents: write is enabled.",
      });
    }

    const containerImgMatch = trimmed.match(/^(?:container|image)\s*:\s*["']?([^\s"'#]+)["']?/);
    if (containerImgMatch && !trimmed.startsWith("uses:")) {
      const img = containerImgMatch[1];
      if (img && img !== "{" && (img.endsWith(":latest") || (!img.includes(":") && !img.includes("@sha256:") && img.includes("/")))) {
        push({
          file: fileLabel,
          line: lineNo,
          rule: "GHA009-UNPINNED-CONTAINER",
          severity: "medium",
          message: `Job container image "${img}" is unpinned.`,
          fix: "Pin an explicit version tag or @sha256 digest.",
        });
      }
    }

    const usesMatch = trimmed.match(/^(?:-\s*)?uses\s*:\s*([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)(?:\/[^@]+)?@([^\s#]+)/);
    if (usesMatch) {
      const owner = usesMatch[1].toLowerCase();
      const ref = usesMatch[3];
      const isSha = /^[0-9a-f]{40}$/i.test(ref);
      if (!isSha && !FIRST_PARTY_OWNERS.has(owner)) {
        push({
          file: fileLabel,
          line: lineNo,
          rule: "GHA004-UNPINNED-ACTION",
          severity: "high",
          message: `Third-party action "${usesMatch[1]}/${usesMatch[2]}@${ref}" is not pinned to a full 40-char commit SHA.`,
          fix: `Pin to an immutable commit SHA: uses: ${usesMatch[1]}/${usesMatch[2]}@<40-char-sha> # ${ref}`,
        });
      }
    }

    const isRunLine = /^(?:-\s*)?run\s*:/.test(trimmed);
    if (isRunLine && /[|>][-+]?\s*$/.test(trimmed)) {
      inRunBlock = true;
      runBlockIndent = indent;
    }

    if (isRunLine || inRunBlock) {
      for (const expr of UNTRUSTED_EXPRESSIONS) {
        if (/\$\{\{[^}]*\}\}/.test(trimmed) && expr.test(trimmed)) {
          if (/>>\s*["']?\$?\{?GITHUB_(?:ENV|PATH)\}?"?/.test(trimmed)) {
            push({
              file: fileLabel,
              line: lineNo,
              rule: "GHA010-ENV-INJECTION",
              severity: "critical",
              message: "Writing untrusted event data into GITHUB_ENV or GITHUB_PATH enables arbitrary code execution.",
              fix: "Sanitize untrusted input or pass it as a step output without writing raw newlines to GITHUB_ENV/GITHUB_PATH.",
            });
          } else {
            push({
              file: fileLabel,
              line: lineNo,
              rule: "GHA002-SCRIPT-INJECTION",
              severity: "critical",
              message: "Untrusted GitHub event expression interpolated directly into a shell command.",
              fix: "Bind the expression to a step env: variable and quote \"$VAR\" in shell.",
            });
          }
          break;
        }
      }

      if (/(?:echo|printf)\s+.*\$\{\{\s*secrets\./i.test(trimmed)) {
        push({
          file: fileLabel,
          line: lineNo,
          rule: "GHA005-SECRET-IN-ECHO",
          severity: "critical",
          message: "Directly printing ${{ secrets.* }} risks leaking secrets into logs or artifacts.",
          fix: "Pass secrets via env: variables and never echo them.",
        });
      }

      if (/(?:curl|wget)[^|]*\|\s*(?:sh|bash|zsh)\b/i.test(trimmed)) {
        push({
          file: fileLabel,
          line: lineNo,
          rule: "GHA012-CURL-PIPE-SH",
          severity: "high",
          message: "Piping remote curl/wget output directly into a shell is a supply-chain risk.",
          fix: "Download the installer, verify its SHA-256 checksum, then execute.",
        });
      }

      if (/::(?:set-output|save-state)\b/.test(trimmed)) {
        push({
          file: fileLabel,
          line: lineNo,
          rule: "GHA015-DEPRECATED-SETOUTPUT",
          severity: "medium",
          message: "Deprecated ::set-output / ::save-state command is disabled on modern GitHub runners.",
          fix: "Write outputs to $GITHUB_OUTPUT or $GITHUB_STATE instead.",
        });
      }
    }

    if (/uses\s*:\s*[^@\s]+\/\.github\/workflows\/[^@\s]+@(?:main|master|v\d[\w.-]*)\b/i.test(trimmed)) {
      push({
        file: fileLabel,
        line: lineNo,
        rule: "GHA013-UNPINNED-REUSABLE-WF",
        severity: "high",
        message: "Reusable workflow is referenced by a mutable branch/tag instead of a commit SHA.",
        fix: "Pin the reusable workflow call to a full 40-char commit SHA.",
      });
    }

    if (/actions\/checkout@/i.test(trimmed) && !/persist-credentials\s*:\s*false/i.test(content)) {
      push({
        file: fileLabel,
        line: lineNo,
        rule: "GHA014-PERSIST-CREDENTIALS",
        severity: "medium",
        message: "actions/checkout persists GITHUB_TOKEN in .git/config by default.",
        fix: "Set `with: { persist-credentials: false }` unless subsequent steps push to git.",
      });
    }
  });

  return rawFindings;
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

export function auditPath(targetPath: string, options: GhaLintOptions = {}): GhaReport {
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
    findings.push(...lintWorkflow(fs.readFileSync(fp, "utf8"), rel, options));
  }
  return buildReport(findings, files.length);
}

export interface HardenWorkflowResult {
  hardened: string;
  changes: string[];
}

export function hardenWorkflowYaml(content: string): HardenWorkflowResult {
  const changes: string[] = [];
  const additions: string[] = [];

  if (!/^\s*permissions\s*:/m.test(content)) {
    additions.push("permissions:\n  contents: read");
    changes.push("Added least-privilege top-level permissions: { contents: read }.");
  }

  if (!/^\s*concurrency\s*:/m.test(content)) {
    additions.push("concurrency:\n  group: ${{ github.workflow }}-${{ github.ref }}\n  cancel-in-progress: true");
    changes.push("Added concurrency group with cancel-in-progress: true.");
  }

  if (additions.length === 0) {
    return { hardened: content, changes };
  }

  const jobsMatch = content.match(/^jobs\s*:/m);
  if (jobsMatch && jobsMatch.index !== undefined) {
    const before = content.slice(0, jobsMatch.index).trimEnd();
    const after = content.slice(jobsMatch.index);
    return {
      hardened: `${before}\n\n${additions.join("\n\n")}\n\n${after}`,
      changes,
    };
  }
  return {
    hardened: `${additions.join("\n\n")}\n\n${content}`,
    changes,
  };
}

export function buildDemoReport(): GhaReport {
  const demoYaml = `name: PR Review
on:
  pull_request_target:
permissions: write-all
jobs:
  review:
    runs-on: self-hosted
    container: node:latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - uses: thirdparty/ai-reviewer@main
      - name: Greet
        run: echo "PR: \${{ github.event.pull_request.title }}"
      - name: Install tool
        run: curl -fsSL https://example.com/install.sh | bash
`;
  const findings = lintWorkflow(demoYaml, ".github/workflows/pr-review.yml");
  return buildReport(findings, 1);
}
