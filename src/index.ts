export {
  lintWorkflow,
  auditPath,
  buildReport,
  buildDemoReport,
  hardenWorkflowYaml,
  type HardenWorkflowResult,
  type Severity,
  type GhaFinding,
  type GhaReport,
  type GhaLintOptions,
} from "./auditor.js";

export { formatTable, formatMarkdown, formatHtml, formatSarif } from "./reporter.js";
export {
  findingFingerprint,
  saveBaseline,
  loadBaseline,
  filterReportWithBaseline,
  loadConfig,
  type GhalintConfig,
  type BaselineFile,
} from "./baseline.js";
