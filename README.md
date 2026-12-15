# ghalint

**Zero-dependency local GitHub Actions workflow security & supply-chain auditor.**

## What's New in v0.2.0

- **SARIF 2.1.0 Output (`--format sarif`)**: Upload findings directly to GitHub Code Scanning.
- **5 New Supply-Chain Rules**: `GHA008-ARTIFACT-POISONING` (`workflow_run` + `download-artifact`), `GHA009-UNPINNED-CONTAINER`, `GHA010-ENV-INJECTION` (`GITHUB_ENV` / `GITHUB_PATH`), `GHA011-BROAD-SECRET-PASS` (`secrets: inherit`), `GHA012-CURL-PIPE-SH`.
- **Inline Suppression & Rule Ignores**: `# ghalint-disable-next-line <RULE>` and `--ignore-rule <list>`.

## Quick Start

```bash
# Instant zero-config demo
npx @farryq/ghalint --demo

# Audit .github/workflows in current repo
npx @farryq/ghalint .

# Generate SARIF 2.1.0 for GitHub Security tab
npx @farryq/ghalint .github/workflows --format sarif --out ghalint.sarif
```

## License

MIT © [farryq](https://github.com/farryq)


## v0.6.0 Auto-Harden GitHub Actions Workflows (`--harden`)

Inject least-privilege `permissions: { contents: read }` and `concurrency: { cancel-in-progress: true }` into any workflow YAML:

```bash
npx @farryq/ghalint --harden .github/workflows/ci.yml --out .github/workflows/ci.yml
```
