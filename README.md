# ghalint

**Zero-dependency local GitHub Actions workflow security & supply-chain auditor.**

Catch `pull_request_target` pwn-requests, `${{ github.event.* }}` shell script injections, `permissions: write-all`, unpinned third-party actions, self-hosted PR runners, leaked `secrets.*` echoes, and missing `timeout-minutes` in < 1 second.

## Quick Start

```bash
# Instant zero-config demo
npx @farryq/ghalint --demo

# Audit .github/workflows in current repo
npx @farryq/ghalint .

# CI gate on Critical / High issues
npx @farryq/ghalint .github/workflows --fail-on-high --format markdown

# Generate standalone HTML report
npx @farryq/ghalint . --format html --out ghalint-report.html
```

## GitHub Actions

```yaml
- uses: farryq/ghalint@v0.1.0
  with:
    path: .github/workflows
    fail-on-high: "true"
    format: markdown
```

## License

MIT © [farryq](https://github.com/farryq)
