# vetlo

**Pre-execution supply-chain guard for cloned repositories and PR lockfile diffs.**

Single static binary. Zero third-party Go dependencies. No SaaS account or API keys. Fail-closed by default across Linux, macOS, and Windows.

![vetlo terminal walkthrough: check on untrusted repo, diff on PR lockfile and hook-script tampering, and clean pass](docs/demo.gif)

`vetlo` closes the gap before `npm ci`, `cargo test`, or your IDE/AI agent runs untrusted code:
- **Cloned repos (`vetlo check`):** Read-only scan (never follows symlinks, never executes repo code) for IDE/agent/container hooks, install scripts, registry redirects, Unicode/Trojan-Source traps, OSV malware (`MAL-*`), and risk-aware release cooldowns.
- **Pull requests (`vetlo diff`):** Flags newly added/bumped packages, same-version URL or integrity swaps, edits to scripts behind existing hooks (even when `package.json` is untouched), and `.vetlo.json` policy changes.

## Install

```bash
go install github.com/alboumKW/vetlo/cmd/vetlo@latest
```

Or build from source:

```bash
git clone https://github.com/alboumKW/vetlo.git && cd vetlo
go build -o vetlo ./cmd/vetlo
```

## Usage

```bash
# 1. Local preflight right after git clone (offline traps + risk-aware 7d cooldown + OSV)
vetlo check ./cloned-repo

# Pure offline preflight (zero network calls)
vetlo check ./cloned-repo --offline

# 2. PR / branch diff audit (loads .vetlo.json from the trusted base commit only)
vetlo diff origin/main...HEAD

# Check uncommitted working-tree changes against HEAD
vetlo diff HEAD

# Export Markdown summary and SARIF 2.1.0 in one pass
vetlo diff origin/main...HEAD --min-age 7d --markdown-out summary.md --sarif-out vetlo.sarif
```

## CI/CD

### GitHub Actions (PR Gate + Job Summary + SARIF)

```yaml
name: Supply-Chain Guard
on:
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  vetlo:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          fetch-depth: 0
      - uses: alboumKW/vetlo@v0.1.1
        with:
          mode: diff
          min-age: 7d
          fail-on: high
          sarif-file: vetlo.sarif
      - if: always() && hashFiles('vetlo.sarif') != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: vetlo.sarif
```

### GitLab CI (Merge Request Gate)

```yaml
vetlo:
  stage: test
  image: golang:1.24
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  variables:
    GIT_DEPTH: "0"
  script:
    - go install github.com/alboumKW/vetlo/cmd/vetlo@v0.1.1
    - vetlo diff "$CI_MERGE_REQUEST_DIFF_BASE_SHA...HEAD" --min-age 7d --fail-on high --markdown-out vetlo.md --sarif-out vetlo.sarif
  artifacts:
    when: always
    paths: [vetlo.md, vetlo.sarif]
```

## Built-in Rules

| Rule | Severity | Detects |
| --- | --- | --- |
| `VLT001` | critical | Known malicious package in OpenSSF Malicious Packages (`OSV MAL-*`) |
| `VLT002` | low / med / high | Package newer than `--min-age` (default `7d`): clean updates emit a `low`/`medium` notice; risky fresh releases (npm install scripts/gypfile or first version, PyPI sdist-only/yanked, Cargo new/yanked crate, or concurrent OSV hit) escalate to `high` |
| `VLT003` | low / med / high | Known vulnerability in OSV (`GHSA-*`, `CVE-*`, `RUSTSEC-*`, `GO-*`): upstream `CRITICAL` advisories escalate to `high`; `HIGH`/`MODERATE`/unknown stay `medium` with upstream rating noted; `LOW` stays `low` |
| `VLT004` | high / crit | Non-standard registry/tarball/git source, same-version URL or integrity swap, URL mismatch, or `.npmrc` / `.cargo/config.toml` / `pnpm-workspace.yaml` / `.gitmodules` override |
| `VLT005` | critical | Bidirectional Unicode overrides (Trojan Source), invisible Unicode Tag prompt injections, zero-width steganography |
| `VLT006` | high / med | VS Code `folderOpen` tasks, risky workspace settings, and `.devcontainer/devcontainer.json` lifecycle commands |
| `VLT007` | med / high | Repository MCP servers (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`) and `.claude/settings.json` hooks |
| `VLT008` | med / high | `package.json` install lifecycle scripts, `binding.gyp`, `.pnpmfile.cjs`, `pnpm-workspace.yaml` hooks, `.npmrc` exec/store overrides |
| `VLT009` | high | Suspicious Rust `build.rs` patterns and `.cargo/config.toml` wrapper/runner/linker overrides |
| `VLT010` | low / med | Unpinned GitHub Actions (`@main`/`@master` or mutable tags) |
| `VLT011` | med / high | Active git hooks in `.git/hooks`, `.githooks/`, or `.husky/` |
| `VLT012` | high | GitHub Actions `pull_request_target` combined with PR head checkout |
| `VLT013` | high | `.vetlo.json` policy file added, modified, or deleted in a diff |
| `VLT014` | high / med | Unparseable, malformed, oversized, symlinked, or uninspectable security-relevant file or lockfile (fail-closed) |
| `VLT015` | high | Online release-age or OSV verification failed (`category: "verification"`) |

## Policy (`.vetlo.json`)

An untrusted repo cannot suppress its own findings: `vetlo check` only loads a policy when passed `--config /path/to/policy.json`, and `vetlo diff` loads `.vetlo.json` strictly from the trusted base commit (flagging PR edits with `VLT013`).

```json
{
  "min_age": "7d",
  "fail_on": "high",
  "fail_on_unverified": true,
  "fail_on_unsupported_lockfile": false,
  "private_packages": ["@myorg/*", "npm:internal-*", "cargo:myorg-*"],
  "allow_registries": ["npm.corp.internal"],
  "allow_hooks": [
    { "file": "package.json", "hook": "postinstall", "command": "node scripts/setup.js" }
  ],
  "allow_rules": ["VLT010"],
  "ignore_paths": ["tests/fixtures/"]
}
```

## Lockfiles & Scope

- **Supported lockfiles:** `package-lock.json` (v1-v3), `npm-shrinkwrap.json`, `pnpm-lock.yaml` (v6/v9 + branch lockfiles), `Cargo.lock` (v1-v4), `uv.lock`, `go.mod`, `go.work`.
- **Detected as unsupported:** `yarn.lock`, `bun.lock`, `bun.lockb`, `poetry.lock`, `Pipfile.lock`, `pdm.lock`.
- **Output formats:** `--format text` (default), `json`, `markdown`, `sarif` (2.1.0), plus `--markdown-out` and `--sarif-out`.
- **Exit codes:** `0` pass, `1` blocking finding at or above `--fail-on`, `2` CLI or runtime error.

<details>
<summary>Network behavior, coverage gates, and v0.1 scope notes</summary>

- **Network calls (online mode):** Queries `api.deps.dev`, `api.osv.dev`, and public registries (`registry.npmjs.org`, `crates.io`, `pypi.org`, `proxy.golang.org`) only for non-private packages without explicit non-standard URLs. Set `private_packages` in `.vetlo.json` to keep internal names off the wire, or pass `--offline` for zero network requests.
- **Directory coverage:** `vetlo check` skips only `.git` by default (pass `--skip-installed-deps` only on a tree where you ran the install yourself).
- **Existing-hook script tracking (`vetlo diff`):** Edits to local scripts referenced by existing `package.json`, `.vscode/`, `.devcontainer/` (including Docker Compose mounts), MCP, `.claude/settings.json`, `.npmrc`, `pnpm-workspace.yaml`, or `.cargo/config.toml` hooks are flagged even when the manifest is unchanged.
- **v0.1 scope:** Configs outside the built-in rules (`.yarnrc.yml`, `*.code-workspace`, `.gemini/settings.json`, `opencode.json`, `.codex/config.toml`, `.zed/`, `.idea/`), `setup.py` / Python build backends, custom `Cargo.toml` `build = "..."` paths, and `.git/config` overrides are not audited in v0.1. `package.yaml` / `package.json5` with `scripts` fail closed as `VLT014`. `VLT012` statically matches common `pull_request_target` checkout patterns and does not symbolically trace arbitrary scripts or external actions. Enforce the GitHub Action via branch rulesets / required checks outside PR control.

</details>

## License

Apache License 2.0. Copyright 2026 Alboum for programming and computer operations SPC. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
