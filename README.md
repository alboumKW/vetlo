# vetlo

**Pre-execution supply-chain guard for cloned repositories and PR lockfile diffs.**

Single static binary. Zero third-party Go dependencies. No SaaS account or API keys. Fail-closed by default across Linux, macOS, and Windows.

![vetlo terminal walkthrough: check on untrusted repo, diff on PR lockfile and hook-script tampering, and clean pass](docs/demo.gif)

`vetlo` closes the gap before `npm ci`, `cargo test`, or your IDE/AI agent runs untrusted code:
- **Cloned repos (`vetlo check`):** Read-only scan (never follows symlinks, never executes repo code) for IDE/agent/container hooks, install scripts, registry redirects, Unicode/Trojan-Source traps, OSV malware (`MAL-*`), and risk-aware release cooldowns.
- **Pull requests (`vetlo diff`):** Flags newly added/bumped packages, same-version URL/artifact/integrity swaps, edits to scripts behind existing hooks (even when `package.json` or other manifests are untouched), and `.vetlo.json` policy changes.

> **Status & Scope:** Vetlo is under active development; expect occasional false positives and evolving CLI flags.
>
> Vetlo is a pre-execution triage tool, not a sandbox or a guarantee of safety. Static and metadata checks can be bypassed by sufficiently obfuscated payloads; use it as a fast first line of defense alongside isolation and manual review.

## Install

**Prebuilt binaries (recommended for CI and machines without Go):** download an archive (`linux`/`darwin`/`windows` on `amd64`/`arm64`) and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/alboumKW/vetlo/releases), then verify before extracting:

```bash
VER=0.1.1; OS=linux; ARCH=amd64
ARCHIVE="vetlo_${VER}_${OS}_${ARCH}.tar.gz"
curl -fsSLO "https://github.com/alboumKW/vetlo/releases/download/v${VER}/${ARCHIVE}" && \
  curl -fsSLO "https://github.com/alboumKW/vetlo/releases/download/v${VER}/SHA256SUMS.txt" && \
  awk -v f="$ARCHIVE" '$2 == f' SHA256SUMS.txt > expected.sha256 && \
  [ "$(wc -l < expected.sha256)" -eq 1 ] && \
  sha256sum -c expected.sha256 && \
  tar -xzf "$ARCHIVE"
```

**With Go (`Go 1.24+`):**

```bash
# Pinned release (recommended)
go install github.com/alboumKW/vetlo/cmd/vetlo@v0.1.1

# Or latest tagged release
go install github.com/alboumKW/vetlo/cmd/vetlo@latest
```

**Build from source (`Go 1.24+`):**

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

# 2. PR / branch diff audit (loads .vetlo.json from the named base branch tip)
vetlo diff origin/main...HEAD

# Check uncommitted working-tree changes against HEAD
vetlo diff HEAD

# Export Markdown summary and SARIF 2.1.0 in one pass
vetlo diff origin/main...HEAD --min-age 7d --markdown-out summary.md --sarif-out vetlo.sarif
```

Additional CLI options and subcommands:
- `--skip-osv` skips OSV malware/vulnerability queries while still running cooldown and static checks.
- `--min-age 0` disables the release-age cooldown check.
- `--min-severity <level>` sets the minimum displayed severity (`critical`, `high`, `medium`, `low`, `info`; default `low`).
- `--no-cache` disables the local publish-time disk cache.
- `--markdown-out` and `--sarif-out` must name different files. If the destinations coincide, Vetlo exits with code 2 and preserves existing report contents.
- `--no-color` disables ANSI colors in text output (also honored automatically when `NO_COLOR` is set or `TERM=dumb`).
- `--repo <dir>` (`vetlo diff` only) targets a git repository directory outside the current working directory.
- `--skip-installed-deps` (`vetlo check` only) skips `node_modules`, `.venv`, `venv`, `__pycache__`, and `target` on a tree where you ran the install yourself.
- `vetlo rules` lists all built-in rules and severities; `vetlo version` prints the binary version.

## CI/CD

### GitHub Actions (PR Gate + Job Summary + SARIF)

Every action below is pinned to a 40-char commit SHA so copying this workflow into a repository passes `vetlo check --fail-on low .` (`VLT010`) with zero findings:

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
      - uses: alboumKW/vetlo@47ab0df3eabc3699680855ed6bd8e8a39e107f9f # v0.1.1
        with:
          mode: diff
          min-age: 7d
          fail-on: high
          sarif-file: vetlo.sarif
      - if: always() && hashFiles('vetlo.sarif') != ''
        uses: github/codeql-action/upload-sarif@74c1aea9df7c0f02e9b7bfe4a8935abf2e5e3aa6 # v3.39.5
        with:
          sarif_file: vetlo.sarif
```

Additional optional inputs supported by `action.yml`: `base-ref`, `head-ref`, `min-severity`, and `offline` (available in `v0.1.1`); plus `config`, `skip-osv`, `target` (`check` mode), and `skip-installed-deps` (`check` mode), which are available on `main` and in the next release (not in `v0.1.1`). Consumers pinned to `v0.1.1` must not rely on `config` (for example, for `private_packages` exclusions) until upgrading to a release that includes it.

### GitLab CI (Merge Request Gate)

Fetching the target branch directly from `"$CI_MERGE_REQUEST_PROJECT_URL"` (rather than `origin`, which points to the fork in fork MR pipelines), passing `"${BASE_SHA}...HEAD"`, and omitting CLI `--min-age` and `--fail-on` flags ensures `.vetlo.json` is loaded strictly from the target project's branch tip (defaulting to `7d` and `high` when unset) and that policy updates take effect immediately on open merge requests:

```yaml
vetlo:
  stage: test
  image: golang:1.27
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  variables:
    GIT_DEPTH: "0"
  script:
    - go install github.com/alboumKW/vetlo/cmd/vetlo@v0.1.1
    - git fetch --no-tags "$CI_MERGE_REQUEST_PROJECT_URL" "$CI_MERGE_REQUEST_TARGET_BRANCH_NAME"
    - BASE_SHA="$(git rev-parse FETCH_HEAD)"
    - vetlo diff "${BASE_SHA}...HEAD" --markdown-out vetlo.md --sarif-out vetlo.sarif
  artifacts:
    when: always
    paths: [vetlo.md, vetlo.sarif]
```

You can also install `vetlo` in GitLab CI by downloading and verifying a prebuilt archive from [GitHub Releases](https://github.com/alboumKW/vetlo/releases) with `SHA256SUMS.txt`.

### Go cooldowns on CI runners

Vetlo uses observations of the Go checksum database to establish that a module version was already present at the cooldown cutoff. A fresh runner starts with the checkpoint bundled in the binary. For a newer module, a fresh runner can still report `VLT015` after seven days if it has no sufficiently old observation covering that module.

When Vetlo compacts the checkpoint history, it keeps the earliest available observation covering each cached Go record for the same verifier. An observation made after the cutoff cannot establish that a module was old enough.

For recurring checks, retain Vetlo's cache across trusted jobs. On Linux, set `XDG_CACHE_HOME` to an absolute directory outside the checkout and persist `$XDG_CACHE_HOME/vetlo/publish-cache.json`. Only trusted jobs should publish the shared copy. Give pull request jobs an isolated copy and discard their writes. The composite action leaves persistence to the caller. Using `--no-cache` discards observations between runs.

### Pinning & Tag Stability

- **No version churn on PR merges:** Merging a pull request to `main` never bumps a version or creates a tag. Releases are cut deliberately on batched milestones by pushing an immutable SemVer tag on `main` and dispatching `.github/workflows/release.yml` from `refs/heads/main`. `release.yml` on `main` independently enforces the post-cutover check, `origin/main` ancestry, strict SemVer 2.0.0 format, 3-OS + Go 1.24 (`go.mod`) verification on the exact peeled tag commit, and pre-publish peeled-tag SHA re-verification.
- **Strictly immutable SemVer tags & cutover boundary:** Releases use exact `vMAJOR.MINOR.PATCH` tags (never moved, overwritten, or deleted), and floating `@v0` or `@v1` tags are not published. Tag creation on `refs/tags/v*` is restricted to repository admins (ruleset `28346872`), and tag updates/deletions are blocked for everyone (ruleset `28336722`). Because historical commits at or before `47ab0df` (`v0.1.1`) contain the legacy `push: tags: ["v*"]` workflow, admins must only create new `v*` tags on commits strictly after the `workflow_dispatch` cutover commit on `main` (never on `47ab0df` or earlier ancestors), or use a maintainer release helper that verifies the commit is post-cutover before pushing the annotated tag.
- **Recommended pinning:** Pin GitHub Actions workflows to the 40-char commit SHA of a tagged release (for example `alboumKW/vetlo@47ab0df3eabc3699680855ed6bd8e8a39e107f9f # v0.1.1`) for strict `VLT010` compliance and byte-for-byte immutability.

## Built-in Rules

| Rule | Severity | Detects |
| --- | --- | --- |
| `VLT001` | critical | Known malicious package in OpenSSF Malicious Packages (`OSV MAL-*`) |
| `VLT002` | low / med / high | A release newer than `--min-age` (default `7d`) gets a low or medium notice. Risk signals such as npm install scripts, gypfile or a first version, PyPI sdist-only or yanked artifacts, a new or yanked crate, or an OSV hit raise it to high. Incomplete registry inspection also raises it to high and marks cooldown coverage as partial. |
| `VLT003` | low / med / high | Known vulnerability in OSV (`GHSA-*`, `CVE-*`, `RUSTSEC-*`, `GO-*`), evaluating CVSS v2/v3/v4 vectors/scores, `affected[].severity`, and advisory severity labels: upstream `CRITICAL` escalates to `high`; `HIGH`/`MODERATE`/unknown stay `medium` with upstream rating noted; `LOW` stays `low` |
| `VLT004` | med / high / crit | Non-standard registry/tarball/git source, same-version URL/artifact/integrity swap, URL mismatch, or `.npmrc` / `.yarnrc.yml` / `.yarnrc` / `.env.yarn` / `pyproject.toml` / `.cargo/config.toml` / `.cargo/config` / `pnpm-workspace.yaml` / `pnpm-workspace.yml` / `.gitmodules` override (`medium` for external `.gitmodules` URLs, custom caches, or another `poetry.lock` index with unchanged hashes, `high` for non-standard sources, proxies, TLS/checksum bypasses, or risky protocols, `critical` for URL mismatches and same-version swaps) |
| `VLT005` | critical | Suspicious bidi formatting (Trojan Source), invisible Unicode Tag prompt injections, zero-width steganography, and suspicious Unicode variation selectors |
| `VLT006` | med / high | VS Code `folderOpen` tasks, risky workspace executable settings (`.vscode/tasks.json`, `.vscode/settings.json`, `*.code-workspace`), and `.devcontainer/devcontainer.json` / `.devcontainer.json` lifecycle commands |
| `VLT007` | med / high | Repository MCP servers (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.vscode/settings.json`, `*.code-workspace`, `.gemini/settings.json`), `.claude/settings.json` / `.claude/settings.local.json` hooks, helper commands, and risky env overrides, `.gemini/settings.json` hooks, `mcp.serverCommand`, `tools.discoveryCommand`/`callCommand`, and `tools.shell.pager`, `.gemini/.env` execution overrides, `opencode.json` / `opencode.jsonc` MCP servers, plugins, provider packages, language server, formatter, identity, and shell commands, and risky env overrides for language servers (`lsp.*.env`) and formatters (`formatter.*.environment`), `tui.json` / `tui.jsonc` (including `.opencode/tui.json` / `.opencode/tui.jsonc`) plugins, auto-loaded `.opencode/{plugin,plugins}/*.{js,ts}` and `.opencode/{tool,tools}/*.{js,ts}` files, `.codex/config.toml` MCP servers, hooks, and risky env overrides in `shell_environment_policy.set`, `.codex/hooks.json` hooks, `.zed/settings.json` context servers, commands, arguments, and risky env overrides of language servers (`lsp.*.binary`) and debug adapters (`dap.*`), formatter commands, the terminal shell and risky env overrides in `terminal.env`, and Prettier plugins, and `.zed/tasks.json` tasks with a worktree hook |
| `VLT008` | med / high | `package.json` install lifecycle scripts, `binding.gyp`, `.pnpmfile.cjs` / `.pnpmfile.mjs`, `pnpm-workspace.yaml` / `pnpm-workspace.yml` hooks, `.npmrc` execution/store overrides, `.yarnrc.yml` / `.yarnrc` `yarnPath`/`plugins`/`enableConstraintsChecks`/`pnpShebang`/`injectEnvironmentFiles`/`enableScripts`, `.env.yarn` (and custom injected Yarn env files) execution overrides, committed `.pnp.cjs` / `.pnp.loader.mjs` loaders, Python `setup.py` / `hatch_build.py` / `pdm_build.py` build hooks, and `pyproject.toml` `[build-system]` / per-backend build hooks |
| `VLT009` | high | Suspicious patterns in Rust build scripts (`build.rs` and any script that the `Cargo.toml` `[package]` `build` key names) and `.cargo/config.toml` / `.cargo/config` wrapper, runner, or linker overrides |
| `VLT010` | low / med | Unpinned GitHub Actions (`@main`/`@master`/`@head`/`@latest` are `medium`; mutable version tags are `low`) |
| `VLT011` | med / high | Active or symlinked git hooks in `.git/hooks` (`high`), or custom hooks committed in `.githooks/` or `.husky/` (`medium`) |
| `VLT012` | high | GitHub Actions `pull_request_target` with a PR head checkout or a checkout whose source could resolve to the PR head |
| `VLT013` | high | `.vetlo.json` policy file added, modified, or deleted in a diff |
| `VLT014` | med / high | Unparseable, malformed, oversized, symlinked, or uninspectable security-relevant file or lockfile (fail-closed), or a Yarn Classic dependency without a lockfile entry (`medium` in `vetlo check`) |
| `VLT015` | high | Online release-age or OSV verification failed (`category: "verification"`) |

## Policy (`.vetlo.json`)

An untrusted repository cannot suppress its own findings:
- `vetlo check` only loads a policy when passed `--config /path/to/policy.json`.
- `vetlo diff base...head` computes file diffs from the merge-base but loads `.vetlo.json` strictly from the named base branch tip (`PolicyBaseRef`, such as `origin/main`), so policy updates on the base branch apply immediately without waiting for PRs to rebase. Any PR edit to `.vetlo.json` triggers `VLT013`.
- Policy JSON is validated strictly (unknown keys are rejected fail-closed so typos cannot silently disable protections).

```json
{
  "min_age": "7d",
  "fail_on": "high",
  "fail_on_unverified": true,
  "fail_on_unsupported_lockfile": false,
  "private_packages": ["@myorg/*", "npm:internal-*", "cargo:myorg-*"],
  "allow_packages": ["npm:trusted-internal-tool"],
  "allow_registries": ["npm.corp.internal"],
  "allow_hooks": [
    { "file": "package.json", "hook": "postinstall", "command": "node scripts/setup.js" }
  ],
  "allow_rules": ["VLT010"],
  "ignore_paths": ["tests/fixtures/"]
}
```

An `allow_hooks` entry has to equal the `file`, `hook`, and `command` of a finding. Reports do not print the last two. For `opencode.json`, `.codex/config.toml`, `.codex/hooks.json`, and `.zed/`:
- `hook` is the path of the setting, such as `mcp.docs`, `mcp_servers.docs`, `lsp.clangd.binary`, `hooks.Stop`, or `tasks[setup]` with the label of a task.
- `command` is `stdio-args:` and the program with its arguments as a compact JSON list, such as `stdio-args:["node","server.js"]`. If a Zed setting has arguments but no program, it is `args:` and the list, such as `args:["--background-index"]`. For a Codex or Zed MCP server without an argument list it is `stdio:` and the command, and for a Codex hook it is the command as written.
- Inside `stdio-args:` and `args:` lists, write `&`, `<`, and `>` as `\u0026`, `\u003c`, and `\u003e`. In `.vetlo.json`, the backslash itself is escaped too: `\\u0026`.
- Environment overrides, remote MCP servers, plugins, auto-loaded `.opencode/` plugin/tool files, and provider packages cannot be approved this way.

## Lockfiles, Reporting & Scope

- **Supported lockfiles:** `package-lock.json` (v1-v3), `npm-shrinkwrap.json`, `pnpm-lock.yaml` (v6/v9/v10, JSON lockfiles, and branch lockfiles `pnpm-lock.*.yaml`), `Cargo.lock` (v1-v4), `uv.lock`, `poetry.lock` (lock-version 1.x and 2.x), `go.mod`, `go.work`, `yarn.lock` (Yarn Classic v1, and the YAML format of Yarn Berry 2 to 4; the JSON format of Yarn 6 fails closed with `VLT014`).
- **Go replacements** — For a requirement in the same file, an exact-version `replace` takes precedence over an unversioned replacement. Vetlo records the selected remote target and skips local directories. It flags cross-path replacements as non-standard sources and excludes them from public lookups. Standalone remote replacements remain visible because a workspace member or transitive dependency may select them.
- **uv artifacts** — A same-version diff reports files added or removed separately from digest changes. For a URL present on both sides, Vetlo still flags a changed or missing digest even if other wheels were added or removed.
- **Poetry artifacts** — `poetry.lock` records file names and hashes, not URLs. A same-version diff reports added, removed, and re-hashed files. For packages from PyPI, the online cooldown check also requires each locked `sha256` to exist in that PyPI release; `--min-age 0` skips this comparison. A package with an empty file list gets a version-level lookup only. Local directory packages in `poetry.lock` are skipped. Locks written by Poetry before 1.0 (`[metadata.hashes]`) fail closed as `VLT014` and must be regenerated with `poetry lock`.
- **Poetry indexes** — Poetry downloads a package from the index that its `poetry.lock` entry names (`reference`), whatever URL the entry records. A diff reports an entry that switches to another index name but keeps its URL as `high`, or as `medium` if the version and hashes are unchanged. An entry with a PyPI URL, another index name, and no file hashes is `high`. An index name with two different URLs fails closed as `VLT014`. With `--offline` or `--min-age 0`, a new entry that lists hashes is taken at its URL, because only the online cooldown check compares those hashes with PyPI.
- **Yarn sources** — Vetlo treats `registry.yarnpkg.com` and `registry.npmjs.org` as the same registry and flags `http://` registry URLs. It checks a `patch:` entry under the package it wraps, and skips workspaces, links, and local directories. A Yarn Classic `resolutions` override is HIGH when the lockfile records the `npm:` alias or registry tarball that replaced the package, and a CRITICAL URL mismatch when it does not. Yarn Berry does not record a custom registry, so list internal names in `private_packages`.
- **Yarn checksums** — A Yarn Berry checksum covers Yarn's own cache archive, not the npm tarball, and vetlo compares it only while its cache key stays the same. A changed cache key or compression level, or a move from Yarn Classic to Berry, gives one `VLT014` for the lockfile; run `yarn install --check-cache` in a trusted environment to verify the archives. A move to Berry also reports each package that Classic locked to another registry or to an `http://` URL as a CRITICAL source change, because Berry does not record where it came from. Merge conflict markers, `prebuiltVariants`, malformed `bin` paths, and syntax that Yarn does not generate also fail closed with `VLT014`.
- **Yarn dependencies without an entry** — Yarn Classic picks a version during the install when a package in `yarn.lock` lists a dependency that has no entry, even with `--frozen-lockfile`. `vetlo diff` reports new cases as a HIGH `VLT014`, and `vetlo check` reports all of them as MEDIUM, because a registry package may depend on a workspace of the repository.
- **Online coverage** — If no packages qualify for public lookup, cooldown and OSV report `skipped` with a reason. This includes empty dependency diffs and scans containing only private packages.
- **Detected as unsupported:** `bun.lock`, `bun.lockb`, `Pipfile.lock`, `pdm.lock`.
- **Output formats & check coverage:** `--format text` (default), `json`, `markdown`, `sarif` (2.1.0), plus `--markdown-out` and `--sarif-out`. Every report surfaces per-check coverage (`static`, `lockfiles`, `cooldown`, `osv` as `ran`, `skipped`, `partial`, or `failed`): `checks` in JSON, `Coverage:` in Markdown, header notes in Text, and `runs[0].properties.checks` plus `invocations[0].toolExecutionNotifications` in SARIF.
- **Exit codes:** `0` pass, `1` blocking finding at or above `--fail-on`, `2` CLI or runtime error.

<details>
<summary>Network behavior, operational limits, cache, and v0.1 scope notes</summary>

- **Network calls (online mode):** Queries `api.deps.dev`, `api.osv.dev`, public registries (`registry.npmjs.org`, `crates.io`, `pypi.org`, `proxy.golang.org`), and the Go checksum database and module index (`sum.golang.org`, `index.golang.org`, used for verified Go publication cooldown age instead of untrusted commit timestamps) only for non-private packages without explicit non-standard URLs. Set `private_packages` in `.vetlo.json` to keep internal names off the wire, or pass `--offline` for zero network requests.
- **Directory coverage (`--skip-installed-deps`):** `vetlo check` skips only `.git` by default. Pass `--skip-installed-deps` only on a tree where you ran the install yourself; it skips `node_modules`, `.venv`, `venv`, `__pycache__`, and `target` and records skipped paths in the report coverage metadata.
- **`VLT005` bidi controls:** Overrides always fail, and isolates and embeddings must close on the same line. Vetlo accepts simple ASCII names, email addresses, braced placeholders, and whole numbers; coordinates and time ranges require `LRI` or `FSI`. An RTL span can hold Arabic-script or Hebrew words, with an `LRI` whole number between words in an RTL isolate as the only nested form. A slash, percent sign, directional mark, or control character inside a value fails the line. Surrounding text is also checked: a value that could move across source punctuation, a number, or another value is flagged, a comma after an isolated value is allowed only in a single-value RTL message or a quoted JSON translation field, and lines with an RTL paragraph base must be plain RTL text with a single value. More complex formatting triggers review.
- **`VLT005` word breaks:** A single zero-width space beside a Thai, Lao, Khmer, or Myanmar letter can mark a word break; a final vowel mark requires a base letter, and a neighboring blank cannot hide another invisible character. Other zero-width spaces and the invisible Khmer vowels `U+17B4` and `U+17B5` count toward a finding at four consecutive characters, ten on one line, or 32 in one file. Variation selectors have a separate limit: four in a row, or 16 in one file. `VS15` (text style) and `VS16` (emoji style) do not count directly after an emoji-capable character, and `VS1` does not count directly after one of the 14 math symbols that HTML entities such as `&caps;` and `&lvnE;` pair with it. A second selector in a row always counts.
- **Operational deadlines, limits, and cache** — Publish timestamps are cached locally at `os.UserCacheDir()/vetlo/publish-cache.json` (bypass with `--no-cache`). Online registry/OSV checks enforce a 45s overall timeout and a 15s per-HTTP-request timeout. With the disk cache enabled, cooldown checks reserve up to 2s of that budget to save completed lookups. `vetlo diff` enforces a 2m overall budget and 30s per git subprocess, with 32 MiB stdout and 64 KiB stderr caps. Static scanning caps regular files at 2 MiB and lockfiles at 25 MiB (oversized security-relevant files fail closed with `VLT014`).
- **Existing-hook script tracking (`vetlo diff`):** Edits to repository-local scripts or delegated targets referenced by existing `package.json` (including delegated `npm`/`pnpm`/`yarn`/`bun` scripts, `--script-shell`, and `--node-options`), `.vscode/tasks.json`, `.vscode/settings.json`, `*.code-workspace`, `.devcontainer/devcontainer.json` / `.devcontainer.json` (including Docker Compose bind mounts), MCP configs (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`), `.claude/settings.json` / `.claude/settings.local.json`, `.gemini/settings.json` / `.gemini/.env`, `opencode.json` / `opencode.jsonc`, `tui.json` / `tui.jsonc`, `.codex/config.toml`, `.codex/hooks.json`, `.zed/settings.json`, `.zed/tasks.json`, `.npmrc`, `.yarnrc.yml`, `.yarnrc`, `.env.yarn`, `pnpm-workspace.yaml` / `pnpm-workspace.yml`, `pyproject.toml` build hooks, or `.cargo/config.toml` / `.cargo/config` hooks are flagged even when the manifest itself is unchanged.
- **Cargo build scripts:** Vetlo scans the script files that `[package]` `build` names in a `Cargo.toml`, including files outside the package but inside the repository, and the unstable array form. If a symlink is on the path, Vetlo reads the link text and scans the regular file it leads to inside the repository. In `diff`, Vetlo scans a script when the script changes, or when a key or a symlink turns an existing file into a build script. It reports `VLT014` for a path or symlink that leaves the scanned directory, for a script it cannot read, for a `build` value it cannot parse, and for a path that can mean different files on different systems (a Windows alias, a colon, a non-ASCII name, or more than 16 files that differ only in letter case). It does not report a script that is missing from the checkout. The `build` key can name any local file, so findings in these scripts give the line number but not the source text.
- **Current scope limits:** Configs outside the built-in rules (such as `.idea/`), standalone root `.env` files (tracked in `diff` when `.gemini/settings.json` defines active hooks/MCP/commands, not scanned in `check`), and `.git/config` overrides are not audited yet. In `opencode.json`, `.codex/config.toml`, and `.zed/`, vetlo does not audit every setting; the `VLT007` row names what it flags. In `opencode.json`, it does not flag `instructions` and `skills` URLs or provider endpoints, for example. Other examples are `command` templates, agents, `references`, `permission` and `share` settings, and OpenCode 2 `providers` packages. `vetlo diff` does not follow the `plugin.toml`, `tsconfig.json` path mappings, or `node_modules` of a local OpenCode plugin, or `{file:}` placeholders in plugin options. In `.codex/config.toml`, examples are approval and sandbox settings, `marketplaces`, and `plugins`. For Zed, examples are `initialization_options` and `settings` passed to a language server, tasks that the user starts, and `.zed/debug.json`. Python `setup.py` uses static pattern matching for execution, network, reflection, and credential/persistence signals (benign `setup()` files are not flagged), and `setup.cfg` `[options] cmdclass`, Flit, `scikit-build-core`, `meson-python`, `maturin`, PDM `post_install` scripts, and `setuptools-scm` `version_scheme` are not covered yet. For `pyproject.toml` `build-system.backend-path = ["."]`, vetlo watches the build backend module and its top-level package directory rather than the entire repository root, so root-level stdlib shadowing outside that package is not watched recursively. `package.yaml` / `package.json5` with `scripts` fail closed as `VLT014`. For `yarn.lock`, vetlo does not check that a locked version satisfies its range (Yarn Classic resolves such an entry again), and it does not report Yarn Berry dependencies without an entry, so install with `yarn install --immutable`. `VLT012` statically matches common `pull_request_target` checkout patterns and does not symbolically trace arbitrary scripts or external actions. Enforce the GitHub Action via branch rulesets / required checks outside PR control.

</details>

## License

Apache License 2.0. Copyright 2026 Alboum for programming and computer operations SPC. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
