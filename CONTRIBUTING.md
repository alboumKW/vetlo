# Contributing to vetlo

Thanks for your interest in contributing to `vetlo`.

## Principles

- **Zero third-party Go dependencies:** Keep `go.mod` strictly on the Go standard library (`go 1.24+`).
- **Fail closed on security-relevant inputs:** Malformed, ambiguous, symlinked, or unsupported syntax in lockfiles or hook/config manifests must emit `VLT014` (never silently pass).
- **Never execute target repo code:** `vetlo check` is strictly read-only via `internal/safefs`; `vetlo diff` invokes `git` with `core.hooksPath=/dev/null` and `core.fsmonitor=false`.
- **High signal-to-noise:** Every new detection rule or parser change must include both true-positive (bypass/regression) and false-positive (benign real-world) tests.

## Local Setup & Verification

```bash
git clone https://github.com/alboumKW/vetlo.git
cd vetlo

# Format and vet
gofmt -w .
go vet ./...

# Run tests (use -race on Linux/macOS)
go test -race -count=1 ./...

# Build and offline self-scan (on Windows, build vetlo.exe and run ./vetlo.exe)
go build -o vetlo ./cmd/vetlo
./vetlo check --offline --no-color --fail-on low .
```

## Pull Request Checklist

- Keep PRs focused on one bug fix, parser, or rule improvement.
- Add unit tests covering both malicious/edge-case inputs and benign real-world shapes.
- Update `README.md` if you add or change a rule, CLI flag, or supported lockfile.
- Ensure `gofmt -l .` is empty, `go list -m all` outputs only `github.com/alboumKW/vetlo`, `go vet ./...` passes, all tests pass, and `./vetlo check --offline --no-color --fail-on low .` passes.

## Versioning & Releases

- **Zero version churn on PRs:** Merging a pull request into `main` runs CI verification only and never bumps versions, creates tags, or publishes releases.
- **Enforced tag rulesets and historical cutover boundary:** Tag creation on `refs/tags/v*` is restricted to repository admins (ruleset `28346872`), and tag updates/deletions are blocked for everyone (ruleset `28336722`). Historical commits on `main` at or before `47ab0df3eabc3699680855ed6bd8e8a39e107f9f` (`v0.1.0` and `v0.1.1`) still contain the legacy `push: tags: ["v*"]` release workflow. Because GitHub loads tag-push workflows from the tagged commit itself, admins must only create new `v*` tags on commits strictly after the `workflow_dispatch` cutover commit on `main` (never on `47ab0df` or earlier ancestors), or use a maintainer release helper that verifies the commit is post-cutover before pushing the annotated tag.
- **Deliberate annotated SemVer tag and manual `workflow_dispatch` release flow:** Repository admins batch completed changes on `main`, verify `HEAD` is strictly post-cutover on `origin/main`, create and push an annotated SemVer 2.0.0 tag (`vMAJOR.MINOR.PATCH` or prerelease `vMAJOR.MINOR.PATCH-rc.1`), and then dispatch `.github/workflows/release.yml` from `main` (via the GitHub Actions UI or `gh workflow run`):

```bash
git checkout main && git fetch --no-tags origin main && git pull --ff-only origin main && \
  HEAD_SHA="$(git rev-parse HEAD)" && \
  ORIGIN_SHA="$(git rev-parse refs/remotes/origin/main)" && \
  [ "$HEAD_SHA" = "$ORIGIN_SHA" ] && \
  [ "$HEAD_SHA" != "47ab0df3eabc3699680855ed6bd8e8a39e107f9f" ] && \
  git merge-base --is-ancestor 47ab0df3eabc3699680855ed6bd8e8a39e107f9f "$HEAD_SHA" && \
  git show "${HEAD_SHA}:.github/workflows/release.yml" | python3 -c 'import sys, yaml; d = yaml.safe_load(sys.stdin); on = d.get("on", d.get(True)) if isinstance(d, dict) else None; ev = {on} if isinstance(on, str) else set(on) if isinstance(on, list) else set(on.keys()) if isinstance(on, dict) else set(); sys.exit(f"unexpected triggers: {ev}") if ev != {"workflow_dispatch"} else None' && \
  git tag -a v0.1.2 -m "Release v0.1.2" "$HEAD_SHA" && \
  git push origin v0.1.2 && \
  gh workflow run release.yml --ref main -f tag=v0.1.2
```

  For post-cutover commits, pushing a tag alone does not publish a release. `.github/workflows/release.yml` on `main` uses `workflow_dispatch` only and enforces execution from `refs/heads/main`. It independently enforces an annotated tag object (rejecting lightweight tags), the post-cutover check (strict descendant of `47ab0df3eabc3699680855ed6bd8e8a39e107f9f` whose own `.github/workflows/release.yml` top-level `on:` trigger set equals strictly `{workflow_dispatch}`), `origin/main` ancestry, strict SemVer 2.0.0 format, release non-existence, 3-OS + Go 1.24 (`go.mod`) verification on that exact peeled commit SHA, cross-building all 6 static release archives with deterministic `SHA256SUMS.txt`, pre-publish annotated tag-object and peeled-commit SHA re-verification, and GitHub Release creation with `--verify-tag`.
- **Strict tag immutability:** Published `vMAJOR.MINOR.PATCH` tags are never moved, force-pushed, or deleted, and floating tags (`v0`, `v1`, `v0.1`) are never published. Any post-release fix ships as a new SemVer patch or minor tag.

## Security Issues & Parser Bypasses

Do **not** open a public issue or PR for an unpatched security bypass or vulnerability. Follow [SECURITY.md](SECURITY.md) to report it privately.
