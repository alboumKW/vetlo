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

# Build and self-scan
go build -o vetlo ./cmd/vetlo
./vetlo check --no-color --fail-on low .
```

## Pull Request Checklist

- Keep PRs focused on one bug fix, parser, or rule improvement.
- Add unit tests covering both malicious/edge-case inputs and benign real-world shapes.
- Update `README.md` if you add or change a rule, CLI flag, or supported lockfile.
- Ensure `gofmt -l .` is empty, `go vet ./...` passes, all tests pass, and `./vetlo check --no-color --fail-on low .` passes.

## Security Issues & Parser Bypasses

Do **not** open a public issue or PR for an unpatched security bypass or vulnerability. Follow [SECURITY.md](SECURITY.md) to report it privately.
