## Summary

<!-- Describe what this PR changes and why. -->

## Type of Change

- [ ] Bug fix
- [ ] New rule or lockfile parser
- [ ] False-positive fix
- [ ] Documentation / tests

## Checklist

- [ ] No third-party Go dependencies added (`go.mod` uses stdlib only)
- [ ] `gofmt -l .` is clean and `go vet ./...` passes
- [ ] Unit tests added for both true-positive/edge cases and benign inputs
- [ ] `go test -race -count=1 ./...` passes (or `go test -count=1 ./...` on Windows)
- [ ] `./vetlo check --no-color --fail-on low .` passes with 0 findings
- [ ] `README.md` updated if CLI flags, rules, or lockfile support changed
