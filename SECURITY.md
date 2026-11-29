# Security Policy

## Supported Versions

Security fixes are released on the latest minor release line (currently `0.1.x`).

## Reporting a Vulnerability or Scanner Bypass

Please **do not** report security vulnerabilities, parser bypasses, or symlink/path-traversal escapes in public GitHub issues.

Instead, use **GitHub Private Vulnerability Reporting** on this repository:
1. Open the **Security** tab at https://github.com/alboumKW/vetlo/security
2. Click **Report a vulnerability**
3. Include a minimal reproduction (sample lockfile, config file, workflow, or git diff), the `vetlo` version (`vetlo version`), and what consumer behavior you observed (for example, `npm`, `pnpm`, `cargo`, `uv`, `git`, or VS Code).

## Scope

In-scope security reports include:
- **Parser or rule bypasses:** A malicious lockfile, hook manifest, config file, or workflow that executes or redirects code in its real consumer while `vetlo check` or `vetlo diff` passes with no blocking finding.
- **Filesystem safety escapes:** Following symlinks/junctions, reading outside the repository root, blocking on FIFOs/device nodes, or executing target repo code during `vetlo check` or `vetlo diff`.
- **Policy bypasses:** A PR modifying `.vetlo.json` or crafting inputs to suppress findings without authorization.
- **Secret leakage:** Credentials from URLs, `.npmrc`, or config files printed in text, JSON, Markdown, or SARIF output.

Out of scope:
- Tool and editor configs explicitly listed as out of v0.1 scope in `README.md`.
- Social engineering or compromise of a maintainer's local machine before `vetlo` is run.
