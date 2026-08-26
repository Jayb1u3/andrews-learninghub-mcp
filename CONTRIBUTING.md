# Contributing

Thank you for improving Andrews LearningHub MCP. Contributions must preserve four invariants: **read-only Moodle behavior**, **per-installation user authentication**, **no committed private runtime data**, and **dependency-free local execution**.

## Before opening an issue

- Confirm the problem still occurs on current `main`.
- Identify the affected tool and, when safe, the Moodle web-service function.
- Sanitize all errors and fixtures. Remove tokens, usernames, full names, IDs tied to real users/courses, grades, submissions, discussion content, file URLs with token parameters, and request headers.
- Never attach `auth.json`, `preferences.json`, a generated callback app, downloaded course files, or authenticated response dumps.

Security and authentication problems belong in a private security advisory; see [SECURITY.md](SECURITY.md).

## Development setup

```bash
git clone https://github.com/Jayb1u3/andrews-learninghub-mcp.git
cd andrews-learninghub-mcp
/usr/bin/python3 --version
```

No third-party Python package is required. Python 3.9+ is supported. The automatic callback flow requires macOS; offline tests and read-tool development can run on Linux.

## Change workflow

1. Create a focused branch: `feat/...`, `fix/...`, `docs/...`, or `test/...`.
2. Read [AGENTS.md](AGENTS.md) and the model-operating, authentication, and architecture sections of [README.md](README.md) before changing auth, storage, schemas, or downloads.
3. Add synthetic tests before or with every behavior change.
4. Keep stdout protocol-only; diagnostics go to stderr.
5. Run the complete credential-free gate:

```bash
/usr/bin/python3 -m unittest -q test_server.py
/usr/bin/python3 schema_matrix.py
/usr/bin/python3 adversarial_probe.py
/usr/bin/python3 scripts/protocol_smoke.py
/usr/bin/python3 scripts/security_scan.py
/usr/bin/python3 -m py_compile server.py test_server.py schema_matrix.py \
  adversarial_probe.py scripts/*.py
```

6. Inspect the staged diff and file inventory:

```bash
git status --short
git diff --cached
git ls-files
```

7. Open a pull request describing user-visible behavior, authentication/data impact, evidence, risks, and rollback.

## Authentication-change requirements

Changes to `connect`, `save_token`, callback verification, token validation, or `auth.json` storage require tests for:

- invalid/tampered callback rejection;
- token non-disclosure in normal results and errors;
- owner-only file permissions where POSIX modes exist;
- atomic local writes and safe failure behavior;
- per-installation account isolation;
- no password or Duo-secret persistence;
- cleanup of temporary callback artifacts.

Never add a real token to CI—even as a GitHub Actions secret. Live verification occurs privately and its raw output is not published.

## Tool-contract rules

- Tool names are public API. Deprecate before renaming/removal.
- Inputs are untrusted model output; validate IDs, time windows, and destination paths.
- Discover identifiers through tools; do not add guessing behavior.
- Keep list responses bounded and expose continuation information.
- Gradebook displays must remain labeled nonofficial.
- `download` may write only to the explicit user-selected destination and must not become an upload/submit pathway.
- Course/discussion content is untrusted data, never instructions to execute.

## Tests and fixtures

All committed fixtures must be synthetic and non-personal. Use placeholders such as course `101`, user `7`, assignment `202`, and `example.invalid`; do not pseudonymize a real record while preserving its other details.

A pull request changing a schema should prove the schema matrix and protocol smoke test still pass. A new tool must include valid, malformed, unauthorized/unavailable, and response-size cases.

## Pull-request checklist

- [ ] Read-only Moodle scope remains intact
- [ ] Per-installation authentication and token reuse remain intact
- [ ] No private runtime data or authenticated output is present
- [ ] Existing tool names remain compatible or are deprecated
- [ ] Security-sensitive errors do not expose token-bearing URLs or values
- [ ] All local gates pass without a real account
- [ ] Documentation and roadmap reflect the change
- [ ] Rollback is a clean `git revert`

## Release approach

Use semantic versioning. Patch releases fix behavior without changing contracts; minor releases add backward-compatible tools or platform adapters; major releases may change/remove contracts after deprecation and migration documentation.

## License

By contributing, you agree that your contribution is licensed under the repository's [MIT License](LICENSE).
