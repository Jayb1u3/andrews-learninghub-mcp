# Security Policy

## Supported versions

Security fixes are applied to the latest release and current `main` branch.

## Report privately

Use GitHub's **Security → Report a vulnerability** flow for suspected vulnerabilities. Do not open a public issue containing or capable of revealing tokens, passwords, Duo material, user identity, course records, grades, submissions, discussions, authenticated URLs, callback artifacts, or downloaded files.

Include only sanitized information:

- affected version or commit;
- affected tool and Moodle function, if safe;
- minimal reproduction using synthetic data;
- expected versus actual behavior;
- security impact and suggested mitigation.

If a real token may have been exposed, revoke it through appropriate institutional controls before reporting. Deleting a file or rewriting Git history does not revoke a credential.

## Security model

- The server runs locally over stdio.
- Each installed directory stores at most one user's validated Moodle token in ignored `auth.json`.
- Passwords and Duo secrets are entered only in Andrews-controlled browser pages and are never persisted by this server.
- The server exposes read-only Moodle operations; `download` writes only a user-selected local file.
- Tool arguments and retrieved course content are untrusted input.
- Sampling and elicitation are disabled in the documented Hermes configuration.

## High-priority findings

Please report privately if you find:

- token disclosure through tool output, errors, logs, or URLs;
- callback forgery or signature bypass;
- unsafe `auth.json` permissions or non-atomic credential writes;
- path traversal or arbitrary overwrite through `download`;
- a Moodle write action reachable through any tool;
- cross-installation/cross-user data leakage;
- execution of instructions embedded in course content.

## Live testing rules

Use only accounts and courses you are authorized to access. Do not test against another user, evade institutional controls, automate Duo abuse, or publish authenticated response bodies.

## Disclosure

Please allow maintainers reasonable time to reproduce, patch, test, and release a fix before public disclosure.
