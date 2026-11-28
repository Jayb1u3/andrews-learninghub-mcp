# Changelog

All notable changes to this project will be documented here. The project follows [Semantic Versioning](https://semver.org/).

## [1.6.1-contextual-reads] - 2026-11-28

Publishes the contextual-reads line (1.4.0 through 1.6.0, previously local-only) together with the security fixes below. No tool was renamed or removed; every change since 1.3.0 is additive.

### Added

- `calendar` — read calendar events site-wide or for one course, including full descriptions, or one detailed event by id
- `completion` — read course-completion summary and activity-level completion states
- `messages` — read-only access to the authenticated user's own Moodle conversations (`mode=list` / `mode=thread`)
- `profile` — read the authenticated account profile and private-file quota/counts
- `badges` — list badges awarded to the authenticated student
- `get_syllabus` — source-grounded syllabus discovery for both downloadable Moodle files and Andrews `ausyllabus` activities
- `download_syllabus` — download a course's syllabus file, or raise a recovery-oriented error naming the `vault.andrews.edu` URL when only an `ausyllabus` activity exists
- Capability-aware REST layer: calls are gated against the authenticated service's own function catalog, so a function the site does not expose fails with a clear, explicitly non-retrying message instead of a generic error
- Normalized Moodle `warnings` propagation across tool responses
- Privacy-minimized course context retrieval shared by the read tools
- `activity_details` now reports `access_metadata` (visibility, availability, group mode, completion tracking) as a best-effort enrichment

### Fixed

- `activity_details` no longer raises `AttributeError` when `core_course_get_course_module` returns an unexpected payload shape; the `access_metadata` enrichment degrades to `unavailable` as intended
- The `destination` validation error for `download` no longer embeds a hardcoded home-directory path; examples are derived from the running user's home

### Security

- **Private-token redaction gap closed.** `redact_sensitive` only cleaned the `token` and `private_token` keys, but `finish_connect` persists Moodle's own `privatetoken` spelling, so a stored private token could survive into error text. All three key spellings are now redacted.
- **Atomic, owner-only credential writes restored.** `save_auth` wrote `auth.json` in place and applied mode `0600` afterward, leaving a window in which the token existed in a umask-default (often group/world readable) file, and a crash mid-write could truncate a working credential. Writes again go to a sibling temp file with `0600` applied before any bytes, are `fsync`ed, and are `os.replace`d into position.
- **Constant-time callback signature comparison restored.** The `launch.php` callback signature was compared with `==`, which early-exits on the first differing byte and leaks how much of the expected signature a forged callback matched. Comparison uses `hmac.compare_digest` again.

### Changed

- Test suite merged rather than replaced: the 1.3.0 safety suite and the contextual-reads suite now run together (91 tests). Wire-level retry/error tests target the internal `_rest_request` layer, since HTTP mechanics moved beneath the new capability gate.

## [1.3.0] - 2026-08-25

### Added

- Initial public release with fifteen read-only Andrews LearningHub tools
- Per-installation durable-token authentication with SAML/Duo browser flow and validated manual fallback
- Dependency-free MCP stdio transport
- Hermes installation plus human/model/developer operating guidance
- Synthetic unit, schema-matrix, adversarial, protocol, and security gates
- Contributor, security, agent, and roadmap documentation

### Security

- Public repository excludes all existing tokens, identities, user preferences, callback artifacts, logs, caches, downloads, and authenticated output
