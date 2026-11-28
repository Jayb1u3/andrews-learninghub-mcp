# Roadmap

This roadmap describes intended direction, not guaranteed dates. Account safety, read-only behavior, and stable tool contracts take precedence over feature velocity.

## Current baseline

- Twenty-two read-only workflow tools covering auth, courses, deadlines, calendar, contents, assignments, submissions, completion, gradebook displays, files, syllabus discovery, forums, the user's own conversations, profile, badges, and study snapshots
- Capability-aware REST layer: the authenticated service's own function catalog gates each call, so unavailable Moodle functions fail with a clear, non-retrying explanation instead of a generic error
- Per-installation durable Moodle token with preferred SAML/Duo browser login and validated `save_token` fallback
- Pure Python standard-library stdio server
- Synthetic unit, schema-matrix, adversarial, protocol, and secret/runtime-artifact gates
- Hermes installation plus human/model/developer operating guidance

## Near term

- Expand synthetic coverage for Moodle function availability and response-shape drift
- Add explicit tests for cross-installation identity isolation
- Publish supported Python, macOS, Moodle, and Hermes compatibility per release
- Add release tags and generated checksums

## Next

- Add a secure Windows callback adapter
- Add a secure Linux desktop callback adapter
- Define a versioned callback-adapter interface without weakening signature checks
- Build model-in-the-loop evaluations for tool selection, ID discovery, grade caveats, and bounded course search
- Improve pagination/continuation consistency for forums, discussions, and large course contents
- Add privacy-preserving diagnostics for disabled Moodle web-service functions

## Later / research

- Optional OS keychain storage adapter while retaining file-based compatibility and per-installation isolation
- One-command Hermes MCP catalog installation
- Configurable Moodle-site adapter for institutions with compatible mobile web services
- Formal response schemas and contract-version negotiation
- Read-only resource/prompt surfaces where they reduce model context cost without duplicating tools

## Non-goals

- Storing Andrews passwords or Duo secrets
- Submitting assignments, uploading files, posting discussions, changing grades, sending messages, or modifying enrollment
- Circumventing SAML, Duo, Moodle permissions, or institutional policies
- Multi-tenant hosted operation with a shared credential store
- Treating LearningHub grade displays as an official transcript or academic audit
- Publishing live account/course data as test fixtures or telemetry

## How roadmap items graduate

A proposal needs a concrete user workflow, trust-boundary and per-user-isolation analysis, synthetic adversarial tests, backward-compatible tool design, explicit data lifecycle, and rollback documentation before implementation.
