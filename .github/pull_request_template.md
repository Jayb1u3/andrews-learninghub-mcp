## Summary

Describe the user-visible change and why it belongs in this MCP.

## Trust-boundary impact

- [ ] Read-only Moodle behavior is unchanged
- [ ] Per-installation identity/token isolation is preserved
- [ ] No token, user/course data, callback artifact, or authenticated output is introduced
- [ ] Download path validation and response bounds are preserved

## Verification

List exact commands and results. Never paste live account output.

```text
/usr/bin/python3 -m unittest -q test_server.py
/usr/bin/python3 schema_matrix.py
/usr/bin/python3 adversarial_probe.py
/usr/bin/python3 scripts/protocol_smoke.py
/usr/bin/python3 scripts/security_scan.py
```

## Compatibility

Describe auth/tool/schema changes, or state “No public contract or auth-flow change.”

## Rollback

Describe the exact revert/rollback path.
