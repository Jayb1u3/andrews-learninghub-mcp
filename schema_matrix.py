#!/usr/bin/env /usr/bin/python3
"""Offline runtime/schema mismatch matrix for the active LearningHub MCP."""
import importlib.util
import json
import pathlib

SERVER_PATH = str(pathlib.Path(__file__).with_name("server.py"))
spec = importlib.util.spec_from_file_location("lh_schema_matrix", SERVER_PATH)
server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(server)

VALUES = {"string": "x", "boolean": True, "integer": 1, "number": 1.5,
          "array": [], "object": {}}
CANDIDATES = [None, False, 1, 1.5, "x", [], {}]


def types(field):
    value = field.get("type")
    return value if isinstance(value, list) else [value] if value else []


def valid_value(field):
    if field.get("enum"):
        return field["enum"][0]
    return VALUES[types(field)[0]] if types(field) else "x"


def invalid_value(field):
    return next(value for value in CANDIDATES
                if not any(server._json_type_matches(value, kind)
                           for kind in types(field)))


checks = []
for tool in server.TOOLS:
    schema = tool["inputSchema"]
    properties = schema.get("properties", {})
    required = schema.get("required", [])
    base = {name: valid_value(field) for name, field in properties.items()
            if name in required}
    checks.append((tool["name"], "extra",
                   server.validate_tool_arguments(
                       dict(base, __unexpected__=1), schema) is not None))
    for name, field in properties.items():
        if types(field):
            args = dict(base)
            args[name] = invalid_value(field)
            checks.append((tool["name"], name + ":type",
                           server.validate_tool_arguments(args, schema) is not None))
        if field.get("enum"):
            args = dict(base)
            args[name] = "__invalid_enum__"
            checks.append((tool["name"], name + ":enum",
                           server.validate_tool_arguments(args, schema) is not None))
        if "minimum" in field:
            args = dict(base)
            args[name] = field["minimum"] - 1
            checks.append((tool["name"], name + ":minimum",
                           server.validate_tool_arguments(args, schema) is not None))
        if "maximum" in field:
            args = dict(base)
            args[name] = field["maximum"] + 1
            checks.append((tool["name"], name + ":maximum",
                           server.validate_tool_arguments(args, schema) is not None))
        if field.get("type") == "array" and isinstance(field.get("items"), dict)                 and field["items"].get("type"):
            args = dict(base)
            args[name] = [invalid_value({"type": field["items"]["type"]})]
            checks.append((tool["name"], name + ":item_type",
                           server.validate_tool_arguments(args, schema) is not None))
    for name in required:
        args = dict(base)
        args.pop(name, None)
        checks.append((tool["name"], name + ":required",
                       server.validate_tool_arguments(args, schema) is not None))

failed = [check for check in checks if not check[2]]
print(json.dumps({"tools": len(server.TOOLS), "checks": len(checks),
                  "passed": len(checks) - len(failed), "failed": failed}, indent=2))
raise SystemExit(1 if failed else 0)
