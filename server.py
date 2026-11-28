#!/usr/bin/env python3
"""LearningHub MCP server — Andrews University Moodle (learninghub.andrews.edu).

Stdio MCP server (newline-delimited JSON-RPC 2.0). Pure stdlib, runs on the
system /usr/bin/python3 (3.9+), so Hermes gateway venv rebuilds can never
break it and launchd PATH quirks don't matter.

Auth: Moodle mobile-app token flow. `connect` opens the browser at
admin/tool/mobile/launch.php with a custom macOS URL scheme; the user completes
the SAML/Duo login ONCE, Moodle redirects to the local HermesLH.app handler
with a base64 token blob, and the long-lived webservice
token is stored in auth.json (0600) next to this file. Every other tool is
a plain REST call with that token — Duo is never needed again unless the
token is revoked.

All tools are read-only against Moodle (no submissions, no forum posting).
"""

import base64
import hashlib
import hmac
import html
import json
import os
import random
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

WWWROOT = "https://learninghub.andrews.edu"
HERE = Path(__file__).resolve().parent
AUTH_FILE = HERE / "auth.json"
PREFERENCES_FILE = HERE / "preferences.json"
FILES_DIR = Path.home() / ".hermes" / "learninghub" / "files"
MAX_TEXT = 60_000          # cap on any tool result payload
DESC_TRUNC = 500           # cap on stripped HTML descriptions
DOWNLOAD_CHUNK = 1024 * 1024
MAX_DOWNLOAD = 200 * 1024 * 1024
DEFAULT_PREFERENCES = {
    "timezone": "America/New_York",
    "pinned_course_ids": [],
    "ignored_course_ids": [],
}
GRADE_OVERVIEW_TTL_SECONDS = 300
SERVICE_CAPABILITY_TTL_SECONDS = 300
SERVER_VERSION = "1.6.1-contextual-reads"
USER_AGENT = "Hermes-LearningHub-MCP/" + SERVER_VERSION
LATEST_PROTOCOL_VERSION = "2025-11-25"
SUPPORTED_PROTOCOL_VERSIONS = {
    "2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25",
}
MAX_MESSAGE_CHARS = 1_000_000
_GRADE_OVERVIEW_CACHE = {
    "data": None,
    "snapshot_id": None,
    "retrieved_at": None,
    "fetched_ts": 0,
    "fetched_monotonic": 0,
    "auth_key": None,
}
_SERVICE_CAPABILITY_CACHE = {
    "auth_key": None,
    "functions": None,
    "release": None,
    "fetched_monotonic": 0,
}

# ---------------------------------------------------------------- utilities


def log(msg):
    print(f"[learninghub-mcp] {msg}", file=sys.stderr, flush=True)


class MoodleError(Exception):
    def __init__(self, errorcode, message):
        self.errorcode = errorcode
        super().__init__(message)


def load_auth():
    try:
        return json.loads(AUTH_FILE.read_text())
    except Exception:
        return None


def save_auth(data):
    """Persist auth.json atomically, owner-only from the moment it has bytes.

    The token must never exist in a file the umask made group/world readable,
    and a crash mid-write must never truncate a working credential: write to a
    sibling temp file with 0600 applied before any content, fsync, then
    os.replace onto the real path.
    """
    payload = (json.dumps(data, indent=2) + "\n").encode("utf-8")
    fd, temporary_name = tempfile.mkstemp(
        prefix=f".{AUTH_FILE.name}.", suffix=".tmp", dir=str(AUTH_FILE.parent)
    )
    temporary = Path(temporary_name)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as output:
            fd = None
            output.write(payload)
            output.flush()
            os.fsync(output.fileno())
        os.replace(str(temporary), str(AUTH_FILE))
        os.chmod(AUTH_FILE, 0o600)
    finally:
        if fd is not None:
            os.close(fd)
        temporary.unlink(missing_ok=True)
    # A credential change may represent a different Moodle identity. Never let
    # the prior identity's in-memory grade snapshot survive that boundary.
    _GRADE_OVERVIEW_CACHE.update({"data": None, "snapshot_id": None,
                                  "retrieved_at": None, "fetched_ts": 0,
                                  "fetched_monotonic": 0, "auth_key": None})
    _SERVICE_CAPABILITY_CACHE.update({"auth_key": None, "functions": None,
                                      "release": None, "fetched_monotonic": 0})


_PREFS_CACHE = {"sig": None, "prefs": None}


def load_preferences():
    """Load non-secret local relevance/timezone preferences with safe defaults.

    Cached on the file's (path, mtime_ns, size) signature — fmt_ts/iso_ts call
    this in tight loops and must not re-read/re-parse the JSON every time.
    """
    try:
        stat = PREFERENCES_FILE.stat()
        sig = (str(PREFERENCES_FILE), stat.st_mtime_ns, stat.st_size)
    except OSError:
        sig = (str(PREFERENCES_FILE), None, None)
    if sig == _PREFS_CACHE["sig"] and _PREFS_CACHE["prefs"] is not None:
        return dict(_PREFS_CACHE["prefs"])
    prefs = dict(DEFAULT_PREFERENCES)
    try:
        raw = json.loads(PREFERENCES_FILE.read_text())
        if isinstance(raw, dict):
            prefs.update(raw)
    except FileNotFoundError:
        pass
    except Exception as exc:
        log(f"preferences invalid; using defaults ({type(exc).__name__})")
    for key in ("pinned_course_ids", "ignored_course_ids"):
        values = prefs.get(key) or []
        try:
            prefs[key] = sorted({int(value) for value in values})
        except (TypeError, ValueError):
            log(f"preferences {key} invalid; ignoring")
            prefs[key] = []
    try:
        ZoneInfo(str(prefs.get("timezone") or DEFAULT_PREFERENCES["timezone"]))
    except (ZoneInfoNotFoundError, ValueError):
        # ValueError covers path-like keys ("../etc/localtime", absolute paths)
        # that ZoneInfo rejects without raising ZoneInfoNotFoundError.
        log("preferences timezone invalid; using America/New_York")
        prefs["timezone"] = DEFAULT_PREFERENCES["timezone"]
    _PREFS_CACHE["sig"] = sig
    _PREFS_CACHE["prefs"] = dict(prefs)
    return prefs


def timezone_name():
    return str(load_preferences().get("timezone") or DEFAULT_PREFERENCES["timezone"])


def learninghub_timezone():
    return ZoneInfo(timezone_name())


def _bounded_copy(value, list_limit, string_limit):
    if isinstance(value, str):
        if len(value) <= string_limit:
            return value
        return value[:max(0, string_limit - 32)] + "…[truncated; narrow the query]"
    if isinstance(value, list):
        kept = [_bounded_copy(item, list_limit, string_limit)
                for item in value[:list_limit]]
        if len(value) > list_limit:
            kept.append({"_truncated_items": len(value) - list_limit})
        return kept
    if isinstance(value, dict):
        return {key: _bounded_copy(item, list_limit, string_limit)
                for key, item in value.items()}
    return value


def serialize_tool_result(result, max_chars=MAX_TEXT):
    """Serialize valid JSON under budget; never cut through JSON syntax."""
    raw = json.dumps(result, indent=2, ensure_ascii=False)
    if len(raw) <= max_chars:
        return raw
    for list_limit, string_limit in ((50, 4000), (25, 2000), (10, 1000),
                                     (5, 500), (2, 250), (1, 120)):
        envelope = {
            "truncated": True,
            "original_chars": len(raw),
            "data": _bounded_copy(result, list_limit, string_limit),
            "next_step": ("Narrow the request with course_id, section, activity_types, "
                          "detail='concise', page, or a smaller limit."),
        }
        text = json.dumps(envelope, indent=2, ensure_ascii=False)
        if len(text) <= max_chars:
            return text
    fallback = {"truncated": True, "original_chars": len(raw),
                "data": None,
                "next_step": "Result was too large; narrow the request and retry."}
    text = json.dumps(fallback, ensure_ascii=False)
    if len(text) > max_chars:
        return json.dumps({"truncated": True})
    return text


def require_token():
    auth = load_auth()
    if not auth or not auth.get("token"):
        raise MoodleError(
            "notconnected",
            "Not connected to LearningHub yet. Run the `connect` tool (one-time "
            "browser Duo login), or `save_token` if you already have a token.",
        )
    return auth


def _rest_request(wsfunction, token, **params):
    """Issue one Moodle REST request with bounded transient retries."""
    flat = {"wstoken": token, "wsfunction": wsfunction, "moodlewsrestformat": "json"}

    def flatten(prefix, value):
        if isinstance(value, (list, tuple)):
            for i, v in enumerate(value):
                flatten(f"{prefix}[{i}]", v)
        elif isinstance(value, dict):
            for k, v in value.items():
                flatten(f"{prefix}[{k}]", v)
        elif isinstance(value, bool):
            flat[prefix] = "1" if value else "0"
        elif value is not None:
            flat[prefix] = str(value)

    for k, v in params.items():
        flatten(k, v)

    body = urllib.parse.urlencode(flat).encode()
    req = urllib.request.Request(
        f"{WWWROOT}/webservice/rest/server.php",
        data=body,
        headers={"Content-Type": "application/x-www-form-urlencoded",
                 "User-Agent": USER_AGENT},
    )
    for attempt in range(1, 4):
        started = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                body = resp.read().decode(errors="replace")
            try:
                data = json.loads(body)
            except json.JSONDecodeError:
                log(f"rest function={wsfunction} status=invalid_response attempt={attempt}")
                raise MoodleError(
                    "invalidresponse",
                    "LearningHub returned a non-JSON response (it may be in "
                    "maintenance or redirecting to a login page); try again later.")
            if isinstance(data, dict) and data.get("exception"):
                code = data.get("errorcode", "unknown")
                msg = data.get("message", data["exception"])
                if code in ("invalidtoken", "accessexception"):
                    msg += " — the stored token may have been revoked; run `connect` again."
                log(f"rest function={wsfunction} status=moodle_error code={code} attempt={attempt}")
                raise MoodleError(code, msg)
            elapsed_ms = int((time.monotonic() - started) * 1000)
            log(f"rest function={wsfunction} status=ok attempt={attempt} duration_ms={elapsed_ms}")
            break
        except urllib.error.HTTPError as exc:
            transient = exc.code == 429 or 500 <= exc.code <= 599
            if not transient or attempt == 3:
                log(f"rest function={wsfunction} status=http_error code={exc.code} attempt={attempt}")
                raise
            delay = 0.25 * (2 ** (attempt - 1)) + random.uniform(0, 0.15)
            log(f"rest function={wsfunction} status=retry code={exc.code} attempt={attempt}")
            time.sleep(delay)
        # socket.timeout: on Python 3.9 it is NOT TimeoutError (merged in 3.10),
        # and mid-read timeouts raise it directly rather than as URLError.
        except (urllib.error.URLError, TimeoutError, socket.timeout) as exc:
            if attempt == 3:
                log(f"rest function={wsfunction} status=network_error attempt={attempt} error={type(exc).__name__}")
                raise
            delay = 0.25 * (2 ** (attempt - 1)) + random.uniform(0, 0.15)
            log(f"rest function={wsfunction} status=retry attempt={attempt} error={type(exc).__name__}")
            time.sleep(delay)
    return data


def _service_auth_key(token):
    """One-way identity key for caches; never retain the Moodle token itself."""
    return hashlib.sha256(str(token or "").encode("utf-8")).hexdigest()


def _cache_service_info(token, data):
    functions = data.get("functions") if isinstance(data, dict) else None
    if not isinstance(functions, list):
        raise MoodleError(
            "invalidresponse",
            "LearningHub site information omitted its authenticated function catalog; "
            "retry `status` before using course tools.",
        )
    names = {str(row.get("name")) for row in functions
             if isinstance(row, dict) and row.get("name")}
    if not names:
        raise MoodleError(
            "invalidresponse",
            "LearningHub returned an empty authenticated function catalog; retry `status`.",
        )
    _SERVICE_CAPABILITY_CACHE.update({
        "auth_key": _service_auth_key(token),
        "functions": frozenset(names),
        "release": data.get("release"),
        "fetched_monotonic": time.monotonic(),
    })
    return _SERVICE_CAPABILITY_CACHE


def get_service_capabilities(token, force_refresh=False):
    """Return the live token-scoped Moodle function catalog with a short TTL."""
    now = time.monotonic()
    cached = _SERVICE_CAPABILITY_CACHE
    age = now - float(cached.get("fetched_monotonic") or 0)
    valid = (cached.get("auth_key") == _service_auth_key(token) and
             cached.get("functions") is not None and
             0 <= age < SERVICE_CAPABILITY_TTL_SECONDS)
    if force_refresh or not valid:
        data = _rest_request("core_webservice_get_site_info", token)
        cached = _cache_service_info(token, data)
    return {"functions": cached["functions"], "release": cached.get("release")}


def rest(wsfunction, token, **params):
    """Capability-aware Moodle REST call using the authenticated service catalog."""
    if wsfunction == "core_webservice_get_site_info":
        data = _rest_request(wsfunction, token, **params)
        _cache_service_info(token, data)
        return _with_normalized_warnings(data)
    capabilities = get_service_capabilities(token)
    if wsfunction not in capabilities["functions"]:
        release = capabilities.get("release") or "the deployed Moodle release"
        raise MoodleError(
            "unsupported_by_learninghub_service",
            f"{wsfunction} is not exposed to this authenticated LearningHub service "
            f"on Moodle {release}. Do not retry or infer availability from generic "
            "Moodle documentation; use an existing LearningHub tool instead.",
        )
    return _with_normalized_warnings(_rest_request(wsfunction, token, **params))


def strip_html(s, limit=DESC_TRUNC):
    if not s:
        return ""
    s = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", s, flags=re.S | re.I)
    s = re.sub(r"<[^>]+>", " ", s)
    s = html.unescape(s)
    s = re.sub(r"\s+", " ", s).strip()
    if limit is None:
        return s
    return (s[: limit - 1] + "…") if len(s) > limit else s


def normalize_moodle_warnings(data):
    """Preserve Moodle partial-success warnings in one bounded agent-friendly shape."""
    if not isinstance(data, dict):
        return []
    rows = []
    for warning in data.get("warnings") or []:
        if not isinstance(warning, dict):
            continue
        rows.append({
            "code": warning.get("warningcode") or warning.get("code"),
            "item": warning.get("item"),
            "item_id": warning.get("itemid", warning.get("item_id")),
            "message": strip_html(warning.get("message", ""), 500),
        })
    return rows


def _with_normalized_warnings(data):
    if isinstance(data, dict) and "warnings" in data:
        data = dict(data)
        data["warnings"] = normalize_moodle_warnings(data)
    return data


def fmt_ts(ts):
    if not ts:
        return None
    return datetime.fromtimestamp(int(ts), learninghub_timezone()).strftime(
        "%a %b %d %Y, %I:%M %p")


def iso_ts(ts):
    """LearningHub-zone ISO timestamp for unambiguous machine sorting."""
    if not ts:
        return None
    return datetime.fromtimestamp(int(ts), learninghub_timezone()).isoformat(
        timespec="seconds")


def course_date_state(course, now=None):
    """Classify a Moodle shell by dates; this is not Registrar academic status."""
    now = int(now or time.time())
    start = int(course.get("startdate") or 0)
    end = int(course.get("enddate") or 0)
    if start and now < start:
        return "future"
    if end and now > end:
        return "past"
    return "current"


def utc_iso_now():
    """UTC retrieval timestamp without requiring Python 3.11 datetime.UTC."""
    return datetime.utcnow().replace(microsecond=0).isoformat() + "Z"


def normalize_course_identity(shortname):
    """Conservatively parse Moodle term/cross-list identity; retain raw shortname."""
    raw = str(shortname or "").strip()
    term_match = re.search(r"(?:^|\b)(FA|SP|SU)\d{4}(?:\b|-)", raw)
    term_code = term_match.group(0).rstrip("-") if term_match else None
    canonical = []
    aliases = []
    sections = []
    for subject, number, section in re.findall(
            r"(?:^|\b)([A-Z]{2,6})[- ]+(\d{3})(?:[- ]+(\d{3}))?", raw):
        code = f"{subject} {number}"
        alias = f"{code}-{section}" if section else code
        if code not in canonical:
            canonical.append(code)
        if alias not in aliases:
            aliases.append(alias)
        if section and section not in sections:
            sections.append(section)
    return {
        "term_code": term_code,
        "canonical_course_codes": canonical,
        "course_aliases": aliases,
        "sections": sections,
    }


def grade_presence(display):
    value = str(display or "").strip()
    return ("no_published_display" if not value or value in {"-", "–", "—", "−"}
            else "published_display")


def is_zero_grade_display(display):
    """Detect an actual zero percentage without matching 80.0/90.0/100.0%."""
    return bool(re.search(r"(?<![\d.])0(?:\.0+)?\s*%", str(display or "")))


def gradebook_diagnostics(items):
    """Describe Moodle gradebook population without inferring transcript outcomes."""
    activity_items = [item for item in items or []
                      if item.get("itemtype") not in ("course", "category")]
    graded_count = sum(item.get("graderaw") is not None for item in activity_items)
    total_count = len(activity_items)
    if not graded_count:
        state = "empty"
    elif graded_count < total_count:
        state = "partial"
    else:
        state = "populated"
    course_total = next((item for item in items or []
                         if item.get("itemtype") == "course"), None)
    raw_total = course_total.get("graderaw") if course_total else None
    zero_total = isinstance(raw_total, (int, float)) and raw_total == 0
    return {
        "gradebook_state": state,
        "activity_items_count": total_count,
        "graded_activity_items_count": graded_count,
        "ungraded_activity_items_count": total_count - graded_count,
        "course_total_raw": raw_total,
        "zero_total_with_no_graded_items": bool(zero_total and graded_count == 0),
        "limitation": ("LearningHub gradebook population cannot establish an official "
                       "final grade or Registrar status."),
    }


def get_grade_overview_snapshot(auth, force_refresh=False):
    """Return one attributable Moodle overview snapshot, stable for a short TTL."""
    now_wall = time.time()
    now_monotonic = time.monotonic()
    token = str(auth.get("token") or "")
    user_id = str(auth.get("userid") or "")
    auth_key = hashlib.sha256((user_id + "\0" + token).encode("utf-8")).hexdigest()
    cached = _GRADE_OVERVIEW_CACHE
    fetched_monotonic = float(cached.get("fetched_monotonic") or 0)
    age_raw = now_monotonic - fetched_monotonic
    cache_valid = (cached.get("data") is not None and
                   cached.get("auth_key") == auth_key and
                   0 <= age_raw < GRADE_OVERVIEW_TTL_SECONDS)
    if not force_refresh and cache_valid:
        return {"data": cached["data"], "snapshot_id": cached["snapshot_id"],
                "retrieved_at": cached["retrieved_at"], "cache_status": "hit",
                "cache_age_seconds": int(age_raw)}
    data = rest("gradereport_overview_get_course_grades", token)
    if not isinstance(data, dict) or not isinstance(data.get("grades"), list):
        raise MoodleError("invalidresponse",
                          "LearningHub returned an invalid grade-overview shape; retry later.")
    for row in data["grades"]:
        if not isinstance(row, dict):
            raise MoodleError("invalidresponse",
                              "LearningHub returned a malformed grade-overview row; retry later.")
        try:
            course_id = int(row.get("courseid"))
        except (TypeError, ValueError):
            raise MoodleError("invalidresponse",
                              "LearningHub returned a grade row without a valid course id; retry later.")
        if course_id <= 0:
            raise MoodleError("invalidresponse",
                              "LearningHub returned a grade row without a valid course id; retry later.")
    retrieved_at = utc_iso_now()
    normalized = json.dumps(data, sort_keys=True, separators=(",", ":"),
                            ensure_ascii=False).encode("utf-8")
    fingerprint = auth_key.encode("ascii") + b"\0" + retrieved_at.encode("ascii") + b"\0" + normalized
    snapshot_id = "grade_" + hashlib.sha256(fingerprint).hexdigest()[:16]
    cached.update({"data": data, "snapshot_id": snapshot_id,
                   "retrieved_at": retrieved_at, "fetched_ts": now_wall,
                   "fetched_monotonic": now_monotonic, "auth_key": auth_key})
    return {"data": data, "snapshot_id": snapshot_id,
            "retrieved_at": retrieved_at, "cache_status": "miss",
            "cache_age_seconds": 0}


def enrolled_course_map(auth):
    """Broader name map than timeline 'all' (grade overview can include hidden courses)."""
    data = rest("core_enrol_get_users_courses", auth["token"], userid=auth["userid"])
    return {int(c["id"]): c for c in data if c.get("id")}


def validate_course_id(args):
    course_id = args.get("course_id")
    if not course_id:
        raise MoodleError("badargs", "course_id is required; call `courses` first and use its numeric id.")
    try:
        return int(course_id)
    except (TypeError, ValueError):
        raise MoodleError("badargs", f"course_id must be an integer (got {course_id!r}); call `courses` first.")


# ---------------------------------------------------------------- auth flow


def decode_token_blob(blob):
    """Decode launch.php's base64 `signature:::token[:::privatetoken]`."""
    decoded = base64.b64decode(blob + "=" * (-len(blob) % 4)).decode()
    parts = decoded.split(":::")
    if len(parts) < 2:
        raise ValueError("token blob did not contain signature:::token")
    return {"signature": parts[0], "token": parts[1],
            "privatetoken": parts[2] if len(parts) > 2 else None}


def callback_signature_matches(actual, expected):
    """Compare the launch.php callback signature without a timing oracle."""
    return hmac.compare_digest(str(actual), str(expected))


def finish_connect(token, privatetoken=None):
    """Validate a wstoken against the site and persist auth.json."""
    info = rest("core_webservice_get_site_info", token)
    save_auth({
        "wwwroot": WWWROOT,
        "token": token,
        "privatetoken": privatetoken,
        "userid": info.get("userid"),
        "username": info.get("username"),
        "fullname": info.get("fullname"),
        "sitename": strip_html(info.get("sitename", "")),
        "release": info.get("release"),
        "obtained": time.strftime("%Y-%m-%d %H:%M:%S"),
    })
    return info


URL_SCHEME = "hermeslh"
HANDLER_APP = HERE / "HermesLH.app"
REDIRECT_FILE = HERE / "token_redirect.txt"


def ensure_handler_app():
    """Build + register a tiny .app that owns the hermeslh:// URL scheme and
    writes any URL it receives to REDIRECT_FILE. Moodle 4.x only allows plain
    custom schemes in launch.php's urlscheme param, so a localhost callback
    URL is rejected — this handler is how the token redirect reaches us."""
    if (HANDLER_APP / "Contents" / "Info.plist").exists():
        return
    log("building HermesLH.app URL-scheme handler (one-time)")
    script = (
        'on open location theURL\n'
        '    do shell script "printf %s " & quoted form of theURL & '
        f'" > " & quoted form of "{REDIRECT_FILE}"\n'
        'end open location\n'
    )
    src = HERE / "handler.applescript"
    src.write_text(script)
    subprocess.run(["/usr/bin/osacompile", "-o", str(HANDLER_APP), str(src)],
                   check=True, capture_output=True, timeout=120)
    plist = HANDLER_APP / "Contents" / "Info.plist"
    pb = "/usr/libexec/PlistBuddy"
    for cmd in [
        "Add :CFBundleIdentifier string com.hermes.learninghub-token",
        "Add :CFBundleURLTypes array",
        "Add :CFBundleURLTypes:0 dict",
        "Add :CFBundleURLTypes:0:CFBundleURLName string LearningHub Token Capture",
        "Add :CFBundleURLTypes:0:CFBundleURLSchemes array",
        f"Add :CFBundleURLTypes:0:CFBundleURLSchemes:0 string {URL_SCHEME}",
    ]:
        subprocess.run([pb, "-c", cmd, str(plist)], capture_output=True, timeout=30)
    lsregister = ("/System/Library/Frameworks/CoreServices.framework/Frameworks/"
                  "LaunchServices.framework/Support/lsregister")
    subprocess.run([lsregister, "-f", str(HANDLER_APP)],
                   capture_output=True, timeout=60)


def tool_connect(args):
    timeout = int(args.get("timeout_seconds") or 240)
    ensure_handler_app()
    REDIRECT_FILE.unlink(missing_ok=True)

    passport = f"{secrets.randbelow(1000)}.{secrets.randbelow(10**9)}"
    launch_url = (f"{WWWROOT}/admin/tool/mobile/launch.php?"
                  + urllib.parse.urlencode({"service": "moodle_mobile_app",
                                            "passport": passport,
                                            "urlscheme": URL_SCHEME}))
    log("opening browser for SSO login")
    subprocess.Popen(["/usr/bin/open", launch_url],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    deadline = time.time() + timeout
    redirect = None
    while time.time() < deadline:
        if REDIRECT_FILE.exists():
            redirect = REDIRECT_FILE.read_text().strip()
            if "token=" in redirect:
                break
        time.sleep(1)
    REDIRECT_FILE.unlink(missing_ok=True)

    if not redirect or "token=" not in redirect:
        return {
            "connected": False,
            "error": f"No login completed within {timeout}s.",
            "how_to_finish_manually": (
                "Open the launch_url below and complete the Duo login. When the "
                "browser asks to open 'HermesLH' allow it; if nothing happens, "
                "copy the hermeslh://token=... address (or the final page URL) "
                "and pass it to the save_token tool."),
            "launch_url": launch_url,
        }

    m = re.search(r"token=([A-Za-z0-9+/=%]+)", urllib.parse.unquote(redirect))
    blob = decode_token_blob(m.group(1))
    expected = hashlib.md5((WWWROOT + passport).encode()).hexdigest()
    # Constant-time: a plain `==` early-exits on the first differing byte and
    # leaks how much of the expected signature a forged callback got right.
    sig_ok = callback_signature_matches(blob["signature"], expected)
    if not sig_ok:
        raise MoodleError("signature", "LearningHub token callback signature did not match this login request; token was not stored. Run `connect` again and finish the newly opened browser flow.")
    info = finish_connect(blob["token"], blob["privatetoken"])
    return {
        "connected": True,
        "signature_verified": sig_ok,
        "sitename": strip_html(info.get("sitename", "")),
        "logged_in_as": info.get("fullname"),
        "userid": info.get("userid"),
        "note": "Token stored in auth.json — Duo will not be needed again unless it is revoked.",
    }


def tool_save_token(args):
    raw = (args.get("token") or "").strip()
    if not raw:
        raise MoodleError("badargs", "Pass `token`: a wstoken, a moodlemobile:// URL, "
                                     "a captured localhost URL, or the base64 blob.")
    m = re.search(r"token=([A-Za-z0-9+/=%]+)", urllib.parse.unquote(raw))
    if m:
        blob = decode_token_blob(m.group(1))
        token, priv = blob["token"], blob["privatetoken"]
    elif re.fullmatch(r"[0-9a-f]{32}", raw):
        token, priv = raw, None
    else:
        blob = decode_token_blob(raw)
        token, priv = blob["token"], blob["privatetoken"]
    info = finish_connect(token, priv)
    return {"connected": True, "logged_in_as": info.get("fullname"),
            "userid": info.get("userid")}


def tool_status(args):
    auth = load_auth()
    if not auth or not auth.get("token"):
        return {"connected": False,
                "next_step": "Run the `connect` tool — it opens a browser for a "
                             "one-time Duo login."}
    try:
        info = rest("core_webservice_get_site_info", auth["token"])
        return {"connected": True, "sitename": strip_html(info.get("sitename", "")),
                "logged_in_as": info.get("fullname"), "userid": info.get("userid"),
                "token_obtained": auth.get("obtained"),
                "moodle_release": info.get("release"),
                "timezone": timezone_name(),
                "preferences_file": str(PREFERENCES_FILE)}
    except MoodleError as e:
        return {"connected": False, "token_obtained": auth.get("obtained"),
                "error": str(e), "next_step": "Run `connect` to re-authenticate."}


# ---------------------------------------------------------------- read tools


def tool_courses(args):
    auth = require_token()
    classification = args.get("classification") or "inprogress"
    if classification not in ("inprogress", "future", "past", "all"):
        raise MoodleError("badargs", "classification must be inprogress, future, past, or all.")
    data = rest("core_course_get_enrolled_courses_by_timeline_classification",
                auth["token"], classification=classification, limit=0, offset=0)
    out = []
    now = int(time.time())
    relevant_only = args.get("relevant_only")
    if relevant_only is None:
        relevant_only = classification == "inprogress"
    include_ignored = bool(args.get("include_ignored"))
    preferences = load_preferences()
    pinned = set(preferences["pinned_course_ids"])
    ignored = set(preferences["ignored_course_ids"])
    for c in data.get("courses", []):
        course_id = int(c.get("id") or 0)
        start = int(c.get("startdate") or 0)
        end = int(c.get("enddate") or 0)
        long_running_resource = bool(start and start < now - 365 * 86400 and
                                     (not end or end - start > 400 * 86400))
        if course_id in ignored and not include_ignored:
            continue
        if course_id in pinned:
            relevance = "pinned"
        elif course_id in ignored:
            relevance = "ignored"
        elif long_running_resource:
            relevance = "long_running_resource"
        else:
            relevance = "term_course"
        if relevant_only and relevance == "long_running_resource":
            continue
        out.append({
            "id": c.get("id"),
            "shortname": c.get("shortname"),
            "fullname": strip_html(c.get("fullname", "")),
            "category": c.get("coursecategory"),
            "progress_pct": c.get("progress") if c.get("hasprogress") else None,
            "starts": fmt_ts(c.get("startdate")),
            "starts_iso": iso_ts(c.get("startdate")),
            "ends": fmt_ts(c.get("enddate")),
            "ends_iso": iso_ts(c.get("enddate")),
            "date_state": course_date_state(c, now),
            "relevance": relevance,
            "is_favourite": bool(c.get("isfavourite")),
            "url": c.get("viewurl"),
        })
    return {"classification": classification, "count": len(out), "courses": out,
            "timezone": timezone_name(),
            "relevance_policy": "preferences first, then course-date heuristic"}


def tool_upcoming(args):
    auth = require_token()
    days = int(args.get("days") or 14)
    if days < 1 or days > 365:
        raise MoodleError("badargs", f"days must be between 1 and 365 (got {days}).")
    limit = min(max(int(args.get("limit") or 30), 1), 50)
    now = int(time.time())
    data = rest("core_calendar_get_action_events_by_timesort", auth["token"],
                timesortfrom=now - 3600 * 24, timesortto=now + days * 86400,
                limitnum=limit)
    events = []
    for e in data.get("events", []):
        events.append({
            "due": fmt_ts(e.get("timesort")),
            "due_iso": iso_ts(e.get("timesort")),
            "due_ts": e.get("timesort"),
            "overdue": bool(e.get("timesort") and e["timesort"] < now),
            "name": e.get("name"),
            "type": e.get("modulename"),
            "course": (e.get("course") or {}).get("shortname"),
            "course_id": (e.get("course") or {}).get("id") or e.get("courseid"),
            "action": (e.get("action") or {}).get("name"),
            "url": e.get("url"),
        })
    return {"window_days": days, "count": len(events), "events": events,
            "timezone": timezone_name()}


def fetch_course_context(auth, course_id):
    """Compose privacy-minimized course contacts, own groups, and navigation state."""
    result = {"staff_contacts": [], "own_groups": [], "navigation": {},
              "warnings": [], "unavailable": [],
              "privacy_note": "Only teaching staff and the authenticated user's own groups are returned; the student roster is omitted."}

    try:
        users = rest("core_enrol_get_enrolled_users", auth["token"], courseid=course_id)
        for user in users if isinstance(users, list) else []:
            roles = user.get("roles") or []
            role_tokens = " ".join(str(role.get("shortname") or role.get("name") or "").lower()
                                   for role in roles)
            if not any(token in role_tokens for token in
                       ("editingteacher", "teacher", "instructor", "professor", "manager")):
                continue
            result["staff_contacts"].append({
                "user_id": user.get("id"),
                "name": user.get("fullname"),
                "email": user.get("email"),
                "roles": [role.get("name") or role.get("shortname") for role in roles],
            })
    except (MoodleError, urllib.error.URLError, TimeoutError, socket.timeout) as exc:
        result["unavailable"].append({"area": "staff_contacts", "error": redact_sensitive(exc)})

    try:
        groups = rest("core_group_get_course_user_groups", auth["token"],
                      courseid=course_id, userid=int(auth["userid"]), groupingid=0)
        result["own_groups"] = [{"group_id": group.get("id"), "name": group.get("name")}
                                for group in (groups.get("groups") or [])]
        result["warnings"].extend(normalize_moodle_warnings(groups))
    except (MoodleError, urllib.error.URLError, TimeoutError, socket.timeout) as exc:
        result["unavailable"].append({"area": "own_groups", "error": redact_sensitive(exc)})

    try:
        navigation = rest("core_course_get_user_navigation_options", auth["token"],
                          courseids=[course_id])
        row = next((course for course in (navigation.get("courses") or [])
                    if int(course.get("id") or 0) == course_id), None) or {}
        result["navigation"] = {str(option.get("name")): bool(option.get("available"))
                                for option in (row.get("options") or []) if option.get("name")}
        result["warnings"].extend(normalize_moodle_warnings(navigation))
    except (MoodleError, urllib.error.URLError, TimeoutError, socket.timeout) as exc:
        result["unavailable"].append({"area": "navigation", "error": redact_sensitive(exc)})
    return result


def tool_course_contents(args):
    auth = require_token()
    course_id = validate_course_id(args)
    detail = args.get("detail") or "concise"
    if detail not in ("concise", "full"):
        raise MoodleError("badargs", "detail must be 'concise' or 'full'.")
    wanted_section = (args.get("section") or "").strip().lower()
    wanted_types = set(args.get("activity_types") or [])
    data = rest("core_course_get_contents", auth["token"], courseid=course_id)
    sections = []
    for s in data:
        if wanted_section and wanted_section not in (s.get("name") or "").lower():
            continue
        modules = []
        for mo in s.get("modules") or []:
            if wanted_types and mo.get("modname") not in wanted_types:
                continue
            files = []
            for c in (mo.get("contents") or [])[:100]:
                if c.get("type") == "file":
                    files.append({"filename": c.get("filename"),
                                  "size_bytes": c.get("filesize"),
                                  "mimetype": c.get("mimetype"),
                                  "modified": fmt_ts(c.get("timemodified")),
                                  "fileurl": c.get("fileurl")})
            entry = {"id": mo.get("id"), "name": mo.get("name"),
                     "instance_id": mo.get("instance"),
                     "type": mo.get("modname"), "url": mo.get("url"),
                     "visible": mo.get("visible"),
                     "user_visible": mo.get("uservisible"),
                     "availability": strip_html(mo.get("availabilityinfo", ""), 1000) or None}
            desc = strip_html(mo.get("description", ""), 5000 if detail == "full" else 300)
            if desc:
                entry["description"] = desc
            dates = [{"label": d.get("label"), "at": fmt_ts(d.get("timestamp")),
                      "at_iso": iso_ts(d.get("timestamp")), "timestamp": d.get("timestamp")}
                     for d in (mo.get("dates") or []) if d.get("timestamp")]
            if dates:
                entry["dates"] = dates
            if files:
                entry["files"] = files
            modules.append(entry)
        sections.append({"section": s.get("name"),
                         "summary": strip_html(s.get("summary", ""), 5000 if detail == "full" else 300) or None,
                         "modules": modules})
    result = {"course_id": course_id, "detail": detail, "sections": sections,
              "timezone": timezone_name(),
              "tip": "Use `activity_details` with a module id for full page/activity information; use `download` for files."}
    if args.get("include_context", False):
        result["course_context"] = fetch_course_context(auth, course_id)
    return result


def tool_assignments(args):
    auth = require_token()
    kwargs = {}
    if args.get("course_id"):
        kwargs["courseids"] = [int(args["course_id"])]
    data = rest("mod_assign_get_assignments", auth["token"], **kwargs)
    courses = []
    enrolled = enrolled_course_map(auth)
    now = int(time.time())
    for c in data.get("courses", []):
        assigns = []
        course_info = enrolled.get(int(c.get("id") or 0), {})
        course_start = int(course_info.get("startdate") or 0)
        for a in c.get("assignments", []):
            due_ts = int(a.get("duedate") or 0)
            item = {
                "assign_id": a.get("id"),
                "module_id": a.get("cmid"),
                "name": a.get("name"),
                "due": fmt_ts(due_ts),
                "due_iso": iso_ts(due_ts),
                "due_ts": due_ts or None,
                "overdue": bool(due_ts and due_ts < now),
                "opens": fmt_ts(a.get("allowsubmissionsfromdate")),
                "cutoff": fmt_ts(a.get("cutoffdate")),
                "intro": strip_html(a.get("intro", ""), 1000) or None,
                "copied_shell_date_warning": bool(due_ts and course_start and due_ts < course_start - 7 * 86400),
            }
            if item["copied_shell_date_warning"]:
                item["warning"] = "Due date predates this course run and may be stale copied-shell data. Verify in current announcements/syllabus."
            assigns.append(item)
        assigns.sort(key=lambda x: x["due_ts"] if x["due_ts"] is not None else 2**63)
        courses.append({"course_id": c.get("id"),
                        "course": strip_html(c.get("fullname", "")),
                        "assignments": assigns})
    return {"courses": courses, "timezone": timezone_name(),
            "tip": "For authoritative current deadlines use `upcoming`; copied-shell warnings flag dates that predate the course run."}


def _plugin_content(plugins, text_limit=4000):
    """Normalize Moodle submission/feedback plugin text and downloadable files."""
    normalized = []
    for plugin in plugins or []:
        text_parts = []
        files = []
        for field in plugin.get("editorfields") or []:
            value = strip_html(field.get("text", ""), text_limit)
            if value:
                text_parts.append(value)
        for area in plugin.get("fileareas") or []:
            for file_info in area.get("files") or []:
                files.append({
                    "filename": file_info.get("filename"),
                    "size_bytes": file_info.get("filesize"),
                    "mimetype": file_info.get("mimetype"),
                    "modified": fmt_ts(file_info.get("timemodified")),
                    "modified_iso": iso_ts(file_info.get("timemodified")),
                    "fileurl": file_info.get("fileurl"),
                })
        if text_parts or files:
            normalized.append({"type": plugin.get("type"), "name": plugin.get("name"),
                               "text": "\n".join(text_parts) or None, "files": files})
    return normalized


def tool_assignment_status(args):
    auth = require_token()
    assign_id = args.get("assign_id")
    if not assign_id:
        raise MoodleError("badargs", "assign_id is required (get it from `assignments`)")
    data = rest("mod_assign_get_submission_status", auth["token"],
                assignid=int(assign_id))
    last = data.get("lastattempt") or {}
    sub = last.get("submission") or last.get("teamsubmission") or {}
    feedback = data.get("feedback") or {}
    return {
        "assign_id": int(assign_id),
        "attempt_number": sub.get("attemptnumber"),
        "submission_status": sub.get("status"),
        "submitted_for_grading": sub.get("status") == "submitted",
        "created": fmt_ts(sub.get("timecreated")),
        "created_iso": iso_ts(sub.get("timecreated")),
        "last_modified": fmt_ts(sub.get("timemodified")),
        "last_modified_iso": iso_ts(sub.get("timemodified")),
        "submission_content": _plugin_content(sub.get("plugins"), 12000),
        "grading_status": last.get("gradingstatus"),
        "submissions_enabled": last.get("submissionsenabled"),
        "can_edit": last.get("canedit"),
        "can_submit": last.get("cansubmit"),
        "locked": last.get("locked"),
        "extension_due": fmt_ts(last.get("extensionduedate")),
        "extension_due_iso": iso_ts(last.get("extensionduedate")),
        "grade": strip_html(feedback.get("gradefordisplay", "")) or None,
        "graded_at": fmt_ts(feedback.get("gradeddate")),
        "graded_at_iso": iso_ts(feedback.get("gradeddate")),
        "feedback": _plugin_content(feedback.get("plugins"), 4000),
        "timezone": timezone_name(),
    }


def tool_grades(args):
    auth = require_token()
    course_id = args.get("course_id")
    if course_id is not None:
        if isinstance(course_id, bool):
            raise MoodleError("badargs", "course_id must be a positive integer.")
        try:
            course_id = int(course_id)
        except (TypeError, ValueError):
            raise MoodleError("badargs", "course_id must be a positive integer.")
        if course_id <= 0:
            raise MoodleError("badargs", "course_id must be a positive integer.")
    authority_notice = ("A LearningHub value is a Moodle gradebook display, not an official "
                        "transcript grade, Registrar status, degree-applicability decision, "
                        "or pending administrative action. Verify official outcomes with "
                        "the Andrews Registrar/official transcript; use Degree Works for "
                        "degree-progress questions.")
    if course_id is not None:
        data = rest("gradereport_user_get_grade_items", auth["token"],
                    courseid=course_id, userid=auth["userid"])
        if not isinstance(data, dict) or not isinstance(data.get("usergrades"), list):
            raise MoodleError("invalidresponse",
                              "LearningHub returned an invalid grade-detail shape; retry later.")
        out = []
        all_items = []
        include_categories = bool(args.get("include_categories"))
        for ug in data["usergrades"]:
            if not isinstance(ug, dict) or not isinstance(ug.get("gradeitems"), list):
                raise MoodleError("invalidresponse",
                                  "LearningHub returned a malformed grade-detail row; retry later.")
            for item in ug["gradeitems"]:
                if not isinstance(item, dict):
                    raise MoodleError("invalidresponse",
                                      "LearningHub returned a malformed grade item; retry later.")
                all_items.append(item)
                item_type = item.get("itemtype")
                if item_type == "category" and not include_categories:
                    continue
                label = item.get("itemname")
                if not label:
                    label = "Course total" if item_type == "course" else "Category total"
                raw = item.get("graderaw")
                out.append({
                    "item": label,
                    "item_type": item_type,
                    "module": item.get("itemmodule"),
                    "instance_id": item.get("iteminstance"),
                    "grade": item.get("gradeformatted"),
                    "grade_display": item.get("gradeformatted"),
                    "grade_raw": raw,
                    "grade_available": raw is not None,
                    "grade_presence": ("numeric_value_available" if raw is not None
                                       else "no_numeric_value"),
                    "grade_kind": "moodle_gradebook_item_display",
                    "finality": "unknown_from_learninghub",
                    "official_record": False,
                    "range": f"{item.get('grademin')}–{item.get('grademax')}",
                    "percentage": item.get("percentageformatted"),
                    "feedback": strip_html(item.get("feedback", ""), 1000) or None,
                    "submitted": fmt_ts(item.get("datesubmitted")),
                    "graded": fmt_ts(item.get("gradedate")),
                    "source_system": "Andrews LearningHub/Moodle",
                    "source_function": "gradereport_user_get_grade_items",
                })
        diagnostics = gradebook_diagnostics(all_items)
        warning = None
        if diagnostics["zero_total_with_no_graded_items"]:
            warning = ("Moodle shows a zero course total while no activity item has a "
                       "numeric grade. Do not interpret this as an earned final F; verify "
                       "course setup and the official academic record.")
        return {"course_id": int(course_id), "grade_items": out,
                "categories_included": include_categories,
                "gradebook_diagnostics": diagnostics,
                "source_system": "Andrews LearningHub/Moodle",
                "source_function": "gradereport_user_get_grade_items",
                "retrieved_at": utc_iso_now(),
                "authority_notice": authority_notice,
                "warning": warning,
                "timezone": timezone_name()}

    classification = args.get("classification") or "inprogress"
    if classification not in ("inprogress", "future", "past", "all"):
        raise MoodleError("badargs", "classification must be inprogress, future, past, or all.")
    include_nonacademic = bool(args.get("include_nonacademic"))
    force_refresh = bool(args.get("force_refresh"))
    snapshot = get_grade_overview_snapshot(auth, force_refresh=force_refresh)
    overview = snapshot["data"]
    enrolled = enrolled_course_map(auth)
    scoped = tool_courses({
        "classification": classification,
        "relevant_only": not include_nonacademic,
        "include_ignored": include_nonacademic,
    })
    course_cards = {int(c["id"]): c for c in scoped["courses"]}
    allowed = set(course_cards)
    grades = []
    excluded_ids = []
    for g in overview.get("grades", []):
        if not isinstance(g, dict):
            raise MoodleError("invalidresponse",
                              "LearningHub returned a malformed cached grade row; refresh and retry.")
        try:
            cid = int(g.get("courseid"))
        except (TypeError, ValueError):
            raise MoodleError("invalidresponse",
                              "LearningHub returned a cached grade row without a valid course id; refresh and retry.")
        if cid <= 0:
            raise MoodleError("invalidresponse",
                              "LearningHub returned a cached grade row without a valid course id; refresh and retry.")
        if cid not in allowed:
            excluded_ids.append(cid)
            continue
        course = enrolled.get(cid, {})
        card = course_cards.get(cid, {})
        display = g.get("grade")
        presence = grade_presence(display)
        shell_state = course_date_state(course) if course else "unknown"
        warning = ("This is a LearningHub/Moodle course-grade display, not an official "
                   "transcript grade. Verify official grade/status with the Registrar.")
        if presence == "published_display" and is_zero_grade_display(display):
            warning = ("LearningHub displays a zero-like course total. This may reflect "
                       "gradebook configuration, missing/ungraded work, or course state; "
                       "use grades(course_id=...) for item diagnostics and verify the "
                       "official record before calling it a final failure.")
        identity = normalize_course_identity(course.get("shortname"))
        grades.append({
            "course_id": cid,
            "course": strip_html(course.get("fullname", "")) or f"course {cid}",
            "shortname": course.get("shortname"),
            "grade": display,
            "grade_display": display,
            "grade_available": presence == "published_display",
            "grade_presence": presence,
            "grade_kind": "moodle_course_grade_display",
            "finality": "unknown_from_learninghub",
            "official_record": False,
            "registrar_status": "unavailable",
            "date_state": shell_state,
            "shell_date_state": shell_state,
            "relevance": card.get("relevance"),
            "source_system": "Andrews LearningHub/Moodle",
            "source_function": "gradereport_overview_get_course_grades",
            "warning": warning,
            **identity,
        })
    return {
        "classification": classification,
        "overview": grades,
        "snapshot_id": snapshot["snapshot_id"],
        "retrieved_at": snapshot["retrieved_at"],
        "cache": {"status": snapshot["cache_status"],
                  "age_seconds": snapshot["cache_age_seconds"],
                  "ttl_seconds": GRADE_OVERVIEW_TTL_SECONDS},
        "include_nonacademic": include_nonacademic,
        "excluded": {"count": len(excluded_ids),
                     "course_ids": excluded_ids,
                     "reason": "not in requested classification/relevance scope"},
        "source_system": "Andrews LearningHub/Moodle",
        "source_function": "gradereport_overview_get_course_grades",
        "authority_notice": authority_notice,
        "timezone": timezone_name(),
        "tip": ("A '-' means Moodle has no published display, not that an official "
                "grade is absent. Pass course_id for per-item gradebook diagnostics; "
                "use include_nonacademic=true only when stale/resource shells matter."),
    }


def tool_activity_details(args):
    """Resolve one course-module into the richest safe read-only API view available."""
    auth = require_token()
    course_id = validate_course_id(args)
    module_id = args.get("module_id")
    if not module_id:
        raise MoodleError("badargs", "module_id is required; use the activity `id` returned by `course_contents`.")
    module_id = int(module_id)
    sections = rest("core_course_get_contents", auth["token"], courseid=course_id)
    section_name = None
    module = None
    for section in sections:
        for candidate in section.get("modules") or []:
            if int(candidate.get("id") or 0) == module_id:
                module, section_name = candidate, section.get("name")
                break
        if module:
            break
    if not module:
        raise MoodleError("notfound", f"module_id {module_id} is not in course {course_id}. Call `course_contents` again and do not guess ids.")

    kind = module.get("modname")
    result = {"course_id": course_id, "section": section_name, "module_id": module_id,
              "instance_id": module.get("instance"), "type": kind,
              "name": module.get("name"), "url": module.get("url"),
              "timezone": timezone_name(),
              "description": strip_html(module.get("description", ""), 12000) or None,
              "dates": [{"label": d.get("label"), "at": fmt_ts(d.get("timestamp")),
                         "at_iso": iso_ts(d.get("timestamp")), "timestamp": d.get("timestamp")}
                        for d in module.get("dates") or [] if d.get("timestamp")],
              "files": [{"filename": f.get("filename"), "size_bytes": f.get("filesize"),
                         "mimetype": f.get("mimetype"), "fileurl": f.get("fileurl")}
                        for f in module.get("contents") or [] if f.get("type") == "file"]}

    try:
        module_data = rest("core_course_get_course_module", auth["token"], cmid=module_id)
        # access_metadata is a best-effort enrichment: an unexpected payload
        # shape must degrade to "unavailable", never crash the whole tool.
        if not isinstance(module_data, dict):
            raise MoodleError("badresponse",
                              "core_course_get_course_module returned an unexpected payload shape.")
        cm = module_data.get("cm") or module_data
        if not isinstance(cm, dict):
            raise MoodleError("badresponse",
                              "core_course_get_course_module returned no course-module object.")
        result["access_metadata"] = {
            "visible": cm.get("visible"),
            "user_visible": cm.get("uservisible"),
            "availability": strip_html(cm.get("availabilityinfo", ""), 2000) or None,
            "group_mode": cm.get("groupmode"),
            "grouping_id": cm.get("groupingid"),
            "completion_tracking": cm.get("completion"),
            "download_content": cm.get("downloadcontent"),
            "warnings": normalize_moodle_warnings(module_data),
        }
    except (MoodleError, urllib.error.URLError, TimeoutError, socket.timeout) as exc:
        result["access_metadata"] = {"unavailable": True, "error": redact_sensitive(exc)}

    endpoint = {"page": ("mod_page_get_pages_by_courses", "pages"),
                "resource": ("mod_resource_get_resources_by_courses", "resources"),
                "url": ("mod_url_get_urls_by_courses", "urls"),
                "quiz": ("mod_quiz_get_quizzes_by_courses", "quizzes"),
                "book": ("mod_book_get_books_by_courses", "books"),
                "folder": ("mod_folder_get_folders_by_courses", "folders")}.get(kind)
    record = None
    if endpoint:
        payload = rest(endpoint[0], auth["token"], courseids=[course_id])
        record = next((x for x in payload.get(endpoint[1], [])
                       if int(x.get("coursemodule") or 0) == module_id), None)
    if record:
        result["intro"] = strip_html(record.get("intro", ""), 12000) or None
        if kind == "page":
            result["content"] = strip_html(record.get("content", ""), 30000) or None
        elif kind == "url":
            result["external_url"] = record.get("externalurl")
        elif kind == "quiz":
            result.update({"opens": fmt_ts(record.get("timeopen")),
                           "closes": fmt_ts(record.get("timeclose")),
                           "time_limit_seconds": record.get("timelimit"),
                           "attempts_allowed": record.get("attempts"),
                           "maximum_grade": record.get("grade")})
            quiz_id = record.get("id")
            if quiz_id:
                attempts = rest("mod_quiz_get_user_attempts", auth["token"], quizid=quiz_id, status="all")
                best = rest("mod_quiz_get_user_best_grade", auth["token"], quizid=quiz_id)
                result["attempts"] = [{"attempt": a.get("attempt"), "state": a.get("state"),
                                      "started": fmt_ts(a.get("timestart")),
                                      "finished": fmt_ts(a.get("timefinish")),
                                      "sumgrades": a.get("sumgrades")}
                                     for a in attempts.get("attempts", [])]
                result["best_grade"] = best.get("grade")
        rich_files = record.get("contentfiles") or record.get("introfiles") or []
        if rich_files:
            result["files"] = [{"filename": f.get("filename"), "size_bytes": f.get("filesize"),
                                "mimetype": f.get("mimetype"), "modified": fmt_ts(f.get("timemodified")),
                                "fileurl": f.get("fileurl")}
                               for f in rich_files]
    elif kind == "assign":
        assignment_data = rest("mod_assign_get_assignments", auth["token"], courseids=[course_id])
        assignments = assignment_data.get("courses", [{}])[0].get("assignments", []) if assignment_data.get("courses") else []
        assignment = next((a for a in assignments if int(a.get("cmid") or 0) == module_id), None)
        if assignment:
            result.update({"assign_id": assignment.get("id"),
                           "instructions": strip_html(assignment.get("intro", ""), 30000) or None,
                           "opens": fmt_ts(assignment.get("allowsubmissionsfromdate")),
                           "due": fmt_ts(assignment.get("duedate")),
                           "cutoff": fmt_ts(assignment.get("cutoffdate")),
                           "submission": tool_assignment_status({"assign_id": assignment.get("id")})})
    elif kind == "forum":
        forums = rest("mod_forum_get_forums_by_courses", auth["token"], courseids=[course_id])
        forum = next((f for f in forums if int(f.get("cmid") or f.get("coursemodule") or 0) == module_id), None)
        if forum:
            result["intro"] = strip_html(forum.get("intro", ""), 12000) or None
            result["forum_id"] = forum.get("id")
            try:
                access = rest("mod_forum_get_forum_access_information", auth["token"],
                              forumid=int(forum["id"]))
                result["forum_access"] = {
                    "capabilities": {key: bool(value) for key, value in access.items()
                                     if key.startswith("can") and isinstance(value, (bool, int))},
                    "warnings": normalize_moodle_warnings(access),
                    "mutation_enabled_by_mcp": False,
                    "note": "Capabilities describe Moodle permission only; this MCP remains read-only.",
                }
            except (MoodleError, urllib.error.URLError, TimeoutError, socket.timeout) as exc:
                result["forum_access"] = {"unavailable": True, "error": redact_sensitive(exc),
                                          "mutation_enabled_by_mcp": False}
    else:
        result["limitation"] = ("This activity type has no richer read-only mobile API exposed to this token. "
                                "The outline metadata above is the authoritative API result; open its URL in LearningHub for the rendered page.")
    return result


def tool_search_course(args):
    auth = require_token()
    course_id = validate_course_id(args)
    query = (args.get("query") or "").strip()
    if len(query) < 2:
        raise MoodleError("badargs", "query must contain at least 2 characters (for example 'syllabus' or 'servant leadership').")
    limit = min(max(int(args.get("limit") or 20), 1), 50)
    needle = query.casefold()
    sections = rest("core_course_get_contents", auth["token"], courseid=course_id)
    matches = []
    for section in sections:
        for module in section.get("modules") or []:
            contents = module.get("contents") or []
            filename_text = " ".join(f.get("filename") or "" for f in contents)
            description = strip_html(module.get("description") or "", 10000)
            haystack = " ".join([module.get("name") or "", description, filename_text]).casefold()
            if needle in haystack:
                matches.append({"section": section.get("name"), "module_id": module.get("id"),
                                "type": module.get("modname"), "name": module.get("name"),
                                "description_preview": description[:500] or None,
                                "filenames": [f.get("filename") for f in contents
                                              if f.get("type") == "file"],
                                "url": module.get("url")})
                if len(matches) >= limit:
                    break
        if len(matches) >= limit:
            break
    return {"course_id": course_id, "query": query, "count": len(matches), "matches": matches,
            "scope": "Activity names, descriptions, and filenames only; downloaded file contents are not searched."}


def fetch_notifications(auth, limit=10, offset=0):
    """Read popup notifications without mutating their read state."""
    limit = min(max(int(limit), 1), 50)
    offset = max(int(offset), 0)
    data = rest("message_popup_get_popup_notifications", auth["token"],
                useridto=auth["userid"], newestfirst=True,
                limit=limit, offset=offset)
    rows = []
    for notification in data.get("notifications", []):
        message = (notification.get("smallmessage") or
                   notification.get("fullmessage") or
                   notification.get("fullmessagehtml") or "")
        rows.append({
            "id": notification.get("id"),
            "subject": strip_html(notification.get("subject", ""), 500) or None,
            "message": strip_html(message, 1500) or None,
            "created": fmt_ts(notification.get("timecreated")),
            "created_iso": iso_ts(notification.get("timecreated")),
            "read": notification.get("read"),
            "component": notification.get("component"),
            "event_type": notification.get("eventtype"),
            "url": notification.get("contexturl"),
        })
    return {"unread_count": int(data.get("unreadcount") or 0),
            "count": len(rows), "offset": offset, "notifications": rows,
            "timezone": timezone_name()}


def fetch_course_updates(auth, course_id, since):
    """Return module-level changes since an epoch without exposing raw Moodle noise."""
    data = rest("core_course_get_updates_since", auth["token"],
                courseid=int(course_id), since=int(since))
    rows = []
    for instance in data.get("instances", []):
        updates = []
        for update in instance.get("updates", []):
            updates.append({
                "name": update.get("name"),
                "updated": fmt_ts(update.get("timeupdated")),
                "updated_iso": iso_ts(update.get("timeupdated")),
                "item_ids": update.get("itemids") or [],
            })
        rows.append({"context_level": instance.get("contextlevel"),
                     "module_id": instance.get("id"), "changes": updates})
    warnings = normalize_moodle_warnings(data)
    return {"course_id": int(course_id), "since": iso_ts(since),
            "count": len(rows), "updates": rows, "warnings": warnings,
            "timezone": timezone_name()}


def parse_since(value):
    if value is None or value == "":
        return None
    try:
        if isinstance(value, (int, float)) or str(value).isdigit():
            parsed = int(value)
        else:
            stamp = str(value).replace("Z", "+00:00")
            dt = datetime.fromisoformat(stamp)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=learninghub_timezone())
            parsed = int(dt.timestamp())
    except (TypeError, ValueError):
        raise MoodleError("badargs", "updates_since must be an ISO timestamp or Unix epoch.")
    if parsed <= 0 or parsed > int(time.time()) + 300:
        raise MoodleError("badargs", "updates_since must be a valid timestamp that is not in the future.")
    return parsed


def tool_study_snapshot(args):
    """Workflow-shaped answer for what the student is actually taking and must act on."""
    auth = require_token()
    days = int(args.get("days") or 14)
    if days < 1 or days > 90:
        raise MoodleError("badargs", f"days must be between 1 and 90 (got {days}).")
    now, horizon = int(time.time()), int(time.time()) + days * 86400
    requested_id = validate_course_id(args) if args.get("course_id") else None
    current = tool_courses({"classification": "inprogress"})["courses"]
    if requested_id:
        current = [c for c in current if int(c["id"]) == requested_id]
        if not current:
            all_map = enrolled_course_map(auth)
            raw = all_map.get(requested_id)
            if not raw:
                raise MoodleError("notfound", f"course_id {requested_id} is not enrolled/accessible. Call `courses` and use a returned id.")
            current = [{"id": requested_id, "shortname": raw.get("shortname"),
                        "fullname": strip_html(raw.get("fullname", "")),
                        "date_state": course_date_state(raw), "starts": fmt_ts(raw.get("startdate")),
                        "starts_iso": iso_ts(raw.get("startdate")),
                        "ends": fmt_ts(raw.get("enddate")),
                        "ends_iso": iso_ts(raw.get("enddate")), "url": raw.get("viewurl")}]
    course_ids = {int(c["id"]) for c in current}
    grade_rows = tool_grades({"classification": "inprogress"}).get("overview", [])
    grade_map = {int(g["course_id"]): g for g in grade_rows}
    upcoming = tool_upcoming({"days": days, "limit": 50})["events"]
    if course_ids:
        upcoming = [e for e in upcoming if not e.get("course_id") or int(e.get("course_id")) in course_ids]
    cards, warnings = [], []
    include_notifications = args.get("include_notifications")
    if include_notifications is None:
        include_notifications = True
    notifications = None
    if include_notifications:
        try:
            notifications = fetch_notifications(auth, limit=args.get("notification_limit") or 10)
        except (MoodleError, urllib.error.URLError, TimeoutError) as exc:
            warnings.append({"issue": "LearningHub notifications were unavailable.",
                             "error": str(exc)})
    updates_since = parse_since(args.get("updates_since"))
    course_updates = []
    for course in current:
        cid = int(course["id"])
        if updates_since:
            try:
                course_updates.append(fetch_course_updates(auth, cid, updates_since))
            except (MoodleError, urllib.error.URLError, TimeoutError) as exc:
                warnings.append({"course_id": cid, "course": course.get("shortname"),
                                 "issue": "Incremental course updates were unavailable.",
                                 "error": str(exc)})
        assignment_groups = tool_assignments({"course_id": cid}).get("courses", [])
        assignments = assignment_groups[0].get("assignments", []) if assignment_groups else []
        relevant, stale = [], []
        for assignment in assignments:
            due = assignment.get("due_ts") or 0
            if assignment.get("copied_shell_date_warning"):
                stale.append({"name": assignment.get("name"), "due": assignment.get("due")})
            elif due and now - 86400 <= due <= horizon:
                status = tool_assignment_status({"assign_id": assignment["assign_id"]})
                relevant.append({**assignment, "status": status})
        quizzes = rest("mod_quiz_get_quizzes_by_courses", auth["token"], courseids=[cid]).get("quizzes", [])
        quiz_actions, stale_quizzes = [], []
        course_start_ts = (int(datetime.fromisoformat(course["starts_iso"]).timestamp())
                           if course.get("starts_iso") else 0)
        for quiz in quizzes:
            closes = int(quiz.get("timeclose") or 0)
            entry = {"module_id": quiz.get("coursemodule"), "name": quiz.get("name"),
                     "opens": fmt_ts(quiz.get("timeopen")), "closes": fmt_ts(closes),
                     "intro": strip_html(quiz.get("intro", ""), 1000) or None}
            if closes and course_start_ts and closes < course_start_ts - 7 * 86400:
                stale_quizzes.append(entry)
            elif closes and now - 86400 <= closes <= horizon:
                quiz_actions.append(entry)
        if stale or stale_quizzes:
            warnings.append({"course_id": cid, "course": course.get("shortname"),
                             "issue": "Some assignment/quiz dates predate this course run and appear copied from an older shell.",
                             "stale_assignments": stale, "stale_quizzes": stale_quizzes})
        cards.append({"course": course, "published_grade": grade_map.get(cid),
                      "due_assignments": relevant, "quiz_actions": quiz_actions})
    return {"generated_at": iso_ts(now), "timezone": timezone_name(),
            "window_days": days,
            "courses": cards, "calendar_actions": upcoming,
            "notifications": notifications,
            "course_updates": course_updates,
            "updates_since": iso_ts(updates_since) if updates_since else None,
            "data_quality_warnings": warnings,
            "guidance": "Calendar actions are the strongest signal for current work. Stale copied-shell dates are separated instead of being presented as real deadlines."}


def tool_download(args):
    auth = require_token()
    file_url = args.get("file_url") or ""
    parsed_file_url = urllib.parse.urlparse(file_url)
    if (parsed_file_url.scheme != "https" or parsed_file_url.netloc != "learninghub.andrews.edu" or
            not (parsed_file_url.path.startswith("/pluginfile.php/") or
                 parsed_file_url.path.startswith("/webservice/pluginfile.php/"))):
        raise MoodleError("badargs", "file_url must be an HTTPS LearningHub pluginfile URL returned by `course_contents` or `activity_details`; do not pass arbitrary URLs.")
    url = file_url.replace(f"{WWWROOT}/pluginfile.php",
                           f"{WWWROOT}/webservice/pluginfile.php", 1)
    sep = "&" if "?" in url else "?"
    url += f"{sep}token={auth['token']}"

    name = args.get("save_as") or urllib.parse.unquote(
        urllib.parse.urlparse(file_url).path.rsplit("/", 1)[-1]) or "download"
    name = re.sub(r"[^\w.\- ]", "_", name)
    destination = (args.get("destination") or "").strip()
    if destination:
        requested = Path(destination).expanduser()
        if not requested.is_absolute():
            home = Path.home()
            raise MoodleError("badargs", "destination must be an absolute path "
                              f"(for example {home / 'Downloads'} or {home / 'Documents' / 'file.pdf'}).")
        requested = requested.resolve()
        home = Path.home().resolve()
        if requested != home and home not in requested.parents and Path("/Volumes") not in requested.parents:
            raise MoodleError("badargs", "destination must be inside your home folder or /Volumes for safety.")
        dest = requested / name if requested.is_dir() or destination.endswith("/") else requested
    else:
        dest = FILES_DIR / name
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists() and not args.get("overwrite"):
        raise MoodleError("fileexists", f"{dest} already exists. Choose another destination/save_as, or call again with overwrite=true after the user approves replacement.")

    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    fd, partial_name = tempfile.mkstemp(prefix=f".{dest.name}.", suffix=".part",
                                        dir=str(dest.parent))
    partial = Path(partial_name)
    size = 0
    ctype = ""
    try:
        with os.fdopen(fd, "wb") as output:
            with urllib.request.urlopen(req, timeout=120) as resp:
                ctype = resp.headers.get("Content-Type", "")
                while True:
                    chunk = resp.read(DOWNLOAD_CHUNK)
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > MAX_DOWNLOAD:
                        raise MoodleError("toolarge", "File exceeds the 200 MB download safety limit; download it manually from LearningHub.")
                    output.write(chunk)
                output.flush()
                os.fsync(output.fileno())
        if ctype.startswith("application/json"):
            with partial.open("rb") as source:
                payload = source.read(2 * 1024 * 1024)
            try:
                err = json.loads(payload.decode())
            except (UnicodeDecodeError, json.JSONDecodeError):
                raise MoodleError("download", "LearningHub returned an unreadable JSON error response.")
            raise MoodleError(err.get("errorcode", "download"),
                              err.get("error") or err.get("message", "download failed"))
        if dest.exists() and not args.get("overwrite"):
            raise MoodleError("fileexists", f"{dest} appeared during download and was not overwritten. Choose another destination/save_as, or retry with overwrite=true after user approval.")
        os.replace(str(partial), str(dest))
    finally:
        partial.unlink(missing_ok=True)
    return {"saved_to": str(dest), "size_bytes": size,
            "content_type": ctype, "atomic_write": True,
            "next_step": "The file is local now; use preview_file to show it or the appropriate document skill/tool to read it."}


def _message_member(member):
    """Return the minimum identity needed to understand a conversation."""
    return {
        "user_id": member.get("id"),
        "name": member.get("fullname") or member.get("displayname") or member.get("name"),
    }


def _message_summary(message, preview_only=False, body_offset=0, body_chars=2000):
    text = strip_html(message.get("text") or message.get("message") or
                      message.get("fullmessage") or "", None)
    result = {
        "message_id": message.get("id"),
        "sender_user_id": message.get("useridfrom"),
        "created": fmt_ts(message.get("timecreated")),
        "created_iso": iso_ts(message.get("timecreated")),
        "read": message.get("isread", message.get("read")),
    }
    if preview_only:
        result["preview"] = text[:500]
        result["preview_truncated"] = len(text) > 500
        return result
    body = text[body_offset:body_offset + body_chars]
    next_body_offset = body_offset + len(body) if body_offset + len(body) < len(text) else None
    result.update({
        "body": body,
        "body_total_chars": len(text),
        "body_offset": body_offset,
        "body_truncated": next_body_offset is not None,
        "next_body_offset": next_body_offset,
    })
    return result


def tool_messages(args):
    """Read the authenticated user's Moodle conversations without mutating read state."""
    auth = require_token()
    mode = args.get("mode") or "list"
    if mode not in ("list", "thread"):
        raise MoodleError("badargs", "mode must be 'list' or 'thread'.")
    offset = int(args.get("offset") or 0)
    limit = int(args.get("limit") or 20)
    if offset < 0:
        raise MoodleError("badargs", "offset must be zero or greater.")
    if limit < 1 or limit > 50:
        raise MoodleError("badargs", "limit must be between 1 and 50.")

    if mode == "list":
        data = rest("core_message_get_conversations", auth["token"],
                    userid=int(auth["userid"]), limitfrom=offset, limitnum=limit)
        conversations = []
        for conversation in data.get("conversations") or []:
            messages = conversation.get("messages") or []
            sender_ids = {message.get("useridfrom") for message in messages}
            conversations.append({
                "conversation_id": conversation.get("id"),
                "name": conversation.get("name"),
                "type": conversation.get("type"),
                "type_name": {1: "individual", 2: "group", 3: "self"}.get(conversation.get("type")),
                "unread_count": conversation.get("unreadcount"),
                "member_count": conversation.get("membercount"),
                "favourite": conversation.get("isfavourite"),
                "muted": conversation.get("ismuted"),
                "members": [_message_member(m) for m in (conversation.get("members") or [])
                            if m.get("id") in sender_ids],
                "latest_message": _message_summary(messages[0], preview_only=True) if messages else None,
            })
        has_more = len(conversations) == limit
        return {
            "mode": "list",
            "conversations": conversations,
            "offset": offset,
            "limit": limit,
            "has_more": has_more,
            "next_offset": offset + len(conversations) if has_more else None,
            "warnings": normalize_moodle_warnings(data),
            "privacy_note": "Only senders represented in the returned message preview are named; profile fields and group rosters are omitted.",
            "read_state_changed": False,
        }

    conversation_id = int(args.get("conversation_id") or 0)
    if conversation_id <= 0:
        raise MoodleError("badargs", "A positive conversation_id is required for mode='thread'.")
    body_offset = int(args.get("body_offset") or 0)
    body_chars = int(args.get("body_chars") or 2000)
    if body_offset < 0:
        raise MoodleError("badargs", "body_offset must be zero or greater.")
    if body_chars < 500 or body_chars > 12000:
        raise MoodleError("badargs", "body_chars must be between 500 and 12000.")
    data = rest("core_message_get_conversation_messages", auth["token"],
                currentuserid=int(auth["userid"]), convid=conversation_id,
                limitfrom=offset, limitnum=limit, newest=False)
    messages = [_message_summary(message, body_offset=body_offset, body_chars=body_chars)
                for message in (data.get("messages") or [])]
    sender_ids = {message.get("sender_user_id") for message in messages}
    members = [_message_member(member) for member in (data.get("members") or [])
               if member.get("id") in sender_ids]
    names = {member["user_id"]: member["name"] for member in members}
    for message in messages:
        message["sender_name"] = names.get(message.get("sender_user_id"))
    has_more = len(messages) == limit
    return {
        "mode": "thread",
        "conversation_id": data.get("id") or conversation_id,
        "name": data.get("name"),
        "type": data.get("type"),
        "members": members,
        "messages": messages,
        "offset": offset,
        "limit": limit,
        "has_more": has_more,
        "next_offset": offset + len(messages) if has_more else None,
        "warnings": normalize_moodle_warnings(data),
        "privacy_note": "Only senders represented on this returned message page are named; profile fields and group rosters are omitted.",
        "read_state_changed": False,
    }


def tool_forums(args):
    auth = require_token()
    course_id = args.get("course_id")
    if not course_id:
        raise MoodleError("badargs", "course_id is required")
    data = rest("mod_forum_get_forums_by_courses", auth["token"],
                courseids=[int(course_id)])
    return {"forums": [{
        "forum_id": f.get("id"),
        "name": f.get("name"),
        "type": f.get("type"),
        "intro": strip_html(f.get("intro", ""), 200) or None,
        "unread": f.get("unreadpostscount"),
        "discussions": f.get("numdiscussions"),
    } for f in data]}


def tool_discussions(args):
    auth = require_token()
    forum_id = args.get("forum_id")
    if not forum_id:
        raise MoodleError("badargs", "forum_id is required (get it from `forums`)")
    limit = min(max(int(args.get("limit") or 10), 1), 50)
    page = max(int(args.get("page") or 0), 0)
    mode = args.get("mode") or ("posts" if args.get("discussion_id") else "threads")
    if mode not in ("threads", "posts", "post"):
        raise MoodleError("badargs", "mode must be 'threads', 'posts', or 'post'.")
    if mode == "post":
        post_id = args.get("post_id")
        if not post_id:
            raise MoodleError("badargs", "post_id is required for mode='post'; get it from posts mode.")
        data = rest("mod_forum_get_discussion_post", auth["token"], postid=int(post_id))
        post = data.get("post") or data
        offset = max(int(args.get("offset") or 0), 0)
        return {"mode": "post", "forum_id": int(forum_id),
                "post": normalize_forum_post(post, MAX_TEXT - 10000, offset),
                "timezone": timezone_name()}
    if mode == "posts":
        discussion_id = args.get("discussion_id")
        if not discussion_id:
            raise MoodleError("badargs", "discussion_id is required for mode='posts'; get it from thread mode.")
        data = rest("mod_forum_get_discussion_posts", auth["token"],
                    discussionid=int(discussion_id), sortby="created",
                    sortdirection="ASC", includeinlineattachments=True)
        all_posts = data.get("posts", [])
        start = page * limit
        selected = all_posts[start:start + limit]
        posts = [normalize_forum_post(post, 12000) for post in selected]
        has_more = start + len(selected) < len(all_posts)
        return {"mode": "posts", "forum_id": int(forum_id),
                "discussion_id": int(discussion_id), "page": page,
                "limit": limit, "total_count": len(all_posts),
                "count": len(posts), "has_more": has_more,
                "next_page": page + 1 if has_more else None,
                "posts": posts, "timezone": timezone_name()}

    data = rest("mod_forum_get_forum_discussions", auth["token"],
                forumid=int(forum_id), page=page, perpage=limit)
    rows = [{
        "discussion_id": d.get("discussion"),
        "name": d.get("name"),
        "author": d.get("userfullname"),
        "created": fmt_ts(d.get("created")),
        "created_iso": iso_ts(d.get("created")),
        "modified": fmt_ts(d.get("timemodified")),
        "replies": d.get("numreplies"),
        "unread": d.get("numunread"),
        "pinned": d.get("pinned"),
        "locked": d.get("locked"),
        "preview": strip_html(d.get("message", ""), 400),
    } for d in data.get("discussions", [])]
    has_more = len(rows) == limit
    return {"mode": "threads", "forum_id": int(forum_id), "page": page,
            "limit": limit, "count": len(rows), "has_more": has_more,
            "next_page": page + 1 if has_more else None,
            "discussions": rows, "timezone": timezone_name()}


def normalize_forum_post(post, message_limit, message_offset=0):
    author = post.get("author") or {}
    files = []
    for file_info in (post.get("attachments") or []) + (post.get("messageinlinefiles") or []):
        files.append({"filename": file_info.get("filename"),
                      "size_bytes": file_info.get("filesize"),
                      "mimetype": file_info.get("mimetype"),
                      "fileurl": file_info.get("fileurl")})
    raw_message = str(post.get("message") or "")
    full_message = strip_html(raw_message, max(len(raw_message) + 1, message_limit + message_offset + 1))
    message = full_message[message_offset:message_offset + message_limit]
    next_offset = message_offset + len(message) if message_offset + len(message) < len(full_message) else None
    return {"post_id": post.get("id"),
            "discussion_id": post.get("discussionid") or post.get("discussion"),
            "parent_id": post.get("parentid") or post.get("parent"),
            "subject": post.get("subject"),
            "author": author.get("fullname") or post.get("userfullname"),
            "created": fmt_ts(post.get("timecreated") or post.get("created")),
            "created_iso": iso_ts(post.get("timecreated") or post.get("created")),
            "modified": fmt_ts(post.get("timemodified") or post.get("modified")),
            "message": message, "message_offset": message_offset,
            "message_total_chars": len(full_message),
            "message_truncated": next_offset is not None,
            "next_offset": next_offset,
            "unread": post.get("unread"),
            "private_reply": post.get("isprivatereply"),
            "attachments": files,
            "url": (post.get("urls") or {}).get("view") or post.get("url")}


def tool_completion(args):
    auth = require_token()
    course_id = validate_course_id(args)
    user_id = int(auth["userid"])
    course_data = rest("core_completion_get_course_completion_status", auth["token"],
                       courseid=course_id, userid=user_id)
    result = {"course_id": course_id,
              "course": course_data.get("completionstatus") or {},
              "warnings": course_data.get("warnings") or [],
              "timezone": timezone_name()}
    if args.get("include_activities", True):
        activity_data = rest("core_completion_get_activities_completion_status", auth["token"],
                             courseid=course_id, userid=user_id)
        statuses = activity_data.get("statuses") or []
        result["activities"] = [{**status,
                                  "timecompleted_display": fmt_ts(status.get("timecompleted")),
                                  "timecompleted_iso": iso_ts(status.get("timecompleted"))}
                                 for status in statuses]
        result["warnings"].extend(activity_data.get("warnings") or [])
    return result


def normalize_calendar_event(event):
    start = event.get("timestart") or event.get("timesort")
    duration = event.get("timeduration") or 0
    return {"event_id": event.get("id"), "name": event.get("name"),
            "description": strip_html(event.get("description", ""), 12000) or None,
            "event_type": event.get("eventtype"), "course_id": event.get("courseid"),
            "module_name": event.get("modulename"), "instance_id": event.get("instance"),
            "starts": fmt_ts(start), "starts_iso": iso_ts(start),
            "duration_seconds": duration,
            "ends": fmt_ts(start + duration) if start and duration else None,
            "ends_iso": iso_ts(start + duration) if start and duration else None,
            "visible": event.get("visible"), "url": event.get("url")}


def tool_calendar(args):
    auth = require_token()
    event_id = args.get("event_id")
    if event_id is not None:
        try:
            event_id = int(event_id)
        except (TypeError, ValueError):
            raise MoodleError("badargs", "event_id must be a positive integer.")
        if event_id <= 0:
            raise MoodleError("badargs", "event_id must be a positive integer.")
        data = rest("core_calendar_get_calendar_event_by_id", auth["token"], eventid=event_id)
        return {"event": normalize_calendar_event(data.get("event") or data),
                "warnings": data.get("warnings") or [], "timezone": timezone_name()}
    days = min(max(int(args.get("days") or 30), 1), 366)
    limit = min(max(int(args.get("limit") or 50), 1), 200)
    now = int(time.time())
    filters = {}
    if args.get("course_id") is not None:
        filters["courseids"] = [validate_course_id(args)]
    include_global = not filters
    options = {"userevents": include_global, "siteevents": include_global,
               "timestart": now, "timeend": now + days * 86400,
               "ignorehidden": True}
    data = rest("core_calendar_get_calendar_events", auth["token"],
                events=filters, options=options)
    rows = [normalize_calendar_event(event) for event in (data.get("events") or [])]
    rows.sort(key=lambda event: event.get("starts_iso") or "")
    selected = rows[:limit]
    return {"count": len(selected), "total_count": len(rows),
            "has_more": len(rows) > limit, "events": selected,
            "days": days, "timezone": timezone_name(),
            "warnings": data.get("warnings") or []}


def tool_profile(args):
    auth = require_token()
    user_id = int(auth["userid"])
    users = rest("core_user_get_users_by_field", auth["token"], field="id", values=[user_id])
    if not users:
        raise MoodleError("notfound", "LearningHub did not return the authenticated user's profile.")
    user = users[0]
    safe_fields = ("id", "username", "fullname", "firstname", "lastname", "email",
                   "department", "institution", "city", "country", "timezone",
                   "lang", "description", "profileimageurl", "profileimageurlsmall")
    profile = {key: user.get(key) for key in safe_fields if key in user}
    result = {"profile": profile, "timezone": timezone_name()}
    if args.get("include_private_files", True):
        private = rest("core_user_get_private_files_info", auth["token"])
        result["private_files"] = {key: private.get(key) for key in
                                   ("filecount", "filesize", "foldercount", "userquota", "usermaxuploadfilesize")
                                   if key in private}
    if args.get("include_preferences", False):
        prefs = rest("core_user_get_user_preferences", auth["token"], userid=user_id)
        result["preferences"] = [{"name": pref.get("name"), "value": pref.get("value")}
                                 for pref in (prefs.get("preferences") or [])]
    return result


def tool_badges(args):
    auth = require_token()
    page = max(int(args.get("page") or 0), 0)
    limit = min(max(int(args.get("limit") or 20), 1), 100)
    params = {"userid": int(auth["userid"]), "page": page, "perpage": limit,
              "onlypublic": bool(args.get("only_public", False))}
    if args.get("course_id") is not None:
        params["courseid"] = validate_course_id(args)
    if args.get("search"):
        params["search"] = str(args["search"])[:200]
    data = rest("core_badges_get_user_badges", auth["token"], **params)
    rows = []
    for badge in (data.get("badges") or []):
        rows.append({"badge_id": badge.get("id"), "name": badge.get("name"),
                     "description": strip_html(badge.get("description", ""), 2000) or None,
                     "issuer": badge.get("issuername"), "course_id": badge.get("courseid"),
                     "date_issued": fmt_ts(badge.get("dateissued")),
                     "date_issued_iso": iso_ts(badge.get("dateissued")),
                     "date_expires": fmt_ts(badge.get("dateexpire")),
                     "date_expires_iso": iso_ts(badge.get("dateexpire")),
                     "image_url": badge.get("badgeurl") or badge.get("imageurl"),
                     "unique_hash": badge.get("uniquehash")})
    total = data.get("totalcount")
    has_more = page * limit + len(rows) < total if isinstance(total, int) else len(rows) == limit
    return {"page": page, "limit": limit, "count": len(rows), "total_count": total,
            "has_more": has_more, "next_page": page + 1 if has_more else None,
            "badges": rows, "warnings": data.get("warnings") or [],
            "timezone": timezone_name()}


# ---------------------------------------------------------------- syllabus workflow tools
# Two new tools share one internal scan: an ausyllabus activity yields a vault URL
# (Andrews SSO/CAS, separate from the Moodle token), while a downloadable resource
# whose filename mentions "syllabus" is a real Moodle file reachable via the existing
# download path. Both paths are additive; no existing tool is changed.


def _syllabus_onclick_url(onclick):
    """Extract the vault.andrews.edu syllabus URL from an ausyllabus onclick string."""
    if not onclick:
        return None
    m = re.search(r"https?://vault\.andrews\.edu/vault/ws/syllabus/[^\s'\"]+", onclick)
    return m.group(0) if m else None


def _course_syllabus_scan(course_id):
    """Return downloadable syllabus files and ausyllabus activities for one course.

    A single core_course_get_contents call feeds both lookups; callers must already
    hold a valid token (the helper reads it from require_token()).
    """
    auth = require_token()
    sections = rest("core_course_get_contents", auth["token"], courseid=course_id)
    downloadable = []
    ausyllabus = []
    for section in sections:
        if not isinstance(section, dict):
            continue
        for mod in (section.get("modules") or []):
            modname = mod.get("modname")
            if modname == "ausyllabus":
                ausyllabus.append({
                    "module_id": int(mod.get("id") or 0),
                    "instance_id": mod.get("instance"),
                    "name": mod.get("name"),
                    "section": section.get("name"),
                    "url": mod.get("url"),
                    "vault_url": _syllabus_onclick_url(mod.get("onclick")),
                })
                continue
            for content in (mod.get("contents") or []):
                if content.get("type") != "file":
                    continue
                if "syllabus" in (content.get("filename") or "").lower():
                    downloadable.append({
                        "module_id": int(mod.get("id") or 0),
                        "type": modname,
                        "name": mod.get("name"),
                        "section": section.get("name"),
                        "filename": content.get("filename"),
                        "size_bytes": content.get("filesize"),
                        "mimetype": content.get("mimetype"),
                        "modified": fmt_ts(content.get("timemodified")),
                        "modified_iso": iso_ts(content.get("timemodified")),
                        "fileurl": content.get("fileurl"),
                    })
    return downloadable, ausyllabus


def tool_get_syllabus(args):
    """Return source-grounded metadata about a course's syllabus.

    Works for two kinds of syllabus sources inside a Moodle course:

    * Downloadable files — a resource/activity whose filename contains "syllabus"
      (for example a PDF or DOCX). These are real Moodle files reachable via the
      existing download tool; this tool returns their metadata and fileurl so the
      caller can download or preview them.

    * Ausyllabus activities — Andrews' custom syllabus activity. The rendered
      syllabus text lives on vault.andrews.edu, a separate Andrews SSO/CAS endpoint
      that the Moodle token does NOT authorize. This tool returns the vault URL
      extracted from the activity's onclick, plus a recovery note telling the caller
      to open it in the authenticated browser when rendered text is needed.

    Pass course_id from the courses tool. If both kinds exist the result reports
    both; if neither exists it says so and points at search_course as the next step.
    """
    auth = require_token()
    course_id = validate_course_id(args)
    downloadable, ausyllabus = _course_syllabus_scan(course_id)
    enrolled = enrolled_course_map(auth)
    course = enrolled.get(course_id, {})
    shortname = course.get("shortname")
    fullname = strip_html(course.get("fullname", ""))
    viewurl = course.get("viewurl")

    result = {
        "course_id": course_id,
        "course": fullname or f"course {course_id}",
        "shortname": shortname,
        "timezone": timezone_name(),
        "source_system": "Andrews LearningHub/Moodle",
        "source_function": "core_course_get_contents (syllabus file scan + ausyllabus onclick extraction)",
        "retrieved_at": utc_iso_now(),
    }

    if downloadable:
        result["downloadable_files"] = downloadable
        result["has_downloadable_syllabus"] = True
    else:
        result["has_downloadable_syllabus"] = False

    if ausyllabus:
        activities = []
        for a in ausyllabus:
            entry = dict(a)
            if a["vault_url"]:
                entry["recovery_note"] = (
                    "The rendered syllabus lives on vault.andrews.edu, a separate Andrews "
                    "SSO/CAS endpoint the Moodle token does not authorize. To read the rendered "
                    "text, open this URL in the authenticated browser; the MCP cannot fetch it "
                    "directly."
                )
            else:
                entry["recovery_note"] = (
                    "This ausyllabus activity did not expose a vault URL in its module "
                    "metadata. Open its LearningHub URL to view the syllabus, or use "
                    "search_course to look for a downloadable file."
                )
            activities.append(entry)
        result["ausyllabus_activities"] = activities
        result["has_ausyllabus_activity"] = True
    else:
        result["has_ausyllabus_activity"] = False

    if not (result["has_downloadable_syllabus"] or result["has_ausyllabus_activity"]):
        result["note"] = (
            f"No syllabus (downloadable file or ausyllabus activity) was found in course "
            f"{course_id}. It may be posted under a different name — try `search_course` with "
            f"query='syllabus' or open {viewurl} in LearningHub."
        )

    result["course_url"] = viewurl
    return result


def tool_download_syllabus(args):
    """Download a syllabus for a course: a downloadable Moodle file when one exists,
    or a recovery response when only an ausyllabus activity exists.

    Two input shapes:

    * file_url (any tool that already found a fileurl) — delegated to the existing download
      tool directly. This keeps the new tool on the happy path and delegates all of
      download's safety checks (host allowlist, destination safety, atomic write, etc.).

    * course_id only — the tool scans the course, picks the first downloadable syllabus
      file it finds, and downloads it with a filename derived from that file. If the
      course has only an ausyllabus activity, the tool raises a recovery-oriented
      MoodleError naming the vault URL(s) and the browser step needed to read the
      rendered syllabus.
    """
    auth = require_token()
    file_url = (args.get("file_url") or "").strip()
    if file_url:
        return tool_download(args)

    course_id = args.get("course_id")
    if not course_id:
        raise MoodleError("badargs",
                          "Either file_url or course_id is required. Pass file_url to download "
                          "a specific file; pass course_id to let the tool pick the syllabus file "
                          "automatically.")

    course_id = validate_course_id({"course_id": course_id})
    downloadable, ausyllabus = _course_syllabus_scan(course_id)

    if downloadable:
        chosen = downloadable[0]
        log(f"download_syllabus: auto-selecting {chosen['filename']!r} for course {course_id}")
        return tool_download({
            "file_url": chosen["fileurl"],
            "destination": args.get("destination"),
            "save_as": args.get("save_as") or chosen["filename"],
            "overwrite": args.get("overwrite"),
        })

    if ausyllabus:
        urls = [a["vault_url"] for a in ausyllabus if a["vault_url"]]
        vault_list = "\n".join(f"  - {u}" for u in urls[:5])
        more = f"\n  ... +{len(urls) - 5} more" if len(urls) > 5 else ""
        raise MoodleError(
            "ausyllabus_render_required",
            f"Course {course_id} has an ausyllabus activity but no downloadable syllabus file. "
            f"The rendered syllabus is on vault.andrews.edu — a separate Andrews SSO/CAS endpoint "
            f"the Moodle token does not authorize. This MCP cannot download it automatically. Open "
            f"one of these URLs in the authenticated browser to read the syllabus:\n"
            f"{vault_list}{more}\n\n"
            f"If you need a local copy, download it manually from LearningHub and then pass the "
            f"saved file's path to the appropriate reading tool.")

    raise MoodleError("notfound",
                      f"No syllabus (downloadable file or ausyllabus activity) was found for "
                      f"course {course_id}. Try `get_syllabus` for the full scan, or "
                      f"`search_course` with query='syllabus'.")


# ---------------------------------------------------------------- MCP wiring

TOOLS = [
    {"name": "connect",
     "description": "One-time interactive login to LearningHub (Andrews Moodle). "
                    "Opens the user's browser for the SAML/Duo sign-in and captures "
                    "a permanent API token. Only needed once, or if the token is revoked.",
     "inputSchema": {"type": "object", "properties": {
         "timeout_seconds": {"type": "integer",
                             "description": "How long to wait for the browser login (default 240)"}}}},
    {"name": "save_token",
     "description": "Manually store a LearningHub token if `connect`'s automatic capture "
                    "failed — accepts a raw 32-char wstoken, a moodlemobile://token=... URL, "
                    "a http://127.0.0.1:.../capture?...token=... URL, or the base64 blob.",
     "inputSchema": {"type": "object", "properties": {
         "token": {"type": "string"}}, "required": ["token"]}},
    {"name": "status",
     "description": "Check LearningHub connection status: whether a valid token is stored "
                    "and who is logged in.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "courses",
     "description": "List the user's LearningHub courses. Default uses preferences.json first, then course dates, "
                    "to show what the user is actually taking. Pinned courses survive heuristic filtering; ignored "
                    "resource/tutorial shells stay hidden unless include_ignored=true.",
     "inputSchema": {"type": "object", "properties": {
         "classification": {"type": "string",
                            "enum": ["inprogress", "future", "past", "all"],
                            "description": "Which courses to list (default inprogress)"},
         "relevant_only": {"type": "boolean",
                           "description": "Filter long-running tutorial/resource shells (default true for inprogress)"},
         "include_ignored": {"type": "boolean",
                             "description": "Include courses explicitly ignored in preferences.json (default false)"}}}},
    {"name": "upcoming",
     "description": "Upcoming deadlines and calendar action items (assignments due, quizzes "
                    "closing, etc.) across all LearningHub courses. THE go-to tool for "
                    "'what's due' questions.",
     "inputSchema": {"type": "object", "properties": {
         "days": {"type": "integer", "description": "Look-ahead window in days (default 14)"},
         "limit": {"type": "integer", "description": "Max events (default 30, max 50)"}}}},
    {"name": "course_contents",
     "description": "Outline and filter one course's sections, activities, resources, and downloadable files. "
                    "Use first to discover module ids and file URLs; use activity_details for a specific page/activity. "
                    "Use section/activity_types to keep large course results relevant; include_context adds teaching staff, own groups, and navigation availability without exposing the student roster.",
     "inputSchema": {"type": "object", "properties": {
         "course_id": {"type": "integer", "description": "Numeric id returned by courses"},
         "section": {"type": "string", "description": "Optional case-insensitive section-name substring"},
         "activity_types": {"type": "array", "items": {"type": "string"},
                            "description": "Optional types such as resource, page, assign, quiz, url, forum"},
         "detail": {"type": "string", "enum": ["concise", "full"],
                    "description": "concise (default) or full descriptions"},
         "include_context": {"type": "boolean",
                             "description": "Include teaching-staff contacts, the authenticated user's own groups, and course navigation availability; no student roster (default false)"}},
         "required": ["course_id"]}},
    {"name": "assignments",
     "description": "List assignments with chronologically sortable due dates and copied-shell warnings. "
                    "For 'what is actually due now?' prefer study_snapshot or upcoming; use this for a complete course list.",
     "inputSchema": {"type": "object", "properties": {
         "course_id": {"type": "integer"}}}},
    {"name": "assignment_status",
     "description": "Submission attempt, uploaded files, online text, edit/submit state, grading, grade, and instructor "
                    "feedback for one assignment. Use assign_id from assignments; do not guess ids.",
     "inputSchema": {"type": "object", "properties": {
         "assign_id": {"type": "integer"}}, "required": ["assign_id"]}},
    {"name": "grades",
     "description": "LearningHub/Moodle gradebook displays and per-item feedback—not official transcript grades, "
                    "Registrar statuses, or Degree Works decisions. With no course_id, defaults to relevant in-progress "
                    "courses and returns snapshot/provenance/finality metadata; classification=all includes academic "
                    "history but still hides stale/resource shells unless include_nonacademic=true. With course_id, "
                    "returns gradebook-item diagnostics. Never call a displayed zero/F final without official verification.",
     "inputSchema": {"type": "object", "properties": {
         "course_id": {"type": "integer", "minimum": 1,
                       "description": "Optional positive Moodle course id for per-item diagnostics"},
         "classification": {"type": "string", "enum": ["inprogress", "future", "past", "all"],
                            "description": "Moodle shell/date scope, not academic status (default inprogress)"},
         "include_categories": {"type": "boolean", "description": "Include grade-category subtotal rows (course_id mode; default false)"},
         "include_nonacademic": {"type": "boolean", "description": "Include stale/resource/ignored shells (overview mode; default false)"},
         "force_refresh": {"type": "boolean", "description": "Bypass the 5-minute overview snapshot cache for deliberate diagnostics"}}}},
    {"name": "activity_details",
     "description": "Get the richest read-only details for one course activity/page: full assignment instructions and "
                    "submission status, page text, external URL, resource files, quiz window/attempts/grade, or forum metadata. "
                    "Includes module visibility/group/completion metadata and forum capability metadata when available. "
                    "Use module_id from course_contents (its activity id), not an assignment id.",
     "inputSchema": {"type": "object", "properties": {
         "course_id": {"type": "integer"}, "module_id": {"type": "integer"}},
         "required": ["course_id", "module_id"]}},
    {"name": "search_course",
     "description": "Find relevant activities/files inside one course by searching activity names, descriptions, and filenames. "
                    "Use before requesting a huge course outline when looking for a syllabus, topic, reading, slide, or policy. "
                    "It does not search inside file contents; download and read the matched file for that.",
     "inputSchema": {"type": "object", "properties": {
         "course_id": {"type": "integer"}, "query": {"type": "string"},
         "limit": {"type": "integer", "description": "Maximum matches (default 20, max 50)"}},
         "required": ["course_id", "query"]}},
    {"name": "study_snapshot",
     "description": "Current-study dashboard: what the user is actually taking, published grades, actionable calendar "
                    "deadlines, submission states, quiz windows, unread notifications, optional changes since a timestamp, "
                    "and copied-shell warnings. THE go-to tool for 'what changed?', 'what should I work on?', or 'how am I doing?'.",
     "inputSchema": {"type": "object", "properties": {
         "days": {"type": "integer", "description": "Look-ahead window, 1-90 days (default 14)"},
         "course_id": {"type": "integer", "description": "Optional one-course focus"},
         "include_notifications": {"type": "boolean", "description": "Include read-only popup notifications (default true)"},
         "notification_limit": {"type": "integer", "description": "Newest notifications to return (default 10, max 50)"},
         "updates_since": {"type": ["string", "integer"],
                           "description": "Optional ISO timestamp or Unix epoch; include module-level changes since then"}}}},
    {"name": "download",
     "description": "Download a file URL returned by course_contents/activity_details. If the user asked to download/save "
                    "but did not name a location, ASK where they want it saved before calling this tool. Pass destination as "
                    "an absolute folder or full file path. If they do not care, omit destination for the LearningHub inbox "
                    "(~/.hermes/learninghub/files). Never overwrite unless the user explicitly approves it.",
     "inputSchema": {"type": "object", "properties": {
         "file_url": {"type": "string"},
         "destination": {"type": "string", "description": "Absolute destination folder or complete file path"},
         "save_as": {"type": "string", "description": "Optional filename override, mainly for inbox/folder destinations"},
         "overwrite": {"type": "boolean", "description": "Replace an existing file only after explicit user approval"}},
         "required": ["file_url"]}},
    {"name": "messages",
     "description": "Explicit, read-only access to the authenticated user's Moodle conversations. "
                    "Use mode=list to discover conversation ids and mode=thread to read one conversation. "
                    "It does not send, mark read, mute, favourite, block, or delete anything. Profile and roster fields are omitted.",
     "inputSchema": {"type": "object", "properties": {
         "mode": {"type": "string", "enum": ["list", "thread"],
                  "description": "list (default) or thread"},
         "conversation_id": {"type": "integer", "minimum": 1,
                             "description": "Required for mode=thread; returned by mode=list"},
         "offset": {"type": "integer", "minimum": 0,
                    "description": "Conversation or message row offset (default 0)"},
         "limit": {"type": "integer", "minimum": 1, "maximum": 50,
                   "description": "Rows to return (default 20, max 50)"},
         "body_offset": {"type": "integer", "minimum": 0,
                         "description": "Character offset within thread message bodies (default 0); follow next_body_offset for long messages"},
         "body_chars": {"type": "integer", "minimum": 500, "maximum": 12000,
                        "description": "Characters per message body (default 2000, max 12000)"}},
         "required": []}},
    {"name": "forums",
     "description": "List discussion forums in a course (including the Announcements forum) "
                    "with unread counts.",
     "inputSchema": {"type": "object", "properties": {
         "course_id": {"type": "integer"}}, "required": ["course_id"]}},
    {"name": "discussions",
     "description": "Read forum threads, every post/reply in a discussion, or one full-length post. Start with "
                    "mode=threads; use a returned discussion_id with mode=posts and follow next_page until "
                    "has_more=false. If a paged post reaches its text cap, call mode=post with its post_id. "
                    "Attachment fileurl values can be passed to download.",
     "inputSchema": {"type": "object", "properties": {
         "forum_id": {"type": "integer"},
         "discussion_id": {"type": "integer", "description": "Required for mode=posts; returned by thread mode"},
         "post_id": {"type": "integer", "description": "Required for mode=post; returned by posts mode"},
         "offset": {"type": "integer", "description": "Character offset for mode=post; follow next_offset to read an exceptionally long post completely"},
         "mode": {"type": "string", "enum": ["threads", "posts", "post"], "description": "threads (default), posts, or one full-length post"},
         "page": {"type": "integer", "description": "Zero-based page (default 0)"},
         "limit": {"type": "integer", "description": "Rows per page (default 10, max 50)"}},
         "required": ["forum_id"]}},
    {"name": "completion",
     "description": "Read the authenticated student's course-completion summary and activity-level completion states for one course. Does not mark anything complete.",
     "inputSchema": {"type": "object", "properties": {
         "course_id": {"type": "integer", "description": "Numeric id returned by courses"},
         "include_activities": {"type": "boolean", "description": "Include activity statuses (default true)"}},
         "required": ["course_id"]}},
    {"name": "calendar",
     "description": "Read calendar events across LearningHub or for one course, including full descriptions. Pass event_id for one detailed event; use upcoming for concise deadlines.",
     "inputSchema": {"type": "object", "properties": {
         "event_id": {"type": "integer", "description": "Retrieve one event by id"},
         "course_id": {"type": "integer", "description": "Optional course filter"},
         "days": {"type": "integer", "description": "Future window (default 30, max 366)"},
         "limit": {"type": "integer", "description": "Maximum events (default 50, max 200)"}},
         "required": []}},
    {"name": "profile",
     "description": "Read the authenticated account profile and private-file quota/counts. Set include_preferences=true only when raw Moodle preferences are needed.",
     "inputSchema": {"type": "object", "properties": {
         "include_private_files": {"type": "boolean", "description": "Include private-file counts and quota (default true)"},
         "include_preferences": {"type": "boolean", "description": "Include preference name/value pairs (default false)"}},
         "required": []}},
    {"name": "badges",
     "description": "List badges awarded to the authenticated student, optionally filtered by course or search text.",
     "inputSchema": {"type": "object", "properties": {
         "course_id": {"type": "integer", "description": "Optional course filter"},
         "search": {"type": "string", "description": "Optional badge-name search"},
         "only_public": {"type": "boolean", "description": "Only public badges (default false)"},
         "page": {"type": "integer", "description": "Zero-based page (default 0)"},
         "limit": {"type": "integer", "description": "Rows per page (default 20, max 100)"}},
         "required": []}},
    {"name": "get_syllabus",
     "description": "Return source-grounded metadata about a course's syllabus. Works for both "
                    "downloadable Moodle files (resources whose filename contains 'syllabus') and "
                    "Andrews' custom ausyllabus activities. For downloadable files it returns file "
                    "metadata and a fileurl you can pass to `download` or `download_syllabus`. For "
                    "ausyllabus activities it returns the vault.andrews.edu URL extracted from the "
                    "activity, plus a recovery note — the rendered syllabus lives on a separate Andrews "
                    "SSO/CAS endpoint the Moodle token does not authorize, so reading the rendered text "
                    "requires opening the URL in the authenticated browser.",
     "inputSchema": {"type": "object", "properties": {
         "course_id": {"type": "integer", "description": "Numeric id returned by courses"}}, 
         "required": ["course_id"]}},
    {"name": "download_syllabus",
     "description": "Download a syllabus for a course. If file_url is passed it delegates to the existing "
                    "`download` tool directly. If only course_id is passed it scans the course, picks the "
                    "first downloadable syllabus file it finds, and downloads it. If the course has only an "
                    "ausyllabus activity (no downloadable file) it raises a recovery-oriented error naming "
                    "the vault.andrews.edu URL(s) and the browser step needed to read the rendered syllabus.",
     "inputSchema": {"type": "object", "properties": {
         "course_id": {"type": "integer", "description": "Course id to scan for a syllabus file"},
         "file_url": {"type": "string", "description": "Specific fileurl to download (delegates to download)"},
         "destination": {"type": "string", "description": "Absolute destination folder or complete file path"},
         "save_as": {"type": "string", "description": "Optional filename override"},
         "overwrite": {"type": "boolean", "description": "Replace an existing file only after explicit user approval"}},
         "required": []}},
]

# Every advertised tool contract is closed: unknown model-generated arguments
# are rejected by capable clients instead of silently changing behavior.
for _tool in TOOLS:
    _tool["inputSchema"]["additionalProperties"] = False

HANDLERS = {
    "connect": tool_connect,
    "save_token": tool_save_token,
    "status": tool_status,
    "courses": tool_courses,
    "upcoming": tool_upcoming,
    "course_contents": tool_course_contents,
    "assignments": tool_assignments,
    "assignment_status": tool_assignment_status,
    "grades": tool_grades,
    "activity_details": tool_activity_details,
    "search_course": tool_search_course,
    "study_snapshot": tool_study_snapshot,
    "download": tool_download,
    "messages": tool_messages,
    "forums": tool_forums,
    "discussions": tool_discussions,
    "completion": tool_completion,
    "calendar": tool_calendar,
    "profile": tool_profile,
    "badges": tool_badges,
    "get_syllabus": tool_get_syllabus,
    "download_syllabus": tool_download_syllabus,
}


def _brief(value, limit=160):
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", str(value or "")).strip()
    return text if len(text) <= limit else text[:limit - 1] + "…"


def redact_sensitive(value):
    """Bound wire errors and redact stored credentials or obvious secret assignments."""
    text = str(value or "")
    auth = load_auth() or {}
    # `privatetoken` is the key finish_connect actually persists (Moodle's own
    # field name); `private_token` is kept for any older auth.json on disk.
    for secret in (auth.get("token"), auth.get("privatetoken"),
                   auth.get("private_token")):
        if secret:
            text = text.replace(str(secret), "[REDACTED]")
    text = re.sub(r"(?i)\b(token|wstoken|password|secret)(\s*[:=]\s*)[^\s,;]+",
                  r"\1\2[REDACTED]", text)
    return _brief(text, 1000)


def _json_type_matches(value, expected):
    if isinstance(expected, list):
        return any(_json_type_matches(value, option) for option in expected)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "string":
        return isinstance(value, str)
    if expected == "array":
        return isinstance(value, list)
    if expected == "object":
        return isinstance(value, dict)
    return True


def validate_tool_arguments(arguments, schema):
    """Validate the JSON-Schema subset used by this stdlib-only MCP."""
    properties = schema.get("properties", {})
    extra = sorted(set(arguments) - set(properties))
    if extra:
        shown = ", ".join(_brief(name, 80) for name in extra[:10])
        suffix = f" (+{len(extra) - 10} more)" if len(extra) > 10 else ""
        return "unsupported argument(s): " + shown + suffix
    missing = [name for name in schema.get("required", []) if name not in arguments]
    if missing:
        return "missing required argument(s): " + ", ".join(missing)
    for name, value in arguments.items():
        field = properties.get(name, {})
        expected = field.get("type")
        if expected and not _json_type_matches(value, expected):
            return f"{name} must be {expected}"
        if "enum" in field and value not in field["enum"]:
            return f"{name} must be one of: " + ", ".join(map(str, field["enum"]))
        if expected == "array" and isinstance(field.get("items"), dict):
            item_type = field["items"].get("type")
            if item_type and any(not _json_type_matches(item, item_type) for item in value):
                return f"every {name} item must be {item_type}"
        if expected in ("integer", "number"):
            if "minimum" in field and value < field["minimum"]:
                return f"{name} must be at least {field['minimum']}"
            if "maximum" in field and value > field["maximum"]:
                return f"{name} must be at most {field['maximum']}"
    return None


def select_protocol_version(requested):
    if isinstance(requested, str) and requested in SUPPORTED_PROTOCOL_VERSIONS:
        return requested
    return LATEST_PROTOCOL_VERSION


def handle(msg):
    """Return a JSON-RPC response dict, or None for a notification."""
    if not isinstance(msg, dict):
        return {"jsonrpc": "2.0", "id": None,
                "error": {"code": -32600, "message": "Invalid request"}}
    msg_id = msg.get("id")
    if msg.get("jsonrpc") != "2.0":
        return {"jsonrpc": "2.0", "id": msg_id,
                "error": {"code": -32600, "message": "Invalid request"}}
    if "id" not in msg:  # only an absent id denotes a notification
        return None
    if isinstance(msg_id, (dict, list, bool)):
        return {"jsonrpc": "2.0", "id": None,
                "error": {"code": -32600, "message": "Invalid request"}}
    method = msg.get("method")
    if not isinstance(method, str):
        return {"jsonrpc": "2.0", "id": msg_id,
                "error": {"code": -32600, "message": "Invalid request"}}

    def ok(result):
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    def err(code, message):
        return {"jsonrpc": "2.0", "id": msg_id,
                "error": {"code": code, "message": message}}

    if "params" not in msg:
        params = {}
    elif not isinstance(msg["params"], dict):
        return err(-32602, "params must be a JSON object")
    else:
        params = msg["params"]

    if method == "initialize":
        return ok({
            "protocolVersion": select_protocol_version(params.get("protocolVersion")),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "learninghub", "version": SERVER_VERSION},
        })
    if method == "ping":
        return ok({})
    if method == "tools/list":
        return ok({"tools": TOOLS})
    if method == "tools/call":
        name = params.get("name")
        if "arguments" not in params:
            arguments = {}
        elif not isinstance(params["arguments"], dict):
            return err(-32602, "arguments must be a JSON object")
        else:
            arguments = params["arguments"]
        handler = HANDLERS.get(name)
        if not handler:
            return err(-32602, "Unknown tool: " + _brief(name))
        schema = next(tool["inputSchema"] for tool in TOOLS
                      if tool["name"] == name)
        validation_error = validate_tool_arguments(arguments, schema)
        if validation_error:
            text = ("LearningHub error (badargs): " + validation_error +
                    ". Use only the arguments and types in tools/list.")
            return ok({"content": [{"type": "text", "text": _brief(text, 1200)}],
                       "isError": True})
        try:
            result = handler(arguments)
            text = serialize_tool_result(result)
            return ok({"content": [{"type": "text", "text": text}],
                       "isError": False})
        except MoodleError as e:
            return ok({"content": [{"type": "text",
                                    "text": ("LearningHub error (" + _brief(e.errorcode, 80) +
                                             "): " + redact_sensitive(e))}],
                       "isError": True})
        except urllib.error.URLError as e:
            return ok({"content": [{"type": "text",
                                    "text": ("Network error reaching LearningHub: " +
                                             redact_sensitive(e))}],
                       "isError": True})
        except Exception as e:
            log(f"unexpected tool failure in {name}: {type(e).__name__}")
            return ok({"content": [{"type": "text",
                                    "text": "Internal server error"}],
                       "isError": True})
    return err(-32601, f"Method not found: {method}")


def main():
    log(f"starting version={SERVER_VERSION} (python {sys.version.split()[0]}, "
        f"auth={'yes' if load_auth() else 'no'})")
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        if len(line) > MAX_MESSAGE_CHARS:
            resp = {"jsonrpc": "2.0", "id": None,
                    "error": {"code": -32600,
                              "message": "Request exceeds message-size limit"}}
        else:
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                resp = {"jsonrpc": "2.0", "id": None,
                        "error": {"code": -32700, "message": "Parse error"}}
            else:
                try:
                    resp = handle(msg)
                except Exception as e:  # never die on one bad request
                    log(f"dispatcher failure: {type(e).__name__}")
                    request_id = msg.get("id") if isinstance(msg, dict) else None
                    resp = {"jsonrpc": "2.0", "id": request_id,
                            "error": {"code": -32603,
                                      "message": "Internal server error"}}
        if resp is not None:
            sys.stdout.write(json.dumps(resp, separators=(",", ":")) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
