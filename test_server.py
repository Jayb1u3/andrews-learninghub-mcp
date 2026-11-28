#!/usr/bin/env python3
"""Unit tests for LearningHub MCP transformations and safety boundaries."""
import importlib.util
import contextlib
import io
import json
import pathlib
import socket
import tempfile
import time
import unittest
import urllib.error
from unittest import mock

SERVER_PATH = str(pathlib.Path(__file__).with_name("server.py"))
SPEC = importlib.util.spec_from_file_location("learninghub_server", SERVER_PATH)
server = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(server)


class LearningHubTests(unittest.TestCase):
    def setUp(self):
        self.auth_patch = mock.patch.object(
            server, "require_token", return_value={"token": "test", "userid": 7}
        )
        self.auth_patch.start()
        self.addCleanup(self.auth_patch.stop)

    def test_runtime_user_agent_tracks_server_version(self):
        self.assertEqual("Hermes-LearningHub-MCP/" + server.SERVER_VERSION, server.USER_AGENT)

    def test_save_auth_is_atomic_and_owner_only_before_replace(self):
        with tempfile.TemporaryDirectory(prefix="lh-auth-test-") as tmp:
            auth_file = pathlib.Path(tmp) / "auth.json"
            observed = {}
            real_replace = server.os.replace

            def inspect_then_replace(source, destination):
                source_path = pathlib.Path(source)
                observed["mode"] = source_path.stat().st_mode & 0o777
                observed["payload"] = json.loads(source_path.read_text())
                real_replace(source, destination)

            with mock.patch.object(server, "AUTH_FILE", auth_file), \
                    mock.patch.object(server.os, "replace", side_effect=inspect_then_replace):
                server.save_auth({"token": "synthetic-token", "userid": 7})

            self.assertEqual(0o600, observed["mode"])
            self.assertEqual("synthetic-token", observed["payload"]["token"])
            self.assertEqual(0o600, auth_file.stat().st_mode & 0o777)
            self.assertFalse(list(auth_file.parent.glob(".auth.json.*.tmp")))

    def test_save_auth_replace_failure_preserves_existing_credentials(self):
        with tempfile.TemporaryDirectory(prefix="lh-auth-test-") as tmp:
            auth_file = pathlib.Path(tmp) / "auth.json"
            original = {"token": "existing-token", "userid": 7}
            auth_file.write_text(json.dumps(original))
            auth_file.chmod(0o600)

            with mock.patch.object(server, "AUTH_FILE", auth_file), \
                    mock.patch.object(server.os, "replace", side_effect=RuntimeError("replace failed")), \
                    self.assertRaises(RuntimeError):
                server.save_auth({"token": "new-token", "userid": 8})

            self.assertEqual(original, json.loads(auth_file.read_text()))
            self.assertEqual(0o600, auth_file.stat().st_mode & 0o777)
            self.assertFalse(list(auth_file.parent.glob(".auth.json.*.tmp")))

    def test_redact_sensitive_covers_moodle_private_token_key(self):
        private = "synthetic-private-token-value"
        with mock.patch.object(server, "load_auth", return_value={
                "token": "synthetic-public-token-value", "privatetoken": private}):
            redacted = server.redact_sensitive(f"request failed for {private}")
        self.assertNotIn(private, redacted)
        self.assertIn("[REDACTED]", redacted)

    def test_callback_signature_comparison_is_constant_time(self):
        with mock.patch.object(server.hmac, "compare_digest", return_value=True) as compare:
            self.assertTrue(server.callback_signature_matches("actual", "expected"))
        compare.assert_called_once_with("actual", "expected")

    def test_tool_registry_is_complete_and_unique(self):
        names = [tool["name"] for tool in server.TOOLS]
        self.assertEqual(22, len(names))
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(set(names), set(server.HANDLERS))

    def test_courses_filters_old_long_running_resource_shells(self):
        now = int(time.time())
        payload = {"courses": [
            {"id": 1, "shortname": "TERM", "fullname": "Current term",
             "startdate": now - 7 * 86400, "enddate": now + 21 * 86400,
             "hasprogress": False},
            {"id": 2, "shortname": "LAB", "fullname": "Old tutorial lab",
             "startdate": now - 10 * 365 * 86400, "enddate": 0,
             "hasprogress": False},
        ]}
        with mock.patch.object(server, "rest", return_value=payload):
            relevant = server.tool_courses({})
            all_shells = server.tool_courses({"relevant_only": False})
        self.assertEqual([1], [c["id"] for c in relevant["courses"]])
        self.assertEqual([1, 2], [c["id"] for c in all_shells["courses"]])
        self.assertEqual("long_running_resource", all_shells["courses"][1]["relevance"])

    def test_assignments_sort_by_epoch_and_flag_copied_shell_dates(self):
        course_start = 2_000_000_000
        assignment_payload = {"courses": [{"id": 9, "fullname": "Course", "assignments": [
            {"id": 2, "cmid": 22, "name": "Later", "duedate": course_start + 100},
            {"id": 1, "cmid": 11, "name": "Copied", "duedate": course_start - 20 * 86400},
        ]}]}
        course_payload = [{"id": 9, "startdate": course_start, "enddate": course_start + 1000}]
        def fake_rest(name, token, **kwargs):
            if name == "mod_assign_get_assignments":
                return assignment_payload
            if name == "core_enrol_get_users_courses":
                return course_payload
            self.fail(name)
        with mock.patch.object(server, "rest", side_effect=fake_rest):
            result = server.tool_assignments({"course_id": 9})
        items = result["courses"][0]["assignments"]
        self.assertEqual([1, 2], [x["assign_id"] for x in items])
        self.assertTrue(items[0]["copied_shell_date_warning"])
        self.assertIn("stale", items[0]["warning"])

    def test_grade_items_hide_category_totals_by_default(self):
        payload = {"usergrades": [{"gradeitems": [
            {"itemname": "Essay", "itemtype": "mod", "itemmodule": "assign",
             "graderaw": 95, "gradeformatted": "95", "grademin": 0, "grademax": 100},
            {"itemname": "", "itemtype": "category", "graderaw": 95,
             "gradeformatted": "95", "grademin": 0, "grademax": 100},
            {"itemname": None, "itemtype": "course", "graderaw": 95,
             "gradeformatted": "95", "grademin": 0, "grademax": 100},
        ]}]}
        with mock.patch.object(server, "rest", return_value=payload):
            concise = server.tool_grades({"course_id": 9})
            full = server.tool_grades({"course_id": 9, "include_categories": True})
        self.assertEqual(["Essay", "Course total"], [x["item"] for x in concise["grade_items"]])
        self.assertEqual(3, len(full["grade_items"]))

    def test_grade_overview_is_explicitly_nonofficial_and_provenanced(self):
        overview = {"grades": [{"courseid": 9, "grade": "F (0.0 %)"}]}
        enrolled = {9: {"id": 9, "fullname": "Course", "shortname": "SU2026-DEMO-101-001",
                        "startdate": 1, "enddate": 2}}
        allowed = {"courses": [{"id": 9, "relevance": "term_course"}]}
        with mock.patch.object(server, "get_grade_overview_snapshot",
                               return_value={"data": overview, "snapshot_id": "g_abc",
                                             "retrieved_at": "2026-08-06T18:00:00Z",
                                             "cache_status": "miss", "cache_age_seconds": 0}), \
                mock.patch.object(server, "enrolled_course_map", return_value=enrolled), \
                mock.patch.object(server, "tool_courses", return_value=allowed):
            result = server.tool_grades({"classification": "all"})
        row = result["overview"][0]
        self.assertEqual("moodle_course_grade_display", row["grade_kind"])
        self.assertEqual("unknown_from_learninghub", row["finality"])
        self.assertFalse(row["official_record"])
        self.assertEqual("published_display", row["grade_presence"])
        self.assertEqual("past", row["shell_date_state"])
        self.assertEqual("g_abc", result["snapshot_id"])
        self.assertIn("not an official", result["authority_notice"].lower())
        self.assertIn("verify", row["warning"].lower())

    def test_dash_grade_means_no_published_display(self):
        overview = {"grades": [{"courseid": 9, "grade": "-"}]}
        enrolled = {9: {"id": 9, "fullname": "Course", "shortname": "SP2026-DEMO-201-001"}}
        with mock.patch.object(server, "get_grade_overview_snapshot",
                               return_value={"data": overview, "snapshot_id": "g_dash",
                                             "retrieved_at": "2026-08-06T18:00:00Z",
                                             "cache_status": "miss", "cache_age_seconds": 0}), \
                mock.patch.object(server, "enrolled_course_map", return_value=enrolled), \
                mock.patch.object(server, "tool_courses",
                                  return_value={"courses": [{"id": 9, "relevance": "term_course"}]}):
            row = server.tool_grades({})["overview"][0]
        self.assertEqual("no_published_display", row["grade_presence"])
        self.assertFalse(row["grade_available"])

    def test_grades_exclude_nonacademic_shells_by_default_and_restore_explicitly(self):
        overview = {"grades": [{"courseid": 1, "grade": "A"}, {"courseid": 2, "grade": "-"}]}
        enrolled = {
            1: {"id": 1, "fullname": "Term Course", "shortname": "FA2026-DEMO-301-001"},
            2: {"id": 2, "fullname": "Old Tutorial", "shortname": "LAB"},
        }
        snapshot = {"data": overview, "snapshot_id": "g_filter",
                    "retrieved_at": "2026-08-06T18:00:00Z",
                    "cache_status": "miss", "cache_age_seconds": 0}
        def fake_courses(args):
            if args.get("include_ignored"):
                return {"courses": [{"id": 1, "relevance": "term_course"},
                                    {"id": 2, "relevance": "ignored"}]}
            return {"courses": [{"id": 1, "relevance": "term_course"}]}
        with mock.patch.object(server, "get_grade_overview_snapshot", return_value=snapshot), \
                mock.patch.object(server, "enrolled_course_map", return_value=enrolled), \
                mock.patch.object(server, "tool_courses", side_effect=fake_courses):
            concise = server.tool_grades({"classification": "all"})
            complete = server.tool_grades({"classification": "all", "include_nonacademic": True})
        self.assertEqual([1], [x["course_id"] for x in concise["overview"]])
        self.assertEqual(1, concise["excluded"]["count"])
        self.assertEqual([1, 2], [x["course_id"] for x in complete["overview"]])

    def test_normalize_crosslisted_course_identity(self):
        identity = server.normalize_course_identity(
            "SP2026-DEMO-201-001 DEMO-202-003")
        self.assertEqual("SP2026", identity["term_code"])
        self.assertEqual(["DEMO 201", "DEMO 202"], identity["canonical_course_codes"])
        self.assertEqual(["DEMO 201-001", "DEMO 202-003"], identity["course_aliases"])

    def test_grade_overview_snapshot_is_stable_inside_ttl(self):
        server._GRADE_OVERVIEW_CACHE.update({"data": None, "snapshot_id": None,
                                             "retrieved_at": None, "fetched_ts": 0})
        payload = {"grades": [{"courseid": 9, "grade": "B"}]}
        with mock.patch.object(server, "rest", return_value=payload) as rest_call, \
                mock.patch.object(server.time, "time", return_value=1000):
            first = server.get_grade_overview_snapshot({"token": "test"})
            second = server.get_grade_overview_snapshot({"token": "test"})
        self.assertEqual(first["snapshot_id"], second["snapshot_id"])
        self.assertEqual("miss", first["cache_status"])
        self.assertEqual("hit", second["cache_status"])
        self.assertEqual(1, rest_call.call_count)

    def test_gradebook_diagnostics_distinguish_empty_from_populated(self):
        empty = [
            {"itemtype": "mod", "graderaw": None},
            {"itemtype": "course", "graderaw": 0},
        ]
        populated = [
            {"itemtype": "mod", "graderaw": 90},
            {"itemtype": "mod", "graderaw": None},
            {"itemtype": "course", "graderaw": 45},
        ]
        empty_diag = server.gradebook_diagnostics(empty)
        populated_diag = server.gradebook_diagnostics(populated)
        self.assertEqual("empty", empty_diag["gradebook_state"])
        self.assertTrue(empty_diag["zero_total_with_no_graded_items"])
        self.assertEqual("partial", populated_diag["gradebook_state"])
        self.assertFalse(populated_diag["zero_total_with_no_graded_items"])

    def test_download_rejects_destinations_outside_home_or_volumes(self):
        with self.assertRaises(server.MoodleError) as ctx:
            server.tool_download({
                "file_url": server.WWWROOT + "/webservice/pluginfile.php/1/file.pdf",
                "destination": "/tmp/file.pdf",
            })
        self.assertEqual("badargs", ctx.exception.errorcode)

    def test_download_rejects_lookalike_host(self):
        with self.assertRaises(server.MoodleError) as ctx:
            server.tool_download({
                "file_url": "https://learninghub.andrews.edu.evil.example/webservice/pluginfile.php/1/file.pdf"
            })
        self.assertEqual("badargs", ctx.exception.errorcode)

    def test_oversize_result_is_valid_bounded_json(self):
        result = {"sections": [{"name": f"section-{i}", "body": "x" * 2000}
                               for i in range(100)]}
        text = server.serialize_tool_result(result, max_chars=4000)
        parsed = json.loads(text)
        self.assertLessEqual(len(text), 4000)
        self.assertTrue(parsed["truncated"])
        self.assertGreater(parsed["original_chars"], 4000)
        self.assertIn("next_step", parsed)

    def test_preferences_override_course_date_heuristic(self):
        now = int(time.time())
        payload = {"courses": [
            {"id": 1, "shortname": "PIN", "fullname": "Pinned long course",
             "startdate": now - 10 * 365 * 86400, "enddate": 0, "hasprogress": False},
            {"id": 2, "shortname": "IGN", "fullname": "Ignored current course",
             "startdate": now - 86400, "enddate": now + 86400, "hasprogress": False},
        ]}
        preferences = {"pinned_course_ids": [1], "ignored_course_ids": [2],
                       "timezone": "America/New_York"}
        with mock.patch.object(server, "rest", return_value=payload), \
                mock.patch.object(server, "load_preferences", return_value=preferences):
            result = server.tool_courses({})
            complete = server.tool_courses({"include_ignored": True})
        self.assertEqual([1], [c["id"] for c in result["courses"]])
        self.assertEqual("pinned", result["courses"][0]["relevance"])
        self.assertEqual([1, 2], [c["id"] for c in complete["courses"]])

    def test_timestamps_use_configured_learninghub_timezone(self):
        with mock.patch.object(server, "load_preferences", return_value={"timezone": "America/New_York"}):
            self.assertEqual("2026-07-16T23:59:00-04:00", server.iso_ts(1784260740))
            self.assertEqual("America/New_York", server.timezone_name())

    def test_rest_retries_transient_network_failure(self):
        class Response:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self): return b'{"ok": true}'
        with mock.patch.object(server.urllib.request, "urlopen",
                               side_effect=[urllib.error.URLError("temporary"), Response()]) as opener, \
                mock.patch.object(server.time, "sleep"), \
                mock.patch.object(server.random, "uniform", return_value=0):
            result = server._rest_request("core_test", "secret")
        self.assertEqual({"ok": True}, result)
        self.assertEqual(2, opener.call_count)

    def test_rest_logs_moodle_error_as_error_not_success(self):
        class Response:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self):
                return b'{"exception":"moodle_exception","errorcode":"badvalue","message":"Nope"}'
        stderr = io.StringIO()
        with mock.patch.object(server.urllib.request, "urlopen", return_value=Response()), \
                contextlib.redirect_stderr(stderr), \
                self.assertRaises(server.MoodleError):
            server._rest_request("core_test", "secret")
        output = stderr.getvalue()
        self.assertIn("status=moodle_error code=badvalue", output)
        self.assertNotIn("status=ok", output)

    def test_download_streams_to_atomic_temp_file(self):
        class Response:
            headers = {"Content-Type": "application/pdf"}
            def __init__(self): self.parts = [b"%PDF-", b"content", b""]
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self, size=-1):
                self.last_size = size
                return self.parts.pop(0)
        response = Response()
        root = pathlib.Path.home() / ".hermes" / "learninghub" / "files"
        root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="lh-test-", dir=str(root)) as tmp, \
                mock.patch.object(server.urllib.request, "urlopen", return_value=response):
            dest = pathlib.Path(tmp) / "sample.pdf"
            result = server.tool_download({
                "file_url": server.WWWROOT + "/webservice/pluginfile.php/1/sample.pdf",
                "destination": str(dest),
            })
            self.assertEqual(b"%PDF-content", dest.read_bytes())
            self.assertEqual(12, result["size_bytes"])
            self.assertFalse(list(dest.parent.glob("*.part")))
            self.assertEqual(server.DOWNLOAD_CHUNK, response.last_size)

    def test_assignment_status_returns_submission_files_and_online_text(self):
        payload = {"lastattempt": {"submission": {
            "status": "submitted", "attemptnumber": 2, "timemodified": 123,
            "plugins": [
                {"type": "file", "name": "File submissions", "fileareas": [{"files": [
                    {"filename": "paper.docx", "fileurl": server.WWWROOT + "/webservice/pluginfile.php/1/paper.docx",
                     "filesize": 42, "mimetype": "application/docx"}]}]},
                {"type": "onlinetext", "name": "Online text", "editorfields": [
                    {"text": "<p>My answer</p>"}]},
            ]}}, "feedback": {}}
        with mock.patch.object(server, "rest", return_value=payload):
            result = server.tool_assignment_status({"assign_id": 5})
        self.assertEqual(2, result["attempt_number"])
        self.assertEqual("paper.docx", result["submission_content"][0]["files"][0]["filename"])
        self.assertEqual("My answer", result["submission_content"][1]["text"])

    def test_notification_and_update_helpers_return_bounded_relevant_fields(self):
        def fake_rest(name, token, **kwargs):
            if name == "message_popup_get_popup_notifications":
                return {"notifications": [{"id": 3, "subject": "Grade posted",
                    "smallmessage": "Your essay was graded", "fullmessagehtml": "<p>Long</p>",
                    "timecreated": 123, "read": False, "contexturl": "https://example"}], "unreadcount": 1}
            if name == "core_course_get_updates_since":
                return {"instances": [{"contextlevel": "module", "id": 99,
                    "updates": [{"name": "configuration", "timeupdated": 456}]}],
                    "warnings": [{"warningcode": "missingcallback", "message": "unsupported"}]}
            self.fail(name)
        auth = {"token": "test", "userid": 7}
        with mock.patch.object(server, "rest", side_effect=fake_rest):
            notifications = server.fetch_notifications(auth, limit=10)
            updates = server.fetch_course_updates(auth, 9, 100)
        self.assertEqual(1, notifications["unread_count"])
        self.assertEqual("Grade posted", notifications["notifications"][0]["subject"])
        self.assertEqual(99, updates["updates"][0]["module_id"])
        self.assertEqual("missingcallback", updates["warnings"][0]["code"])

    def test_study_snapshot_includes_notifications_and_incremental_updates(self):
        course = {"id": 9, "shortname": "TERM", "fullname": "Term course",
                  "starts_iso": "2026-07-01T00:00:00-04:00"}
        with mock.patch.object(server, "tool_courses", return_value={"courses": [course]}), \
                mock.patch.object(server, "tool_grades", return_value={"overview": []}), \
                mock.patch.object(server, "tool_upcoming", return_value={"events": []}), \
                mock.patch.object(server, "tool_assignments", return_value={"courses": []}), \
                mock.patch.object(server, "fetch_notifications",
                                  return_value={"unread_count": 1, "notifications": [{"id": 1}]}), \
                mock.patch.object(server, "fetch_course_updates",
                                  return_value={"course_id": 9, "updates": [{"module_id": 2}]}), \
                mock.patch.object(server, "rest", return_value={"quizzes": []}):
            result = server.tool_study_snapshot({"updates_since": 100,
                                                 "include_notifications": True})
        self.assertEqual(1, result["notifications"]["unread_count"])
        self.assertEqual(2, result["course_updates"][0]["updates"][0]["module_id"])

    def test_study_snapshot_course_fallback_flags_stale_quiz_dates(self):
        now = int(time.time())
        course_start = now + 30 * 86400
        raw = {"id": 9, "shortname": "TERM", "fullname": "Term course",
               "startdate": course_start, "enddate": course_start + 90 * 86400}
        quiz = {"coursemodule": 5, "name": "Copied quiz", "timeopen": 0,
                "timeclose": now + 86400, "intro": ""}
        with mock.patch.object(server, "tool_courses", return_value={"courses": []}), \
                mock.patch.object(server, "enrolled_course_map", return_value={9: raw}), \
                mock.patch.object(server, "tool_grades", return_value={"overview": []}), \
                mock.patch.object(server, "tool_upcoming", return_value={"events": []}), \
                mock.patch.object(server, "tool_assignments", return_value={"courses": []}), \
                mock.patch.object(server, "rest", return_value={"quizzes": [quiz]}):
            result = server.tool_study_snapshot({"course_id": 9,
                                                 "include_notifications": False})
        card = result["courses"][0]
        self.assertEqual("2026", card["course"]["starts_iso"][:4])
        self.assertEqual([], card["quiz_actions"])
        self.assertTrue(any(w.get("stale_quizzes")
                            for w in result["data_quality_warnings"]))

    def test_discussions_posts_mode_returns_full_paginated_posts(self):
        payload = {"posts": [{"id": 10, "subject": "Announcement", "message": "<p>Full text</p>",
                    "author": {"fullname": "Professor"}, "timecreated": 123,
                    "unread": True, "attachments": [{"filename": "a.pdf", "fileurl": "https://file"}],
                    "urls": {"view": "https://view"}}], "forumid": 2, "courseid": 3}
        with mock.patch.object(server, "rest", return_value=payload) as rest_call:
            result = server.tool_discussions({"forum_id": 2, "discussion_id": 7,
                                              "mode": "posts", "page": 0, "limit": 10})
        self.assertEqual("Full text", result["posts"][0]["message"])
        self.assertEqual("a.pdf", result["posts"][0]["attachments"][0]["filename"])
        self.assertEqual("mod_forum_get_discussion_posts", rest_call.call_args.args[0])

    def test_preferences_path_like_timezone_falls_back_to_default(self):
        # ZoneInfo raises ValueError (not ZoneInfoNotFoundError) for path-like
        # keys such as "../etc/localtime"; a poisoned preferences.json must not
        # crash every tool call.
        with tempfile.TemporaryDirectory() as tmp:
            pref = pathlib.Path(tmp) / "preferences.json"
            pref.write_text(json.dumps({"timezone": "../etc/localtime"}))
            with mock.patch.object(server, "PREFERENCES_FILE", pref):
                prefs = server.load_preferences()
        self.assertEqual("America/New_York", prefs["timezone"])

    def test_preferences_cached_until_file_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            pref = pathlib.Path(tmp) / "preferences.json"
            pref.write_text(json.dumps({"timezone": "America/Chicago"}))
            with mock.patch.object(server, "PREFERENCES_FILE", pref):
                self.assertEqual("America/Chicago",
                                 server.load_preferences()["timezone"])
                # Unchanged file: served from cache, no re-parse.
                with mock.patch.object(server.json, "loads",
                                       side_effect=AssertionError("re-parsed")):
                    self.assertEqual("America/Chicago",
                                     server.load_preferences()["timezone"])
                # Changed file: cache invalidated by mtime/size signature.
                pref.write_text(json.dumps({"timezone": "America/Denver"}))
                self.assertEqual("America/Denver",
                                 server.load_preferences()["timezone"])

    def test_rest_retries_read_timeout_on_python39(self):
        # On Python 3.9 socket.timeout is NOT TimeoutError; a mid-read timeout
        # must still be retried.
        class Bad:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self): raise socket.timeout("read timed out")
        class Good:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self): return b'{"ok": true}'
        with mock.patch.object(server.urllib.request, "urlopen",
                               side_effect=[Bad(), Good()]) as opener, \
                mock.patch.object(server.time, "sleep"), \
                mock.patch.object(server.random, "uniform", return_value=0):
            result = server._rest_request("core_test", "secret")
        self.assertEqual({"ok": True}, result)
        self.assertEqual(2, opener.call_count)

    def test_rest_html_response_is_clean_moodle_error(self):
        class Response:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self): return b"<html>Site under maintenance</html>"
        with mock.patch.object(server.urllib.request, "urlopen",
                               return_value=Response()):
            with self.assertRaises(server.MoodleError) as ctx:
                server._rest_request("core_test", "secret")
        self.assertEqual("invalidresponse", ctx.exception.errorcode)

    def test_search_course_tolerates_null_module_fields(self):
        sections = [{"name": "Week 1", "modules": [
            {"id": 5, "modname": "resource", "name": "Syllabus",
             "contents": None, "description": None},
            {"id": 6, "modname": "label", "name": None,
             "description": "<p>syllabus policies</p>",
             "contents": [{"type": "file", "filename": None}]},
        ]}]
        with mock.patch.object(server, "rest", return_value=sections):
            result = server.tool_search_course({"course_id": 9, "query": "syllabus"})
        self.assertEqual(2, result["count"])

    def test_activity_details_tolerates_null_dates_and_contents(self):
        sections = [{"name": "Week 1", "modules": [
            {"id": 7, "modname": "label", "name": "Note",
             "dates": None, "contents": None}]}]
        with mock.patch.object(server, "rest", return_value=sections):
            result = server.tool_activity_details({"course_id": 9, "module_id": 7})
        self.assertEqual([], result["dates"])
        self.assertEqual([], result["files"])
        self.assertIn("limitation", result)

    def test_study_snapshot_rejects_non_integer_course_id(self):
        with self.assertRaises(server.MoodleError) as ctx:
            server.tool_study_snapshot({"course_id": "not-an-id"})
        self.assertEqual("badargs", ctx.exception.errorcode)

    def test_upcoming_tolerates_null_timesort(self):
        payload = {"events": [{"name": "No date", "timesort": None}]}
        with mock.patch.object(server, "rest", return_value=payload):
            result = server.tool_upcoming({})
        self.assertFalse(result["events"][0]["overdue"])

    def test_all_tool_schemas_are_strict(self):
        for tool in server.TOOLS:
            self.assertIs(False, tool["inputSchema"].get("additionalProperties"),
                          tool["name"])

    def test_protocol_version_negotiation_does_not_echo_unsupported_version(self):
        response = server.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                  "params": {"protocolVersion": "1900-01-01"}})
        self.assertEqual(server.LATEST_PROTOCOL_VERSION,
                         response["result"]["protocolVersion"])

    def test_non_object_params_and_arguments_are_rejected_cleanly(self):
        params_response = server.handle({"jsonrpc": "2.0", "id": 1,
                                         "method": "tools/list", "params": []})
        self.assertEqual(-32602, params_response["error"]["code"])
        args_response = server.handle({"jsonrpc": "2.0", "id": 2,
                                       "method": "tools/call",
                                       "params": {"name": "status", "arguments": []}})
        self.assertEqual(-32602, args_response["error"]["code"])
        null_params = server.handle({"jsonrpc": "2.0", "id": 3,
                                     "method": "tools/list", "params": None})
        self.assertEqual(-32602, null_params["error"]["code"])
        null_args = server.handle({"jsonrpc": "2.0", "id": 4,
                                   "method": "tools/call",
                                   "params": {"name": "status", "arguments": None}})
        self.assertEqual(-32602, null_args["error"]["code"])

    def test_invalid_request_shape_is_rejected(self):
        response = server.handle(["not", "an", "object"])
        self.assertEqual(-32600, response["error"]["code"])

    def test_unexpected_tool_error_is_redacted(self):
        with mock.patch.dict(server.HANDLERS, {"status": mock.Mock(
                side_effect=RuntimeError("secret internal detail"))}):
            response = server.handle({"jsonrpc": "2.0", "id": 3,
                                      "method": "tools/call",
                                      "params": {"name": "status", "arguments": {}}})
        text = response["result"]["content"][0]["text"]
        self.assertNotIn("secret internal detail", text)
        self.assertEqual("Internal server error", text)

    def test_grade_cache_is_scoped_to_auth_identity(self):
        server._GRADE_OVERVIEW_CACHE.update({"data": None, "snapshot_id": None,
                                             "retrieved_at": None, "fetched_ts": 0,
                                             "fetched_monotonic": 0, "auth_key": None})
        def fake_rest(_function, token):
            return {"grades": [{"courseid": 9, "grade": token}]}
        with mock.patch.object(server, "rest", side_effect=fake_rest) as rest_call, \
                mock.patch.object(server.time, "monotonic", side_effect=[1000, 1001]):
            first = server.get_grade_overview_snapshot({"token": "token-a", "userid": 1})
            second = server.get_grade_overview_snapshot({"token": "token-b", "userid": 2})
        self.assertEqual("token-a", first["data"]["grades"][0]["grade"])
        self.assertEqual("token-b", second["data"]["grades"][0]["grade"])
        self.assertEqual(2, rest_call.call_count)

    def test_grade_cache_clock_rollback_forces_refresh(self):
        server._GRADE_OVERVIEW_CACHE.update({"data": None, "snapshot_id": None,
                                             "retrieved_at": None, "fetched_ts": 0,
                                             "fetched_monotonic": 0, "auth_key": None})
        with mock.patch.object(server, "rest", return_value={"grades": []}) as rest_call, \
                mock.patch.object(server.time, "monotonic", side_effect=[1000, 900]):
            server.get_grade_overview_snapshot({"token": "token-a", "userid": 1})
            second = server.get_grade_overview_snapshot({"token": "token-a", "userid": 1})
        self.assertEqual("miss", second["cache_status"])
        self.assertEqual(2, rest_call.call_count)

    def test_crosslist_parser_accepts_real_space_comma_format(self):
        identity = server.normalize_course_identity(
            "SP2026 DEMO 201 001, DEMO 202 003")
        self.assertEqual(["DEMO 201", "DEMO 202"], identity["canonical_course_codes"])
        self.assertEqual(["001", "003"], identity["sections"])

    def test_common_unicode_dashes_are_no_published_display(self):
        for display in (None, "", "-", "–", "—", "−"):
            self.assertEqual("no_published_display", server.grade_presence(display))

    def test_wire_schema_rejects_wrong_union_type_before_handler(self):
        handler = mock.Mock(return_value={"ok": True})
        with mock.patch.dict(server.HANDLERS, {"study_snapshot": handler}):
            response = server.handle({"jsonrpc": "2.0", "id": 1,
                                      "method": "tools/call",
                                      "params": {"name": "study_snapshot",
                                                 "arguments": {"updates_since": {"bad": True}}}})
        self.assertTrue(response["result"]["isError"])
        handler.assert_not_called()

    def test_wire_schema_rejects_wrong_scalar_type_before_handler(self):
        fake = mock.Mock(return_value={"ok": True})
        with mock.patch.dict(server.HANDLERS, {"grades": fake}):
            response = server.handle({"jsonrpc": "2.0", "id": 4,
                                      "method": "tools/call",
                                      "params": {"name": "grades", "arguments": {
                                          "include_nonacademic": "false"}}})
        self.assertTrue(response["result"]["isError"])
        fake.assert_not_called()

    def test_grades_rejects_nonpositive_course_id(self):
        with mock.patch.object(server, "require_token",
                               return_value={"token": "test", "userid": 1}):
            with self.assertRaises(server.MoodleError) as ctx:
                server.tool_grades({"course_id": 0})
        self.assertEqual("badargs", ctx.exception.errorcode)

    def test_grade_snapshot_rejects_wrong_upstream_shape(self):
        server._GRADE_OVERVIEW_CACHE.update({"data": None, "snapshot_id": None,
                                             "retrieved_at": None, "fetched_ts": 0,
                                             "fetched_monotonic": 0, "auth_key": None})
        with mock.patch.object(server, "rest", return_value=[]):
            with self.assertRaises(server.MoodleError) as ctx:
                server.get_grade_overview_snapshot({"token": "test", "userid": 1})
        self.assertEqual("invalidresponse", ctx.exception.errorcode)

    def test_grades_defensively_rejects_malformed_cached_row(self):
        snapshot = {"data": {"grades": [None]}, "snapshot_id": "x",
                    "retrieved_at": "x", "cache_status": "hit",
                    "cache_age_seconds": 1}
        with mock.patch.object(server, "get_grade_overview_snapshot", return_value=snapshot), \
                mock.patch.object(server, "enrolled_course_map", return_value={}), \
                mock.patch.object(server, "tool_courses", return_value={"courses": []}), \
                self.assertRaises(server.MoodleError) as ctx:
            server.tool_grades({})
        self.assertEqual("invalidresponse", ctx.exception.errorcode)

    def test_grade_detail_rejects_malformed_item(self):
        payload = {"usergrades": [{"gradeitems": [None]}]}
        with mock.patch.object(server, "rest", return_value=payload):
            with self.assertRaises(server.MoodleError) as ctx:
                server.tool_grades({"course_id": 9})
        self.assertEqual("invalidresponse", ctx.exception.errorcode)

    def test_jsonrpc_version_and_null_id_are_handled(self):
        invalid = server.handle({"jsonrpc": "1.0", "id": 1, "method": "ping"})
        self.assertEqual(-32600, invalid["error"]["code"])
        null_id = server.handle({"jsonrpc": "2.0", "id": None, "method": "ping"})
        self.assertEqual({}, null_id["result"])
        self.assertIsNone(null_id["id"])

    def test_expected_error_redacts_stored_token(self):
        token = "synthetic-token-7f3a"
        with mock.patch.object(server, "load_auth", return_value={"token": token}), \
                mock.patch.dict(server.HANDLERS, {"status": mock.Mock(
                    side_effect=server.MoodleError("upstream", "reflected " + token))}):
            response = server.handle({"jsonrpc": "2.0", "id": 5,
                                      "method": "tools/call",
                                      "params": {"name": "status", "arguments": {}}})
        self.assertNotIn(token, json.dumps(response))

    def test_protocol_error_echoes_are_bounded(self):
        huge = "x" * 100000
        unknown = server.handle({"jsonrpc": "2.0", "id": 6,
                                 "method": "tools/call",
                                 "params": {"name": huge, "arguments": {}}})
        extra = server.handle({"jsonrpc": "2.0", "id": 7,
                               "method": "tools/call",
                               "params": {"name": "status", "arguments": {huge: 1}}})
        self.assertLessEqual(len(json.dumps(unknown)), server.MAX_TEXT)
        self.assertLessEqual(len(json.dumps(extra)), server.MAX_TEXT)

    def test_zero_display_detection_does_not_match_nonzero_percentages(self):
        self.assertTrue(server.is_zero_grade_display("F (0.0 %)"))
        for display in ("A (100.0 %)", "A (90.0 %)", "B (80.0 %)"):
            self.assertFalse(server.is_zero_grade_display(display), display)

    def test_bad_arguments_teach_recovery(self):
        with self.assertRaises(server.MoodleError) as ctx:
            server.validate_course_id({"course_id": "not-an-id"})
        self.assertIn("call `courses` first", str(ctx.exception))



# ----------------------------------------------------------------------
# v1.6 contextual-reads suite (syllabus workflow, service capability,
# warning normalization) — merged in alongside the v1.3 safety suite.
# ----------------------------------------------------------------------
def rest_payload_builder():
    """Return a payload that looks like a real core_course_get_contents response
    with one downloadable syllabus file and one ausyllabus activity."""
    return [
        {
            "name": "Week 1-3",
            "summary": "",
            "modules": [
                {
                    "id": 11,
                    "instance": 101,
                    "name": "Course Syllabus (PDF)",
                    "modname": "resource",
                    "url": server.WWWROOT + "/mod/resource/view.php?id=11",
                    "description": "",
                    "contents": [
                        {
                            "type": "file",
                            "filename": "OTST607-Syllabus-Fall2026.pdf",
                            "filesize": 12345,
                            "mimetype": "application/pdf",
                            "timemodified": 1761000000,
                            "fileurl": server.WWWROOT
                            + "/webservice/pluginfile.php/92806/resource/11/OTST607-Syllabus-Fall2026.pdf",
                        }
                    ],
                    "dates": [],
                },
                {
                    "id": 22,
                    "instance": 202,
                    "name": "Course Syllabus",
                    "modname": "ausyllabus",
                    "url": server.WWWROOT + "/mod/ausyllabus/view.php?id=22",
                    "description": "",
                    "contents": [],
                    "dates": [],
                    "onclick": (
                        "this.href = 'https://vault.andrews.edu/vault/ws/syllabus/"
                        "202641/OTST/607/001'; this.target = '_BLANK'; return true;"
                    ),
                },
            ],
        }
    ]


def rest_no_syllabus_payload():
    return [
        {
            "name": "Week 1-3",
            "summary": "",
            "modules": [
                {
                    "id": 11,
                    "instance": 101,
                    "name": "Readings",
                    "modname": "resource",
                    "url": server.WWWROOT + "/mod/resource/view.php?id=11",
                    "description": "",
                    "contents": [
                        {
                            "type": "file",
                            "filename": "week1-readings.pdf",
                            "filesize": 12345,
                            "mimetype": "application/pdf",
                            "timemodified": 1761000000,
                            "fileurl": server.WWWROOT
                            + "/webservice/pluginfile.php/92806/resource/11/week1-readings.pdf",
                        }
                    ],
                    "dates": [],
                }
            ],
        }
    ]


def rest_ausyllabus_no_vault_payload():
    return [
        {
            "name": "Week 1-3",
            "summary": "",
            "modules": [
                {
                    "id": 22,
                    "instance": 202,
                    "name": "Course Syllabus",
                    "modname": "ausyllabus",
                    "url": server.WWWROOT + "/mod/ausyllabus/view.php?id=22",
                    "description": "",
                    "contents": [],
                    "dates": [],
                    "onclick": "return true;",
                }
            ],
        }
    ]


def rest_downloadable_only_payload():
    """A course with a syllabus file but NO ausyllabus activity."""
    return [
        {
            "name": "Week 1-3",
            "summary": "",
            "modules": [
                {
                    "id": 11,
                    "instance": 101,
                    "name": "Course Syllabus (PDF)",
                    "modname": "resource",
                    "url": server.WWWROOT + "/mod/resource/view.php?id=11",
                    "description": "",
                    "contents": [
                        {
                            "type": "file",
                            "filename": "OTST607-Syllabus-Fall2026.pdf",
                            "filesize": 12345,
                            "mimetype": "application/pdf",
                            "timemodified": 1761000000,
                            "fileurl": server.WWWROOT
                            + "/webservice/pluginfile.php/92806/resource/11/OTST607-Syllabus-Fall2026.pdf",
                        }
                    ],
                    "dates": [],
                },
            ],
        }
    ]


class SyllabusWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.auth_patch = mock.patch.object(
            server, "require_token", return_value={"token": "test", "userid": 7}
        )
        self.auth_patch.start()
        self.addCleanup(self.auth_patch.stop)

    def _patch_rest(self, side_effect=None, return_value=None):
        if side_effect is None and return_value is not None:
            p = mock.patch.object(server, "rest", return_value=return_value)
        else:
            p = mock.patch.object(server, "rest", side_effect=side_effect)
        self.addCleanup(p.stop)
        return p.start()

    def _patch_enrolled_course(self, course_map):
        """Patch enrolled_course_map to return a specific course dict.

        course_map keys must be INTEGERS because enrolled_course_map()
        converts Moodle course ids to int before building its return dict.
        """
        int_map = {int(k) if isinstance(k, str) else k: v for k, v in course_map.items()}
        p = mock.patch.object(server, "enrolled_course_map", return_value=int_map)
        self.addCleanup(p.stop)
        return p.start()

    def test_get_syllabus_handles_downloadable_and_ausyllabus(self):
        rest = self._patch_rest(return_value=rest_payload_builder())
        self._patch_enrolled_course({"92806": {"id": 92806, "fullname": "OTST 607", "shortname": "OTST607", "viewurl": "https://learninghub.andrews.edu/course/view.php?id=92806"}})
        result = server.tool_get_syllabus({"course_id": 92806})
        self.assertEqual(92806, result["course_id"])
        self.assertTrue(result["has_downloadable_syllabus"])
        self.assertTrue(result["has_ausyllabus_activity"])
        self.assertEqual(1, len(result["downloadable_files"]))
        f = result["downloadable_files"][0]
        self.assertTrue("syllabus" in f["filename"].lower())
        self.assertIn("fileurl", f)
        self.assertEqual(1, len(result["ausyllabus_activities"]))
        a = result["ausyllabus_activities"][0]
        self.assertEqual(22, a["module_id"])
        self.assertIn("vault.andrews.edu", a["vault_url"])
        self.assertIn("SSO/CAS", a["recovery_note"])
        # The result should NOT leak the Moodle token itself.
        raw = json.dumps(result)
        self.assertNotIn("test", raw)

    def test_get_syllabus_only_downloadable_file(self):
        rest = self._patch_rest(return_value=rest_downloadable_only_payload())
        self._patch_enrolled_course({"92806": {"id": 92806, "fullname": "OTST 607", "shortname": "OTST607", "viewurl": "https://learninghub.andrews.edu/course/view.php?id=92806"}})
        result = server.tool_get_syllabus({"course_id": 92806})
        self.assertTrue(result["has_downloadable_syllabus"])
        self.assertFalse(result["has_ausyllabus_activity"])

    def test_get_syllabus_only_ausyllabus(self):
        rest = self._patch_rest(return_value=rest_ausyllabus_no_vault_payload())
        self._patch_enrolled_course({"92806": {"id": 92806, "fullname": "OTST 607", "shortname": "OTST607", "viewurl": "https://learninghub.andrews.edu/course/view.php?id=92806"}})
        result = server.tool_get_syllabus({"course_id": 92806})
        self.assertTrue(result["has_ausyllabus_activity"])
        self.assertFalse(result["has_downloadable_syllabus"])

    def test_get_syllabus_no_syllabus_at_all(self):
        rest = self._patch_rest(return_value=rest_no_syllabus_payload())
        self._patch_enrolled_course({"92806": {"id": 92806, "fullname": "OTST 607", "shortname": "OTST607", "viewurl": "https://learninghub.andrews.edu/course/view.php?id=92806"}})
        result = server.tool_get_syllabus({"course_id": 92806})
        self.assertFalse(result["has_downloadable_syllabus"])
        self.assertFalse(result["has_ausyllabus_activity"])
        self.assertIn("No syllabus", result["note"])

    def test_get_syllabus_invalid_course_id_teaches_recovery(self):
        with self.assertRaises(server.MoodleError) as ctx:
            server.tool_get_syllabus({"course_id": "not-an-id"})
        self.assertEqual("badargs", ctx.exception.errorcode)
        self.assertIn("call `courses` first", str(ctx.exception))

    def test_get_syllabus_missing_course_id(self):
        with self.assertRaises(server.MoodleError) as ctx:
            server.tool_get_syllabus({})
        self.assertEqual("badargs", ctx.exception.errorcode)

    def test_get_syllabus_ausyllabus_vault_url_extraction(self):
        # An onclick with a vault URL should be extracted; one without should yield None.
        self.assertIsNone(server._syllabus_onclick_url(None))
        self.assertIsNone(server._syllabus_onclick_url(""))
        self.assertIsNone(server._syllabus_onclick_url("return true;"))
        url = server._syllabus_onclick_url(
            "this.href = 'https://vault.andrews.edu/vault/ws/syllabus/202641/OTST/607/001';"
        )
        self.assertTrue(url.startswith("https://vault.andrews.edu/vault/ws/syllabus/"))

    def test_get_syllabus_source_fields_present(self):
        rest = self._patch_rest(return_value=rest_payload_builder())
        self._patch_enrolled_course({"92806": {"id": 92806, "fullname": "OTST 607", "shortname": "OTST607", "viewurl": "https://learninghub.andrews.edu/course/view.php?id=92806"}})
        result = server.tool_get_syllabus({"course_id": 92806})
        self.assertEqual("Andrews LearningHub/Moodle", result["source_system"])
        self.assertIn("core_course_get_contents", result["source_function"])
        self.assertIsNotNone(result["retrieved_at"])

    def test_download_syllabus_with_file_url_delegates_to_download(self):
        rest = self._patch_rest(return_value=rest_payload_builder())
        download_called = {"value": False}

        def fake_download(args):
            download_called["value"] = True
            return {"saved_to": "/tmp/x.pdf"}

        with mock.patch.object(server, "tool_download", side_effect=fake_download):
            result = server.tool_download_syllabus({
                "file_url": server.WWWROOT
                + "/webservice/pluginfile.php/92806/resource/11/OTST607-Syllabus-Fall2026.pdf"
            })
        self.assertTrue(download_called["value"])
        self.assertEqual("/tmp/x.pdf", result["saved_to"])

    def test_download_syllabus_with_course_id_downloads_file(self):
        rest = self._patch_rest(return_value=rest_payload_builder())
        self._patch_enrolled_course({"92806": {"id": 92806, "fullname": "OTST 607", "shortname": "OTST607", "viewurl": "https://learninghub.andrews.edu/course/view.php?id=92806"}})
        download_called = {"args": None}

        def fake_download(args):
            download_called["args"] = dict(args)
            return {"saved_to": "/tmp/x.pdf"}

        with mock.patch.object(server, "tool_download", side_effect=fake_download):
            result = server.tool_download_syllabus({"course_id": 92806})
        self.assertIsNotNone(download_called["args"])
        self.assertIn("file_url", download_called["args"])
        self.assertTrue(
            download_called["args"]["file_url"].endswith("/OTST607-Syllabus-Fall2026.pdf")
        )
        self.assertEqual("/tmp/x.pdf", result["saved_to"])

    def test_download_syllabus_course_id_only_ausyllabus_recovery_error(self):
        # Use a payload with an ausyllabus activity that HAS a vault URL
        payload = [
            {
                "name": "Week 1-3",
                "summary": "",
                "modules": [
                    {
                        "id": 22,
                        "instance": 202,
                        "name": "Course Syllabus",
                        "modname": "ausyllabus",
                        "url": server.WWWROOT + "/mod/ausyllabus/view.php?id=22",
                        "description": "",
                        "contents": [],
                        "dates": [],
                        "onclick": (
                            "this.href = 'https://vault.andrews.edu/vault/ws/syllabus/"
                            "202641/OTST/607/001'; this.target = '_BLANK'; return true;"
                        ),
                    },
                ],
            }
        ]
        rest = self._patch_rest(return_value=payload)
        self._patch_enrolled_course({"92806": {"id": 92806, "fullname": "OTST 607", "shortname": "OTST607", "viewurl": "https://learninghub.andrews.edu/course/view.php?id=92806"}})
        with self.assertRaises(server.MoodleError) as ctx:
            server.tool_download_syllabus({"course_id": 92806})
        self.assertEqual("ausyllabus_render_required", ctx.exception.errorcode)
        self.assertIn("vault.andrews.edu", str(ctx.exception))
        self.assertNotIn("test", str(ctx.exception))

    def test_download_syllabus_course_id_only_no_syllabus_error(self):
        rest = self._patch_rest(return_value=rest_no_syllabus_payload())
        self._patch_enrolled_course({"92806": {"id": 92806, "fullname": "OTST 607", "shortname": "OTST607", "viewurl": "https://learninghub.andrews.edu/course/view.php?id=92806"}})
        with self.assertRaises(server.MoodleError) as ctx:
            server.tool_download_syllabus({"course_id": 92806})
        self.assertEqual("notfound", ctx.exception.errorcode)

    def test_download_syllabus_missing_both_inputs(self):
        with self.assertRaises(server.MoodleError) as ctx:
            server.tool_download_syllabus({})
        self.assertEqual("badargs", ctx.exception.errorcode)
        self.assertIn("file_url or course_id is required", str(ctx.exception))

    def test_download_syllabus_invalid_course_id(self):
        with self.assertRaises(server.MoodleError) as ctx:
            server.tool_download_syllabus({"course_id": "bad"})
        self.assertEqual("badargs", ctx.exception.errorcode)


class SyllabusNoSecretLeakageTests(unittest.TestCase):
    """Assert that syllabus results cannot leak the stored Moodle token or
    private token even when the vault URL or an error message is embedded."""

    def setUp(self):
        self.auth_patch = mock.patch.object(
            server, "require_token", return_value={"token": "leakme", "userid": 7}
        )
        self.auth_patch.start()
        self.addCleanup(self.auth_patch.stop)

    def test_get_syllabus_result_contains_no_token(self):
        rest = mock.Mock(return_value=rest_payload_builder())
        enrolled = mock.Mock(return_value={"92806": {"id": 92806, "fullname": "OTST 607", "shortname": "OTST607", "viewurl": "https://learninghub.andrews.edu/course/view.php?id=92806"}})
        with mock.patch.object(server, "rest", rest), mock.patch.object(server, "enrolled_course_map", enrolled):
            result = server.tool_get_syllabus({"course_id": 92806})
        raw = json.dumps(result)
        self.assertNotIn("leakme", raw)

    def test_download_syllabus_ausyllabus_error_contains_no_token(self):
        payload = [
            {
                "name": "Week 1-3",
                "summary": "",
                "modules": [
                    {
                        "id": 22,
                        "instance": 202,
                        "name": "Course Syllabus",
                        "modname": "ausyllabus",
                        "url": server.WWWROOT + "/mod/ausyllabus/view.php?id=22",
                        "description": "",
                        "contents": [],
                        "dates": [],
                        "onclick": (
                            "this.href = 'https://vault.andrews.edu/vault/ws/syllabus/"
                            "202641/OTST/607/001'; this.target = '_BLANK'; return true;"
                        ),
                    },
                ],
            }
        ]
        rest = mock.Mock(return_value=payload)
        enrolled = mock.Mock(return_value={"92806": {"id": 92806, "fullname": "OTST 607", "shortname": "OTST607", "viewurl": "https://learninghub.andrews.edu/course/view.php?id=92806"}})
        with mock.patch.object(server, "rest", rest), mock.patch.object(server, "enrolled_course_map", enrolled):
            with self.assertRaises(server.MoodleError) as ctx:
                server.tool_download_syllabus({"course_id": 92806})
        self.assertNotIn("leakme", str(ctx.exception))


class ReadCapabilityIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.auth_patch = mock.patch.object(server, "require_token", return_value={"token": "test", "userid": 7})
        self.auth_patch.start()
        self.addCleanup(self.auth_patch.stop)

    def test_completion_combines_course_and_activity_status(self):
        def fake_rest(function, token, **params):
            if function == "core_completion_get_course_completion_status":
                return {"completionstatus": {"completed": False}, "warnings": []}
            return {"statuses": [{"cmid": 11, "state": 1, "timecompleted": 100}], "warnings": []}
        with mock.patch.object(server, "rest", side_effect=fake_rest):
            result = server.tool_completion({"course_id": 99})
        self.assertFalse(result["course"]["completed"])
        self.assertEqual(1, len(result["activities"]))

    def test_calendar_list_and_detail(self):
        listing = {"events": [{"id": 5, "name": "Class", "timestart": 100,
                                "timeduration": 60, "courseid": 99,
                                "description": "<p>Bring notes</p>"}], "warnings": []}
        with mock.patch.object(server, "rest", return_value=listing):
            result = server.tool_calendar({"course_id": 99, "days": 7})
        self.assertEqual("Bring notes", result["events"][0]["description"])
        detail = {"event": {"id": 5, "name": "Class", "description": "<p>Full detail</p>"}}
        with mock.patch.object(server, "rest", return_value=detail):
            result = server.tool_calendar({"event_id": 5})
        self.assertEqual("Full detail", result["event"]["description"])

    def test_profile_returns_account_and_optional_preferences(self):
        def fake_rest(function, token, **params):
            if function == "core_user_get_users_by_field":
                return [{"id": 7, "fullname": "Jay P"}]
            if function == "core_user_get_private_files_info":
                return {"filecount": 2, "filesize": 10}
            return {"preferences": [{"name": "drawer-open", "value": "1"}]}
        with mock.patch.object(server, "rest", side_effect=fake_rest):
            result = server.tool_profile({"include_preferences": True})
        self.assertEqual("Jay P", result["profile"]["fullname"])
        self.assertEqual(2, result["private_files"]["filecount"])
        self.assertEqual("drawer-open", result["preferences"][0]["name"])

    def test_badges_returns_paginated_badges(self):
        payload = {"badges": [{"id": 3, "name": "Scholar", "dateissued": 100,
                                "issuername": "Andrews", "uniquehash": "abc"}]}
        with mock.patch.object(server, "rest", return_value=payload):
            result = server.tool_badges({"page": 0, "limit": 10})
        self.assertEqual("Scholar", result["badges"][0]["name"])
        self.assertFalse(result["has_more"])

    def test_discussions_single_post_mode_returns_untruncated_post(self):
        payload = {"post": {"id": 8, "discussionid": 4, "subject": "Welcome",
                             "message": "x" * 20000, "author": {"fullname": "Teacher"}}}
        with mock.patch.object(server, "rest", return_value=payload):
            result = server.tool_discussions({"forum_id": 2, "mode": "post", "post_id": 8})
        self.assertEqual(20000, len(result["post"]["message"]))
        self.assertFalse(result["post"]["message_truncated"])

    def test_discussions_single_post_mode_pages_exceptionally_long_text(self):
        payload = {"post": {"id": 8, "message": "x" * 70000}}
        with mock.patch.object(server, "rest", return_value=payload):
            first = server.tool_discussions({"forum_id": 2, "mode": "post", "post_id": 8})
            second = server.tool_discussions({"forum_id": 2, "mode": "post", "post_id": 8,
                                              "offset": first["post"]["next_offset"]})
        self.assertTrue(first["post"]["message_truncated"])
        self.assertEqual(70000, first["post"]["message_total_chars"])
        self.assertFalse(second["post"]["message_truncated"])
        self.assertEqual(70000, len(first["post"]["message"]) + len(second["post"]["message"]))

    def test_messages_lists_conversations_without_roster_profile_fields(self):
        payload = {"conversations": [{
            "id": 21, "name": "Course group", "type": 2, "isread": False,
            "unreadcount": 3, "membercount": 2, "isfavourite": False,
            "ismuted": False,
            "members": [{"id": 8, "fullname": "Teacher", "email": "hidden@example.test",
                         "address": "hidden"},
                        {"id": 9, "fullname": "Another Student", "email": "student@example.test"}],
            "messages": [{"id": 31, "useridfrom": 8,
                          "text": "<p>Latest announcement</p>", "timecreated": 100}],
        }]}
        with mock.patch.object(server, "rest", return_value=payload):
            result = server.tool_messages({"mode": "list", "offset": 0, "limit": 1})
        self.assertEqual(21, result["conversations"][0]["conversation_id"])
        self.assertEqual("Latest announcement", result["conversations"][0]["latest_message"]["preview"])
        raw = json.dumps(result)
        self.assertNotIn("hidden@example.test", raw)
        self.assertNotIn("Another Student", raw)
        self.assertNotIn("student@example.test", raw)
        self.assertNotIn("address", raw)
        self.assertTrue(result["has_more"])
        self.assertEqual(1, result["next_offset"])

    def test_messages_thread_pages_complete_message_bodies(self):
        calls = []
        payload = {
            "id": 21,
            "members": [{"id": 8, "fullname": "Teacher", "email": "hidden@example.test"}],
            "messages": [{"id": 31, "useridfrom": 8, "text": "x" * 7000,
                          "timecreated": 100, "isread": True}],
            "warnings": [{"warningcode": "partial", "message": "<b>Partial</b>"}],
        }

        def fake_rest(function, token, **params):
            calls.append((function, params))
            return payload

        with mock.patch.object(server, "rest", side_effect=fake_rest):
            first = server.tool_messages({"mode": "thread", "conversation_id": 21,
                                          "limit": 10, "body_chars": 4000})
            second = server.tool_messages({"mode": "thread", "conversation_id": 21,
                                           "limit": 10, "body_chars": 4000,
                                           "body_offset": 4000})
        self.assertEqual(7, calls[0][1]["currentuserid"])
        self.assertEqual(4000, len(first["messages"][0]["body"]))
        self.assertEqual(3000, len(second["messages"][0]["body"]))
        self.assertTrue(first["messages"][0]["body_truncated"])
        self.assertFalse(second["messages"][0]["body_truncated"])
        self.assertEqual("partial", first["warnings"][0]["code"])
        self.assertNotIn("hidden@example.test", json.dumps(first))

    def test_messages_requires_positive_conversation_id_for_thread(self):
        with self.assertRaises(server.MoodleError) as ctx:
            server.tool_messages({"mode": "thread", "conversation_id": 0})
        self.assertEqual("badargs", ctx.exception.errorcode)
        self.assertIn("conversation_id", str(ctx.exception))

    def test_course_contents_context_returns_staff_and_own_groups_only(self):
        enrolled = [
            {"id": 8, "fullname": "Professor", "email": "prof@example.test",
             "roles": [{"shortname": "editingteacher", "name": "Teacher"}]},
            {"id": 9, "fullname": "Another Student", "email": "student@example.test",
             "address": "hidden", "roles": [{"shortname": "student", "name": "Student"}]},
        ]

        def fake_rest(function, token, **params):
            if function == "core_course_get_contents":
                return [{"name": "Week 1", "summary": "", "modules": []}]
            if function == "core_enrol_get_enrolled_users":
                return enrolled
            if function == "core_group_get_course_user_groups":
                return {"groups": [{"id": 4, "name": "Section A", "description": "<p>Own section</p>"}],
                        "warnings": []}
            if function == "core_course_get_user_navigation_options":
                return {"courses": [{"id": 12, "options": [{"name": "participants", "available": True},
                                                              {"name": "competencies", "available": False}]}],
                        "warnings": []}
            self.fail("unexpected function " + function)

        with mock.patch.object(server, "rest", side_effect=fake_rest):
            result = server.tool_course_contents({"course_id": 12, "include_context": True})
        self.assertEqual("Professor", result["course_context"]["staff_contacts"][0]["name"])
        self.assertEqual("Section A", result["course_context"]["own_groups"][0]["name"])
        self.assertTrue(result["course_context"]["navigation"]["participants"])
        raw = json.dumps(result)
        self.assertNotIn("Another Student", raw)
        self.assertNotIn("student@example.test", raw)
        self.assertNotIn("address", raw)

    def test_activity_details_includes_module_and_forum_access_metadata(self):
        sections = [{"name": "Week 1", "modules": [{"id": 44, "instance": 55,
                     "modname": "forum", "name": "Forum", "url": "https://example.test/forum"}]}]

        def fake_rest(function, token, **params):
            if function == "core_course_get_contents":
                return sections
            if function == "core_course_get_course_module":
                return {"cm": {"id": 44, "visible": 1, "uservisible": True,
                               "availabilityinfo": "Available", "groupmode": 1,
                               "groupingid": 3, "completion": 2}, "warnings": []}
            if function == "mod_forum_get_forums_by_courses":
                return [{"id": 55, "cmid": 44, "intro": "Forum intro"}]
            if function == "mod_forum_get_forum_access_information":
                return {"canviewdiscussion": True, "canstartdiscussion": True,
                        "candeleteanypost": False, "warnings": []}
            self.fail("unexpected function " + function)

        with mock.patch.object(server, "rest", side_effect=fake_rest):
            result = server.tool_activity_details({"course_id": 12, "module_id": 44})
        self.assertTrue(result["access_metadata"]["user_visible"])
        self.assertEqual(1, result["access_metadata"]["group_mode"])
        self.assertTrue(result["forum_access"]["capabilities"]["canviewdiscussion"])
        self.assertFalse(result["forum_access"]["capabilities"]["candeleteanypost"])
        self.assertFalse(result["forum_access"]["mutation_enabled_by_mcp"])


class ServiceCapabilityAndWarningTests(unittest.TestCase):
    def setUp(self):
        server._SERVICE_CAPABILITY_CACHE.update({
            "auth_key": None, "functions": None, "release": None,
            "fetched_monotonic": 0,
        })

    def test_rest_discovers_and_caches_live_service_functions(self):
        calls = []

        def fake_request(function, token, **params):
            calls.append(function)
            if function == "core_webservice_get_site_info":
                return {"release": "4.5.12", "functions": [
                    {"name": "core_webservice_get_site_info"},
                    {"name": "core_calendar_get_calendar_events"},
                ]}
            return {"events": [], "warnings": []}

        with mock.patch.object(server, "_rest_request", side_effect=fake_request):
            server.rest("core_calendar_get_calendar_events", "secret", options={})
            server.rest("core_calendar_get_calendar_events", "secret", options={})
        self.assertEqual(1, calls.count("core_webservice_get_site_info"))
        self.assertEqual(2, calls.count("core_calendar_get_calendar_events"))
        self.assertNotIn("secret", repr(server._SERVICE_CAPABILITY_CACHE))

    def test_rest_rejects_function_missing_from_authenticated_catalog(self):
        def fake_request(function, token, **params):
            if function == "core_webservice_get_site_info":
                return {"release": "4.5.12", "functions": [
                    {"name": "core_webservice_get_site_info"},
                ]}
            self.fail("unsupported target function must not be called")

        with mock.patch.object(server, "_rest_request", side_effect=fake_request):
            with self.assertRaises(server.MoodleError) as ctx:
                server.rest("core_search_get_results", "secret", query="x")
        self.assertEqual("unsupported_by_learninghub_service", ctx.exception.errorcode)
        self.assertIn("core_search_get_results", str(ctx.exception))
        self.assertIn("4.5.12", str(ctx.exception))

    def test_normalize_moodle_warnings_preserves_recovery_information(self):
        warnings = server.normalize_moodle_warnings({"warnings": [{
            "warningcode": "cannotview", "item": "course", "itemid": 9,
            "message": "<b>Not available</b>",
        }]})
        self.assertEqual([{"code": "cannotview", "item": "course", "item_id": 9,
                           "message": "Not available"}], warnings)

    def test_rest_centralizes_warning_normalization(self):
        site = {"release": "4.5.12", "functions": [{"name": "core_test_read"}]}
        with mock.patch.object(server, "_rest_request", side_effect=[
                site, {"rows": [], "warnings": [{"warningcode": "partial",
                                                   "message": "<p>Partial result</p>"}]}]):
            result = server.rest("core_test_read", "secret")
        self.assertEqual([{"code": "partial", "item": None, "item_id": None,
                           "message": "Partial result"}], result["warnings"])


class SyllabusModuleRegressionTests(unittest.TestCase):
    """Repeat the existing v1.3 safeguards so the new code did not regress anything."""

    def setUp(self):
        self.auth_patch = mock.patch.object(
            server, "require_token", return_value={"token": "test", "userid": 7}
        )
        self.auth_patch.start()
        self.addCleanup(self.auth_patch.stop)

    def test_tool_registry_is_complete_and_unique_after_additions(self):
        names = [tool["name"] for tool in server.TOOLS]
        required = {"completion", "calendar", "profile", "badges", "discussions", "messages"}
        self.assertTrue(required.issubset(names))
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(set(names), set(server.HANDLERS))

    def test_download_rejects_destinations_outside_home_or_volumes(self):
        # This regression is owned by tool_download; keep asserting it.
        with self.assertRaises(server.MoodleError) as ctx:
            server.tool_download({
                "file_url": server.WWWROOT + "/webservice/pluginfile.php/1/file.pdf",
                "destination": "/tmp/file.pdf",
            })
        self.assertEqual("badargs", ctx.exception.errorcode)

    def test_download_rejects_lookalike_host(self):
        with self.assertRaises(server.MoodleError) as ctx:
            server.tool_download({
                "file_url": "https://learninghub.andrews.edu.evil.example/"
                "webservice/pluginfile.php/1/file.pdf"
            })
        self.assertEqual("badargs", ctx.exception.errorcode)

    def test_bad_arguments_teach_recovery(self):
        with self.assertRaises(server.MoodleError) as ctx:
            server.validate_course_id({"course_id": "not-an-id"})
        self.assertIn("call `courses` first", str(ctx.exception))



if __name__ == "__main__":
    unittest.main(verbosity=2)
