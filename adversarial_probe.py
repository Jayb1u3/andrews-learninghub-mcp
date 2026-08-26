#!/usr/bin/env python3
"""Synthetic adversarial probes for LearningHub MCP v1.3. No live data."""
import importlib.util
import json
import pathlib
from unittest import mock

SERVER = pathlib.Path(__file__).with_name('server.py')
spec = importlib.util.spec_from_file_location('lh_adversarial', str(SERVER))
server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(server)
results = []


def record(name, expectation, fn):
    try:
        observed = fn()
        ok = bool(observed)
        detail = repr(observed)
    except Exception as exc:
        ok = False
        detail = f'{type(exc).__name__}: {exc}'
    results.append({'name': name, 'expectation': expectation,
                    'status': 'PASS' if ok else 'FAIL', 'observed': detail[:1200]})


def reset_cache():
    server._GRADE_OVERVIEW_CACHE.clear()
    server._GRADE_OVERVIEW_CACHE.update({'data': None, 'snapshot_id': None,
                                         'retrieved_at': None, 'fetched_ts': 0})


def cache_isolates_tokens():
    reset_cache()
    def fake_rest(_fn, token):
        return {'grades': [{'courseid': 1, 'grade': token}]}
    with mock.patch.object(server, 'rest', side_effect=fake_rest), \
         mock.patch.object(server.time, 'time', return_value=1000):
        a = server.get_grade_overview_snapshot({'token': 'TOKEN_A', 'userid': 1})
        b = server.get_grade_overview_snapshot({'token': 'TOKEN_B', 'userid': 2})
    return (a['data']['grades'][0]['grade'] == 'TOKEN_A' and
            b['data']['grades'][0]['grade'] == 'TOKEN_B')


def cache_rejects_clock_rollback():
    reset_cache()
    calls = []
    def fake_rest(_fn, token):
        calls.append(token)
        return {'grades': []}
    with mock.patch.object(server, 'rest', side_effect=fake_rest), \
         mock.patch.object(server.time, 'time', side_effect=[1000, 900]), \
         mock.patch.object(server.time, 'monotonic', side_effect=[1000, 1001]):
        server.get_grade_overview_snapshot({'token': 'A', 'userid': 1})
        second = server.get_grade_overview_snapshot({'token': 'A', 'userid': 1})
    return len(calls) == 1 and second['cache_status'] == 'hit'


def actual_crosslist_format_parses():
    got = server.normalize_course_identity('SP2026 DEMO 201 001, DEMO 202 003')
    return got['canonical_course_codes'] == ['DEMO 201', 'DEMO 202'] and got['sections'] == ['001', '003']


def unicode_dashes_are_absent():
    return all(server.grade_presence(v) == 'no_published_display'
               for v in ('-', '–', '—', '−', '', None))


def raw_type_mismatch_rejected():
    with mock.patch.dict(server.HANDLERS, {'grades': mock.Mock(return_value={'ok': True})}):
        response = server.handle({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                                  'params': {'name': 'grades',
                                             'arguments': {'include_nonacademic': 'false'}}})
    return response['result'].get('isError') is True


def course_id_zero_rejected():
    with mock.patch.object(server, 'require_token', return_value={'token': 'x', 'userid': 1}), \
         mock.patch.object(server, 'get_grade_overview_snapshot', return_value={
             'data': {'grades': []}, 'snapshot_id': 'x', 'retrieved_at': 'x',
             'cache_status': 'miss', 'cache_age_seconds': 0}), \
         mock.patch.object(server, 'enrolled_course_map', return_value={}), \
         mock.patch.object(server, 'tool_courses', return_value={'courses': []}):
        try:
            server.tool_grades({'course_id': 0})
        except server.MoodleError as exc:
            return exc.errorcode == 'badargs'
    return False


def malformed_overview_is_teachable():
    reset_cache()
    with mock.patch.object(server, 'rest', return_value=[]):
        try:
            server.get_grade_overview_snapshot({'token': 'x', 'userid': 1})
        except server.MoodleError as exc:
            return exc.errorcode == 'invalidresponse'
    return False


def malformed_grade_row_is_teachable():
    snapshot = {'data': {'grades': [None]}, 'snapshot_id': 'x', 'retrieved_at': 'x',
                'cache_status': 'hit', 'cache_age_seconds': 1}
    with mock.patch.object(server, 'require_token', return_value={'token': 'x', 'userid': 1}), \
         mock.patch.object(server, 'get_grade_overview_snapshot', return_value=snapshot), \
         mock.patch.object(server, 'enrolled_course_map', return_value={}), \
         mock.patch.object(server, 'tool_courses', return_value={'courses': []}):
        try:
            server.tool_grades({})
        except server.MoodleError as exc:
            return exc.errorcode == 'invalidresponse'
    return False


def malformed_grade_items_are_teachable():
    with mock.patch.object(server, 'require_token', return_value={'token': 'x', 'userid': 1}), \
         mock.patch.object(server, 'rest', return_value={'usergrades': [{'gradeitems': [None]}]}):
        try:
            server.tool_grades({'course_id': 1})
        except server.MoodleError as exc:
            return exc.errorcode == 'invalidresponse'
    return False


def jsonrpc_version_enforced():
    response = server.handle({'jsonrpc': '1.0', 'id': 1, 'method': 'ping'})
    return response.get('error', {}).get('code') == -32600


def null_id_request_gets_response():
    response = server.handle({'jsonrpc': '2.0', 'id': None, 'method': 'ping'})
    return isinstance(response, dict) and response.get('id') is None


def explicit_null_params_and_arguments_are_rejected():
    params_response = server.handle({'jsonrpc': '2.0', 'id': 1,
                                     'method': 'tools/list', 'params': None})
    args_response = server.handle({'jsonrpc': '2.0', 'id': 2,
                                   'method': 'tools/call',
                                   'params': {'name': 'status', 'arguments': None}})
    return (params_response.get('error', {}).get('code') == -32602 and
            args_response.get('error', {}).get('code') == -32602)


def error_secret_not_reflected():
    secret = 'SYNTHETIC_SECRET_7f3a'
    with mock.patch.dict(server.HANDLERS, {'status': mock.Mock(
            side_effect=server.MoodleError('upstream', f'token={secret}'))}):
        response = server.handle({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                                  'params': {'name': 'status', 'arguments': {}}})
    return secret not in json.dumps(response)


def unknown_tool_error_is_bounded():
    name = 'X' * 100000
    response = server.handle({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                              'params': {'name': name, 'arguments': {}}})
    return len(json.dumps(response)) <= server.MAX_TEXT


def extra_argument_error_is_bounded():
    key = 'X' * 100000
    response = server.handle({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                              'params': {'name': 'status', 'arguments': {key: 1}}})
    return len(json.dumps(response)) <= server.MAX_TEXT


def huge_remote_grade_is_structurally_bounded():
    overview = {'grades': [{'courseid': 1, 'grade': 'A' * 200000}]}
    snapshot = {'data': overview, 'snapshot_id': 'x', 'retrieved_at': 'x',
                'cache_status': 'hit', 'cache_age_seconds': 1}
    enrolled = {1: {'id': 1, 'fullname': 'C', 'shortname': 'FA2026-TEST-100-001'}}
    with mock.patch.object(server, 'require_token', return_value={'token': 'x', 'userid': 1}), \
         mock.patch.object(server, 'get_grade_overview_snapshot', return_value=snapshot), \
         mock.patch.object(server, 'enrolled_course_map', return_value=enrolled), \
         mock.patch.object(server, 'tool_courses', return_value={'courses': [{'id': 1}]}):
        payload = server.tool_grades({'classification': 'all'})
    text = server.serialize_tool_result(payload)
    parsed = json.loads(text)
    return len(text) <= server.MAX_TEXT and parsed.get('truncated') is True


def zero_regex_no_false_positive():
    values = ('A (100.0 %)', 'A (90.0 %)', 'B (80.0 %)')
    return all(not server.is_zero_grade_display(value) for value in values)


def overview_filter_value_invariance():
    overview = {'grades': [{'courseid': 1, 'grade': 'B (85.0 %)'}]}
    snapshot = {'data': overview, 'snapshot_id': 'same', 'retrieved_at': 'x',
                'cache_status': 'hit', 'cache_age_seconds': 1}
    enrolled = {1: {'id': 1, 'fullname': 'C', 'shortname': 'FA2026-TEST-100-001'}}
    def cards(_args): return {'courses': [{'id': 1, 'relevance': 'term_course'}]}
    with mock.patch.object(server, 'require_token', return_value={'token': 'x', 'userid': 1}), \
         mock.patch.object(server, 'get_grade_overview_snapshot', return_value=snapshot), \
         mock.patch.object(server, 'enrolled_course_map', return_value=enrolled), \
         mock.patch.object(server, 'tool_courses', side_effect=cards):
        a = server.tool_grades({'classification': 'all'})
        b = server.tool_grades({'classification': 'inprogress'})
    return (a['snapshot_id'] == b['snapshot_id'] == 'same' and
            a['overview'][0]['grade_display'] == b['overview'][0]['grade_display'])


record('cache-isolates-auth-identities', 'token/user changes must not reuse another identity cache', cache_isolates_tokens)
record('cache-survives-clock-rollback-safely', 'wall-clock rollback must not extend stale cache', cache_rejects_clock_rollback)
record('real-cross-list-format', 'space/comma Moodle cross-list shortnames must normalize', actual_crosslist_format_parses)
record('unicode-dash-semantics', 'all common dash placeholders mean no display', unicode_dashes_are_absent)
record('runtime-schema-types', 'raw clients cannot bypass advertised boolean type', raw_type_mismatch_rejected)
record('positive-course-id', 'course_id=0 must be rejected, not switch modes', course_id_zero_rejected)
record('malformed-overview-shape', 'wrong upstream overview shape becomes teachable MoodleError', malformed_overview_is_teachable)
record('malformed-overview-row', 'wrong grade row shape becomes teachable MoodleError', malformed_grade_row_is_teachable)
record('malformed-detail-item', 'wrong grade item shape becomes teachable MoodleError', malformed_grade_items_are_teachable)
record('jsonrpc-version', 'non-2.0 requests are invalid', jsonrpc_version_enforced)
record('jsonrpc-null-id', 'id:null request receives a response rather than notification silence', null_id_request_gets_response)
record('jsonrpc-explicit-null-containers', 'explicit null params/arguments are non-object and must be rejected', explicit_null_params_and_arguments_are_rejected)
record('expected-error-secret-redaction', 'synthetic secret cannot reach wire output', error_secret_not_reflected)
record('unknown-tool-amplification', 'protocol error remains under tool output budget', unknown_tool_error_is_bounded)
record('extra-argument-amplification', 'schema error remains under tool output budget', extra_argument_error_is_bounded)
record('remote-grade-bounding', 'hostile remote text remains bounded and parseable', huge_remote_grade_is_structurally_bounded)
record('zero-regex-specificity', 'nonzero percentages do not trigger zero warning', zero_regex_no_false_positive)
record('filter-value-invariance', 'same snapshot preserves grade value across views', overview_filter_value_invariance)

print(json.dumps({'kind': 'synthetic adversarial audit',
                  'passed': sum(r['status']=='PASS' for r in results),
                  'failed': sum(r['status']=='FAIL' for r in results),
                  'results': results}, indent=2))
raise SystemExit(1 if any(r['status']=='FAIL' for r in results) else 0)
