"""Experimental offline metadata projection; scope is supplied by a trusted caller.
Not an ingress, authenticator, billing event, or canonical Runtime identity.
"""
import calendar
import hashlib
import hmac
import json
import re
from datetime import datetime, timezone


_TIME_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$"
)


def _id(value):
    if not isinstance(value, str) or not value or len(value) > 256:
        raise ValueError('invalid external identifier')
    return value


def _ref(key, scope, kind, *ids):
    if not isinstance(key, bytes) or len(key) < 32:
        raise ValueError('invalid projection key')
    if not isinstance(scope, tuple) or len(scope) != 3:
        raise ValueError('invalid trusted scope')
    payload = json.dumps(['agento11y-observation-v1', *map(_id, scope), kind,
                          *map(_id, ids)], ensure_ascii=True, separators=(',', ':'))
    return hmac.new(key, payload.encode('ascii'), hashlib.sha256).hexdigest()


def _count(value):
    if type(value) is str and re.fullmatch(r'0|[1-9][0-9]{0,19}', value):
        value = int(value)
    if type(value) is not int or not 0 <= value < 2**64:
        raise ValueError('invalid token count')
    return value


def _object(value):
    if not isinstance(value, dict):
        raise ValueError('invalid observation object')
    return value


def _array(value):
    if not isinstance(value, list) or len(value) > 128:
        raise ValueError('invalid observation array')
    return value


def _label(value):
    """Keep only short, non-empty categorical labels; never accept content blobs."""
    if value is None:
        return None
    if (not isinstance(value, str) or not value.strip() or len(value) > 128
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        raise ValueError('invalid observation label')
    return value


def _time_ns(value):
    """Parse RFC3339Nano to integer Unix nanoseconds without float rounding."""
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > 40:
        raise ValueError('invalid observation timestamp')
    match = _TIME_RE.fullmatch(value)
    if match is None:
        raise ValueError('invalid observation timestamp')
    base, fraction, zone = match.groups()
    try:
        parsed = datetime.fromisoformat(base + ('+00:00' if zone == 'Z' else zone))
    except ValueError:
        raise ValueError('invalid observation timestamp') from None
    seconds = calendar.timegm(parsed.astimezone(timezone.utc).utctimetuple())
    fractional_ns = int((fraction or '').ljust(9, '0'))
    timestamp = seconds * 1_000_000_000 + fractional_ns
    if not 0 < timestamp < 2**64:
        raise ValueError('observation timestamp outside supported range')
    return timestamp


def _timeline(raw):
    started = _time_ns(raw.get('started_at'))
    completed = _time_ns(raw.get('completed_at'))
    if (started is None) != (completed is None):
        raise ValueError('incomplete observation time pair')
    if started is not None and completed < started:
        raise ValueError('observation completion precedes start')
    duration = completed - started if started is not None else None
    return started, completed, duration


def generation(key, scope, raw):
    raw = _object(raw)
    session = _id(raw.get('conversation_id'))
    usage = _object(raw.get('usage', {}))
    model = raw.get('model')
    if model is None:
        model = {}
    model = _object(model)
    calls = {}
    proposals = 0
    for message in _array(raw.get('output', [])):
        for part in _array(_object(message).get('parts', [])):
            part = _object(part)
            if 'tool_call' in part:
                call = _object(part['tool_call'])
                proposals += 1
                if proposals > 128:
                    raise ValueError('too many tool proposals')
                ref = _ref(key, scope, 'call', session, call.get('id'))
                name = _label(call.get('name'))
                if ref in calls and calls[ref] != name:
                    raise ValueError('conflicting tool proposal label')
                calls[ref] = name
    started, completed, duration = _timeline(raw)
    return {'source': 'agento11y', 'kind': 'generation',
            'session_ref': _ref(key, scope, 'session', session),
            'generation_ref': _ref(key, scope, 'generation', session, raw.get('id')),
            'usage': {k: _count(usage[k]) if k in usage else None for k in
                      ('input_tokens', 'output_tokens', 'total_tokens')},
            'tool_call_refs': list(calls), 'tool_call_names': list(calls.values()),
            'started_at_unix_nano': started, 'completed_at_unix_nano': completed,
            'duration_ns': duration,
            'agent_name': _label(raw.get('agent_name')),
            'agent_version': _label(raw.get('agent_version')),
            'operation_name': _label(raw.get('operation_name')),
            'model_provider': _label(model.get('provider')),
            'model_name': _label(model.get('name'))}


def execution(key, scope, raw):
    raw = _object(raw)
    session = _id(raw.get('conversation_id'))
    trace, span = raw.get('trace_id'), raw.get('span_id')
    for value, size in ((trace, 32), (span, 16)):
        if (not isinstance(value, str) or not re.fullmatch('[0-9a-f]{%d}' % size, value)
                or int(value, 16) == 0):
            raise ValueError('invalid observed span identity')
    failed, exit_code = raw.get('failed'), raw.get('process_exit_code')
    if failed is not None and type(failed) is not bool:
        raise ValueError('invalid failure flag')
    if exit_code is not None and (type(exit_code) is not int or not -2**31 <= exit_code < 2**31):
        raise ValueError('invalid process exit code')
    started, completed, duration = _timeline(raw)
    return {'source': 'agento11y', 'kind': 'tool_execution',
            'session_ref': _ref(key, scope, 'session', session),
            'tool_call_ref': _ref(key, scope, 'call', session, raw.get('tool_call_id')),
            'execution_ref': _ref(key, scope, 'execution', trace, span),
            'tool_name': _label(raw.get('tool_name')),
            'error_type': _label(raw.get('error_type')),
            'error_category': _label(raw.get('error_category')),
            'started_at_unix_nano': started, 'completed_at_unix_nano': completed,
            'duration_ns': duration,
            'failed': failed, 'process_exit_code': exit_code}
