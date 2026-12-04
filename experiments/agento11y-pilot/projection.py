"""Experimental offline metadata projection; scope is supplied by a trusted caller.
Not an ingress, authenticator, billing event, or canonical Runtime identity.
"""
import hashlib
import hmac
import json
import re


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


def generation(key, scope, raw):
    raw = _object(raw)
    session = _id(raw.get('conversation_id'))
    usage = _object(raw.get('usage', {}))
    calls = []
    for message in _array(raw.get('output', [])):
        for part in _array(_object(message).get('parts', [])):
            if 'tool_call' in _object(part):
                call = _object(part['tool_call'])
                if len(calls) >= 128:
                    raise ValueError('too many tool proposals')
                calls.append(_ref(key, scope, 'call', session, call.get('id')))
    return {'source': 'agento11y', 'kind': 'generation',
            'session_ref': _ref(key, scope, 'session', session),
            'generation_ref': _ref(key, scope, 'generation', session, raw.get('id')),
            'usage': {k: _count(usage[k]) if k in usage else None for k in
                      ('input_tokens', 'output_tokens', 'total_tokens')},
            'tool_call_refs': list(dict.fromkeys(calls))}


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
    return {'source': 'agento11y', 'kind': 'tool_execution',
            'session_ref': _ref(key, scope, 'session', session),
            'tool_call_ref': _ref(key, scope, 'call', session, raw.get('tool_call_id')),
            'execution_ref': _ref(key, scope, 'execution', trace, span),
            'failed': failed, 'process_exit_code': exit_code}
