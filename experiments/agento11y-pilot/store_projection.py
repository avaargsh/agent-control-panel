"""Bounded offline projection of disposable agento11y JSONL snapshots.
Caller owns snapshot acquisition and trusted scope; no authentication or writes.
"""
import json

from projection import execution, generation

MAX_BYTES = 1024 * 1024
MAX_ROWS = 256


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON key')
        result[key] = value
    return result


def _invalid_constant(_):
    raise ValueError('invalid JSON constant')


def _records(data):
    if type(data) is not bytes or len(data) > MAX_BYTES:
        raise ValueError('snapshot size exceeds limit or wrong type')
    rows = data.splitlines()
    if len(rows) > MAX_ROWS:
        raise ValueError('too many snapshot records')
    for row in rows:
        try:
            value = json.loads(row.decode('utf-8'), object_pairs_hook=_unique_object,
                               parse_constant=_invalid_constant)
        except (ValueError, RecursionError):
            raise ValueError('invalid JSONL record') from None
        if not isinstance(value, dict):
            raise ValueError('expected JSONL object')
        yield value


def _insert(rows, ref, event):
    if ref in rows and rows[ref] != event:
        raise ValueError('conflicting projected observation')
    rows[ref] = event


def project_session(key, scope, session, generation_data, execution_data):
    """Deduplicate identical projected events; reject mixed sessions/conflicts.

    Equal projected metadata is not proof of identical original payloads.
    Unmatched executions stay separate; proposals do not imply execution.
    """
    if not isinstance(session, str) or not session or len(session) > 256:
        raise ValueError('invalid expected session')
    generations, executions = {}, {}
    for record in _records(generation_data):
        raw = record.get('generation')
        if (not isinstance(raw, dict) or raw.get('conversation_id') != session
                or raw.get('id') != record.get('generation_id')):
            raise ValueError('generation envelope mismatch')
        event = generation(key, scope, raw)
        _insert(generations, event['generation_ref'], event)
    for raw in _records(execution_data):
        if raw.get('conversation_id') != session:
            raise ValueError('execution session mismatch')
        event = execution(key, scope, raw)
        _insert(executions, event['execution_ref'], event)
    return {'generations': list(generations.values()), 'executions': list(executions.values())}
