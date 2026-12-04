"""Experimental protobuf-JSON encoding for metadata-only observation snapshots.

No transport, authentication, billing, or Runtime identity authority. The caller
must retain the exact encoded request for retry; re-encoding is not a receipt.
"""
import base64
import hashlib
import re

PREFIX = 'acp.observation.'
COMMON = {'source', 'kind', 'session_ref'}
TIMELINE = {'started_at_unix_nano', 'completed_at_unix_nano', 'duration_ns'}
GENERATION_LABELS = {'agent_name', 'agent_version', 'operation_name', 'model_provider', 'model_name'}
EXECUTION_LABELS = {'tool_name', 'error_type', 'error_category'}
USAGE = {'input_tokens', 'output_tokens', 'total_tokens'}


def _ref(value):
    if not isinstance(value, str) or not re.fullmatch(r'[0-9a-f]{64}', value):
        raise ValueError('invalid projected reference')
    return value


def _keys(obj, keys):
    if type(obj) is not dict or set(obj) != keys:
        raise ValueError('invalid projected shape')


def _wire_id(domain, ref, size):
    value = hashlib.sha256(domain + bytes.fromhex(_ref(ref))).digest()[:size]
    if not any(value):
        raise ValueError('zero transport identifier')
    return base64.b64encode(value).decode('ascii')


def _attr(key, kind, value):
    return {'key': PREFIX + key, 'value': {kind: value}}


def _timestamp_pair(row):
    start = row['started_at_unix_nano']
    end = row['completed_at_unix_nano']
    duration = row['duration_ns']
    if start is None:
        if end is not None or duration is not None:
            raise ValueError('incomplete projected timestamp pair')
        return None
    if (type(start) is not int or type(end) is not int or type(duration) is not int
            or not 0 < start <= end < 2**64 or duration != end - start):
        raise ValueError('invalid projected event time')
    return start, end


def _optional_labels(attrs, row, names):
    for key in sorted(names):
        value = row[key]
        if value is None:
            continue
        if (not isinstance(value, str) or not value.strip() or len(value) > 128
                or any(ord(char) < 32 or ord(char) == 127 for char in value)):
            raise ValueError('invalid projected label')
        attrs.append(_attr(key, 'stringValue', value))


def export_request(snapshot, timestamp_ns):
    """Encode one scoped session as an OTLP ExportTraceServiceRequest JSON mapping.

    Source event timestamps are used only when both start and completion are
    present and validated. Otherwise the OTLP span is a zero-duration snapshot
    export timestamp, explicitly marked as such. No parent span is inferred.
    """
    _keys(snapshot, {'generations', 'executions'})
    if type(timestamp_ns) is not int or not 0 < timestamp_ns < 2**64:
        raise ValueError('invalid snapshot timestamp')
    rows, seen = [], set()
    session = None
    for field, kind in (('generations', 'generation'), ('executions', 'tool_execution')):
        events = snapshot[field]
        if type(events) is not list or len(events) > 256:
            raise ValueError('invalid observation count')
        for row in events:
            ref_field = 'generation_ref' if kind == 'generation' else 'execution_ref'
            extra = ({'usage', 'tool_call_refs', 'tool_call_names'} | GENERATION_LABELS
                     if kind == 'generation'
                     else {'tool_call_ref', 'failed', 'process_exit_code'} | EXECUTION_LABELS)
            _keys(row, COMMON | {ref_field} | extra | TIMELINE)
            if row['source'] != 'agento11y' or row['kind'] != kind:
                raise ValueError('invalid observation source or kind')
            current = _ref(row['session_ref'])
            if session is not None and current != session:
                raise ValueError('mixed projected sessions')
            session = current
            ref = _ref(row[ref_field])
            span_id = _wire_id(b'acp.snapshot.span.v1/' + kind.encode() + b'/', ref, 8)
            if span_id in seen:
                raise ValueError('duplicate or colliding transport span')
            seen.add(span_id)
            times = _timestamp_pair(row)
            if times is None:
                start_time = end_time = timestamp_ns
                timestamp_semantics = 'snapshot_export'
            else:
                start_time, end_time = times
                timestamp_semantics = 'source_event_time'
            attrs = [_attr('source', 'stringValue', 'agento11y'),
                     _attr('session_ref', 'stringValue', session),
                     _attr(ref_field, 'stringValue', ref),
                     _attr('timestamp_semantics', 'stringValue', timestamp_semantics)]
            if row['duration_ns'] is not None:
                attrs.append(_attr('duration_ns', 'stringValue', str(row['duration_ns'])))
            if kind == 'generation':
                usage = row['usage']
                _keys(usage, USAGE)
                for key in sorted(USAGE):
                    count = usage[key]
                    if count is not None:
                        if type(count) is not int or not 0 <= count < 2**64:
                            raise ValueError('invalid observed usage')
                        # Decimal string preserves unsigned 64-bit precision.
                        attrs.append(_attr(key, 'stringValue', str(count)))
                calls = row['tool_call_refs']
                names = row['tool_call_names']
                if (type(calls) is not list or type(names) is not list or len(calls) > 128
                        or len(names) != len(calls)):
                    raise ValueError('invalid call references or names')
                calls = [_ref(call) for call in calls]
                if len(set(calls)) != len(calls):
                    raise ValueError('duplicate call reference')
                attrs.append(_attr('tool_call_refs', 'arrayValue',
                                   {'values': [{'stringValue': call} for call in calls]}))
                name_values = []
                for name in names:
                    if name is None:
                        # AnyValue has no nullValue. Empty string is reserved for
                        # absent names; genuine names must be non-empty.
                        name_values.append({'stringValue': ''})
                    elif (not isinstance(name, str) or not name.strip() or len(name) > 128
                          or any(ord(char) < 32 or ord(char) == 127 for char in name)):
                        raise ValueError('invalid tool call name')
                    else:
                        name_values.append({'stringValue': name})
                attrs.append(_attr('tool_call_names', 'arrayValue', {'values': name_values}))
                _optional_labels(attrs, row, GENERATION_LABELS)
            else:
                attrs.append(_attr('tool_call_ref', 'stringValue', _ref(row['tool_call_ref'])))
                failed, code = row['failed'], row['process_exit_code']
                if failed is not None:
                    if type(failed) is not bool:
                        raise ValueError('invalid observed failure flag')
                    attrs.append(_attr('failed', 'boolValue', failed))
                if code is not None:
                    if type(code) is not int or not -2**31 <= code < 2**31:
                        raise ValueError('invalid observed exit code')
                    attrs.append(_attr('process_exit_code', 'intValue', str(code)))
                _optional_labels(attrs, row, EXECUTION_LABELS)
            rows.append({'traceId': _wire_id(b'acp.snapshot.trace.v1/', session, 16),
                         'spanId': span_id, 'name': 'external.' + kind + '.snapshot',
                         'kind': 'SPAN_KIND_INTERNAL', 'startTimeUnixNano': str(start_time),
                         'endTimeUnixNano': str(end_time), 'attributes': attrs})
    if not rows:
        raise ValueError('empty observation snapshot')
    return {'resourceSpans': [{'resource': {'attributes': [{'key': 'service.name',
                'value': {'stringValue': 'acp-external-observation-pilot'}}]},
                'scopeSpans': [{'scope': {'name': 'acp.agento11y.snapshot', 'version': '0.1.0'},
                                'spans': rows}]}]}
