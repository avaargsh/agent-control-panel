"""Experimental protobuf-JSON encoding for snapshot observations, not live spans.

No transport, authentication, billing, or Runtime identity authority. The caller
must retain the exact encoded request for retry; re-encoding is not a receipt.
"""
import base64
import hashlib
import re

PREFIX = 'acp.observation.'
COMMON = {'source', 'kind', 'session_ref'}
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


def export_request(snapshot, timestamp_ns):
    """Encode one scoped session as an OTLP ExportTraceServiceRequest JSON mapping.

    IDs are transport-only derived IDs, not upstream or canonical Runtime IDs.
    Timestamps describe snapshot export, NOT model/tool start or latency.
    No parent span is inferred from a shared tool-call reference.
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
            extra = {'usage', 'tool_call_refs'} if kind == 'generation' else {'tool_call_ref', 'failed', 'process_exit_code'}
            _keys(row, COMMON | {ref_field} | extra)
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
            attrs = [_attr('source', 'stringValue', 'agento11y'),
                     _attr('session_ref', 'stringValue', session),
                     _attr(ref_field, 'stringValue', ref),
                     _attr('timestamp_semantics', 'stringValue', 'snapshot_export')]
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
                if type(calls) is not list or len(calls) > 128:
                    raise ValueError('invalid call references')
                calls = [_ref(call) for call in calls]
                if len(set(calls)) != len(calls):
                    raise ValueError('duplicate call reference')
                attrs.append(_attr('tool_call_refs', 'arrayValue',
                                   {'values': [{'stringValue': call} for call in calls]}))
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
            rows.append({'traceId': _wire_id(b'acp.snapshot.trace.v1/', session, 16),
                         'spanId': span_id, 'name': 'external.' + kind + '.snapshot',
                         'kind': 'SPAN_KIND_INTERNAL', 'startTimeUnixNano': str(timestamp_ns),
                         'endTimeUnixNano': str(timestamp_ns), 'attributes': attrs})
    if not rows:
        raise ValueError('empty observation snapshot')
    return {'resourceSpans': [{'resource': {'attributes': [{'key': 'service.name',
                'value': {'stringValue': 'acp-external-observation-pilot'}}]},
                'scopeSpans': [{'scope': {'name': 'acp.agento11y.snapshot', 'version': '0.1.0'},
                                'spans': rows}]}]}
