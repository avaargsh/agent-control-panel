import base64
import copy
import json
import unittest
import urllib.error
import urllib.request

from backend_lab import verify, ids, NoRedirect


class BackendReadbackTest(unittest.TestCase):
    def setUp(self):
        # Independent wire fixture: verification must not rely on the producer.
        trace = base64.b64encode(bytes.fromhex('01' * 16)).decode()
        def span(span_id, name, attrs):
            return {'traceId': trace, 'spanId': base64.b64encode(bytes.fromhex(span_id * 8)).decode(),
                    'name': name, 'attributes': [
                        {'key': 'acp.observation.' + k, 'value': v} for k, v in attrs.items()]}
        self.request = {'resourceSpans': [{'scopeSpans': [{'spans': [
            span('02', 'external.generation.snapshot', {
                'input_tokens': {'stringValue': '0'},
                'tool_call_refs': {'arrayValue': {'values': [{'stringValue': 'a' * 64}]}}}),
            span('03', 'external.tool_execution.snapshot', {'failed': {'boolValue': True}})
        ]}]}]}
        tid, expected = ids(self.request)
        self.actual = copy.deepcopy(list(expected.values()))
        for sid, row in zip(expected, self.actual):
            row['traceId'], row['spanId'] = tid, sid
        self.body = {'result': {'resourceSpans': [
            {'scopeSpans': [{'spans': self.actual}]}]}}

    def attr(self, name):
        return next(a for a in self.actual[0]['attributes']
                    if a['key'] == 'acp.observation.' + name)

    def test_exact_readback(self):
        verify(self.body, self.request)

    def test_exact_json_string_array_normalization(self):
        attr = self.attr('tool_call_refs')
        values = [v['stringValue'] for v in attr['value']['arrayValue']['values']]
        attr['value'] = {'stringValue': json.dumps(values)}
        verify(self.body, self.request)

    def test_reject_dropped_or_changed_call_refs(self):
        attr = self.attr('tool_call_refs')
        for value in ({'arrayValue': {'values': []}}, {'stringValue': '[]'},
                      {'stringValue': 'not valid JSON'}, {'stringValue': '"fake"'}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                attr['value'] = value
                verify(self.body, self.request)
        self.actual[0]['attributes'].remove(attr)
        with self.assertRaises(ValueError):
            verify(self.body, self.request)

    def test_reject_extra_and_duplicate_attributes(self):
        for extra in ({'key': 'acp.observation.total_tokens', 'value': {'stringValue': '0'}},
                      {'key': 'prompt', 'value': {'stringValue': 'not-allowlisted'}},
                      copy.deepcopy(self.attr('input_tokens'))):
            with self.subTest(key=extra['key']), self.assertRaises(ValueError):
                self.actual[0]['attributes'].append(extra)
                try:
                    verify(self.body, self.request)
                finally:
                    self.actual[0]['attributes'].pop()

    def test_reject_redirect_before_following(self):
        req = urllib.request.Request('https://127.0.0.1:17686/api/v3/traces/fixture')
        with self.assertRaises(urllib.error.HTTPError):
            NoRedirect().redirect_request(req, None, 302, 'Found', {}, 'https://example.invalid/')

    def test_reject_bool_reencoded_as_number(self):
        self.actual[1]['attributes'][0]['value'] = {'boolValue': 1}
        with self.assertRaises(ValueError):
            verify(self.body, self.request)

    def test_unknown_key_diagnostic_shows_escaped_key_without_value(self):
        self.actual[1]['attributes'].append({
            'key': 'unexpected key\n', 'value': {'stringValue': 'must-not-log-this-value'}})
        with self.assertRaises(ValueError) as error:
            verify(self.body, self.request)
        self.assertIn('unexpected key', str(error.exception))
        self.assertIn('\\n', str(error.exception))
        self.assertNotIn('must-not-log-this-value', str(error.exception))

    def test_reject_mutated_scalar(self):
        self.attr('input_tokens')['value'] = {'stringValue': '1'}
        with self.assertRaises(ValueError):
            verify(self.body, self.request)


if __name__ == '__main__':
    unittest.main()
