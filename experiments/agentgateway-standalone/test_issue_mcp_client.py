import json
import unittest

import issue_mcp_client as probe


class IssueMCPClientTest(unittest.TestCase):
    def setUp(self):
        self.digest = 'sha256:' + 'a'*64
        self.snapshot = dict(schema=probe.SCHEMA, issue_url=probe.ISSUE_URL, issue_id=probe.ISSUE_ID,
                             issue_snapshot_digest=self.digest, updated_at='2026-01-01T00:00:00Z')

    def test_exact_public_selectors(self):
        self.assertEqual(probe.selectors(probe.ISSUE_URL, self.digest), {'issue_url':probe.ISSUE_URL,'digest':self.digest})
        for url, digest in ((probe.ISSUE_URL+'?x=1',self.digest), ('https://github.com/private/repo/issues/1',self.digest),
                            (probe.ISSUE_URL,'sha256:'+'A'*64), (probe.ISSUE_URL,None)):
            with self.subTest(url=url,digest=digest), self.assertRaises(ValueError):
                probe.selectors(url,digest)

    def test_exact_loopback_route(self):
        self.assertEqual(probe.route('http://127.0.0.1:12345/mcp'), 'http://127.0.0.1:12345/mcp')
        for url in ('http://localhost:12345/mcp', 'http://127.0.0.1:12345/mcp?x=1', 'http://u@127.0.0.1:12345/mcp',
                    'https://127.0.0.1:12345/mcp', 'http://127.0.0.1:12345/mcp/', 'http://127.0.0.1:012345/mcp'):
            with self.subTest(url=url), self.assertRaises(ValueError):
                probe.route(url)

    def test_snapshot_projection_and_denials(self):
        self.assertEqual(probe.project_snapshot(json.dumps(self.snapshot),self.digest), {'issue_snapshot_digest':self.digest})
        for change in ({'issue_id':1}, {'issue_url':'other'}, {'schema':'other'}, {'issue_snapshot_digest':'sha256:'+'b'*64},
                       {'updated_at':''}, {'private_body':'not allowed'}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                probe.project_snapshot(json.dumps(self.snapshot|change),self.digest)
        with self.assertRaises(ValueError):
            probe.project_snapshot(json.dumps(self.snapshot).replace('"issue_id":', '"issue_id": 1, "issue_id":'),self.digest)
        with self.assertRaises(ValueError):
            probe.project_snapshot(' '*4097,self.digest)
