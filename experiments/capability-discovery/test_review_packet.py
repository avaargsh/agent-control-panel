import hashlib
import json
import unittest

from review_packet import packet, review


def pack(value):
    raw = json.dumps(value, sort_keys=True, separators=(',', ':')).encode()
    return raw, hashlib.sha256(raw).hexdigest()


def fixture():
    pairs = []
    for cid, description, label, kind in [('a', 'invoice', 1, 'positive'),
                                          ('b', 'latency', 0, 'hard_negative')]:
        pairs.append(dict(query='bill', capability_description=description, label=label,
                          provenance=[dict(task_id='p', capability_id=cid, tenant='t',
                                           effect='read_only', kind=kind, rank=1 if label else 2,
                                           logit=2.0 if label else -1.0)]))
    return dict(schema='acp.discovery-training-candidates.v1',
                evidence_kind='synthetic_dev_training_candidates_review_required',
                training_approved=False, source_split='dev',
                label_policy='synthetic_closed_world_requires_owner_review',
                dataset_sha256='a'*64, report_sha256='b'*64, corpus_sha256='c'*64,
                model_id='fixture', model_revision='v1', pairs=pairs,
                counts=dict(positive=1, hard_negative=1, no_answer_negative=0,
                            unretrieved_positive=0, positive_outranked_tasks=0,
                            no_answer_tasks_with_candidates=0, unique_text_pairs=2,
                            source_occurrences=2, unique_positive=1, unique_negative=1))


class ReviewPacketTests(unittest.TestCase):
    def setUp(self):
        self.candidates = pack(fixture())
        self.packet = packet(self.candidates)
        self.bundle = pack(self.packet)
        self.decisions = dict(schema='acp.discovery-review-decisions.v1',
                              packet_sha256=self.bundle[1], reviewer='fixture-owner',
                              decisions=[dict(pair_id=row['pair_id'], action='confirm',
                                              label=row['proposed_label'], reason='fixture review')
                                         for row in self.packet['rows']])

    def test_pending_packet_is_deterministic(self):
        self.assertEqual(self.packet, packet(self.candidates))
        self.assertEqual(len(self.packet['rows']), 2)
        self.assertTrue(all(r['status'] == 'PENDING' for r in self.packet['rows']))
        self.assertFalse(self.packet['training_approved'])

    def test_complete_review_still_requires_authority(self):
        result = review(self.candidates, self.bundle, pack(self.decisions))
        self.assertEqual(result['status'], 'HOLD_UNVERIFIED_REVIEWER')
        self.assertFalse(result['training_approved'])
        self.assertEqual(result['counts']['confirmed'], 2)
        self.assertEqual(result['counts']['pending'], 0)

    def test_partial_and_relabel_discard(self):
        self.decisions['decisions'].pop()
        result = review(self.candidates, self.bundle, pack(self.decisions))
        self.assertEqual(result['status'], 'HOLD_PENDING_REVIEW')
        self.assertEqual(result['counts']['pending'], 1)
        self.decisions['decisions'] = [dict(pair_id=row['pair_id'], action='discard' if i else 'relabel',
                                           label=None if i else 1-row['proposed_label'], reason='ambiguous')
                                       for i,row in enumerate(self.packet['rows'])]
        result = review(self.candidates, self.bundle, pack(self.decisions))
        self.assertEqual(result['counts']['relabeled'], 1)
        self.assertEqual(result['counts']['discarded'], 1)
        self.assertFalse(result['training_approved'])

    def test_duplicate_unknown_and_invalid_decisions_rejected(self):
        original = self.decisions['decisions'][0]
        for decisions in ([original, original], [dict(original, pair_id='bad')],
                          [dict(original, label=True)], [dict(original, reason=' ')],
                          [dict(original, action='confirm', label=1-original['label'])]):
            with self.subTest(decisions=decisions), self.assertRaises(ValueError):
                review(self.candidates, self.bundle, pack(dict(self.decisions, decisions=decisions)))

    def test_tampered_packet_or_review_binding_rejected(self):
        packet_value = json.loads(self.bundle[0])
        packet_value['rows'][0]['proposed_label'] ^= 1
        changed = pack(packet_value)
        with self.assertRaises(ValueError):
            review(self.candidates, changed, pack(dict(self.decisions, packet_sha256=changed[1])))
        with self.assertRaises(ValueError):
            review(self.candidates, self.bundle, pack(dict(self.decisions, packet_sha256='0'*64)))

    def test_heldout_or_already_approved_candidates_rejected(self):
        for changes in (dict(source_split='holdout'), dict(training_approved=True),
                        dict(counts=dict(fixture()['counts'], unique_text_pairs=1))):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                packet(pack(dict(fixture(), **changes)))
