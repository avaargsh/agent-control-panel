import csv
import io
import unittest

from review_packet import packet
from test_review_packet import fixture, pack
from review_csv import export_csv, import_csv


class ReviewCSVTests(unittest.TestCase):
    def setUp(self):
        self.candidates = pack(fixture())
        self.packet = pack(packet(self.candidates))
        self.raw = export_csv(self.candidates, self.packet)

    def edited(self, change):
        reader = csv.DictReader(io.StringIO(self.raw.decode('utf-8-sig')))
        rows = list(reader)
        change(rows)
        stream = io.StringIO(newline='')
        writer = csv.DictWriter(stream, fieldnames=reader.fieldnames)
        writer.writeheader()
        writer.writerows(rows)
        return stream.getvalue().encode('utf-8-sig')

    def test_blank_roundtrip_holds(self):
        self.assertEqual(self.raw, export_csv(self.candidates, self.packet))
        decisions, status = import_csv(self.candidates, self.packet, self.raw, 'owner')
        self.assertEqual(decisions['decisions'], [])
        self.assertEqual(status['counts']['pending'], 2)
        self.assertFalse(status['training_approved'])

    def test_confirm_relabel_and_reorder(self):
        def edit(rows):
            rows[0].update(action='confirm', reviewed_label=rows[0]['proposed_label'], reason='checked')
            rows[1].update(action='relabel', reviewed_label=str(1-int(rows[1]['proposed_label'])), reason='corrected')
            rows.reverse()
        decisions, status = import_csv(self.candidates, self.packet, self.edited(edit), 'owner')
        self.assertEqual(len(decisions['decisions']), 2)
        self.assertEqual(status['status'], 'HOLD_UNVERIFIED_REVIEWER')
        self.assertEqual(status['counts']['relabeled'], 1)

    def test_discard_and_partial_rejected(self):
        _, status = import_csv(self.candidates, self.packet, self.edited(lambda r: r[0].update(action='discard', reason='ambiguous')), 'owner')
        self.assertEqual(status['counts']['discarded'], 1)
        with self.assertRaises(ValueError):
            import_csv(self.candidates, self.packet, self.edited(lambda r: r[0].update(reason='partial')), 'owner')

    def test_fixed_columns_and_coverage(self):
        for change in (lambda r: r[0].update(query='other'), lambda r: r.pop(), lambda r: r.append(r[0]), lambda r: r[0].update(packet_sha256='wrong')):
            with self.subTest(change=change), self.assertRaises(ValueError):
                import_csv(self.candidates, self.packet, self.edited(change), 'owner')

    def test_formula_text_is_escaped(self):
        data = fixture()
        data['pairs'][0]['query'] = '=1+1'
        candidates = pack(data)
        bundle = pack(packet(candidates))
        raw = export_csv(candidates, bundle)
        self.assertIn("'=1+1", raw.decode('utf-8-sig'))
        _, status = import_csv(candidates, bundle, raw, 'owner')
        self.assertEqual(status['counts']['pending'], 2)
