"""Editable CSV review worksheet; import never confers reviewer authority."""
import argparse
import csv
import io
from pathlib import Path

from review_packet import LIMIT, canonical, packet, review, sha, unpack

FIXED = ('packet_sha256', 'pair_id', 'query', 'capability_description', 'proposed_label', 'provenance')
EDITABLE = ('action', 'reviewed_label', 'reason')
FIELDS = FIXED + EDITABLE


def safe_cell(value):
    # Preserve display text while preventing spreadsheet formula evaluation.
    if value.startswith(('\t', '\r', '\n')) or value.lstrip().startswith(('=', '+', '-', '@')):
        return "'" + value
    return value


def expected_rows(candidates, packet_bundle):
    supplied = unpack(packet_bundle)
    if canonical(supplied) != canonical(packet(candidates)):
        raise ValueError('packet does not match candidate replay')
    return {row['pair_id']: dict(packet_sha256=packet_bundle[1], pair_id=row['pair_id'],
                                query=safe_cell(row['query']),
                                capability_description=safe_cell(row['capability_description']),
                                proposed_label=str(row['proposed_label']),
                                provenance=canonical(row['provenance']).decode('utf-8'))
            for row in supplied['rows']}


def export_csv(candidates, packet_bundle):
    rows = expected_rows(candidates, packet_bundle)
    stream = io.StringIO(newline='')
    writer = csv.DictWriter(stream, fieldnames=FIELDS)
    writer.writeheader()
    for pair_id in sorted(rows):
        writer.writerow(rows[pair_id])
    raw = stream.getvalue().encode('utf-8-sig')
    if len(raw) > LIMIT:
        raise ValueError('worksheet exceeds size limit')
    return raw


def import_csv(candidates, packet_bundle, raw, reviewer):
    expected = expected_rows(candidates, packet_bundle)
    if type(raw) is not bytes or len(raw) > LIMIT:
        raise ValueError('bounded worksheet bytes required')
    reader = csv.DictReader(io.StringIO(raw.decode('utf-8-sig'), newline=''), strict=True)
    if tuple(reader.fieldnames or ()) != FIELDS:
        raise ValueError('unexpected worksheet columns')
    seen, decisions = set(), []
    for row in reader:
        if set(row) != set(FIELDS) or any(v is None for v in row.values()):
            raise ValueError('malformed worksheet row')
        pair_id = row['pair_id']
        if pair_id in seen or pair_id not in expected:
            raise ValueError('unknown or duplicate worksheet row')
        if any(row[key] != expected[pair_id][key] for key in FIXED):
            raise ValueError('fixed worksheet cell changed')
        seen.add(pair_id)
        action, chosen, reason = (row[key].strip() for key in EDITABLE)
        if not any((action, chosen, reason)):
            continue
        if action not in ('confirm', 'relabel', 'discard') or not reason or len(reason) > 4096:
            raise ValueError('explicit action and bounded reason required')
        if (action == 'discard' and chosen != '') or (action != 'discard' and chosen not in ('0', '1')):
            raise ValueError('invalid reviewed label')
        decisions.append(dict(pair_id=pair_id, action=action, label=None if action == 'discard' else int(chosen), reason=reason))
    if seen != expected.keys():
        raise ValueError('incomplete worksheet coverage')
    result = dict(schema='acp.discovery-review-decisions.v1', packet_sha256=packet_bundle[1],
                  reviewer=reviewer, decisions=sorted(decisions, key=lambda row: row['pair_id']))
    encoded = canonical(result)
    status = review(candidates, packet_bundle, (encoded, sha(encoded)))
    return result, status


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    for command in ('export', 'import'):
        p = sub.add_parser(command)
        for name in ('candidates', 'packet'):
            p.add_argument('--' + name, type=Path, required=True)
            p.add_argument('--' + name + '-sha256', required=True)
        p.add_argument('--csv', type=Path, required=True)
        if command == 'import':
            p.add_argument('--reviewer', required=True)
            p.add_argument('--output-dir', type=Path, required=True)
    args = parser.parse_args()
    def read(path):
        with path.open('rb') as stream:
            return stream.read(LIMIT + 1)
    candidates = read(args.candidates), args.candidates_sha256
    bundle = read(args.packet), args.packet_sha256
    if args.command == 'export':
        with args.csv.open('xb') as stream:
            stream.write(export_csv(candidates, bundle))
    else:
        decisions, status = import_csv(candidates, bundle, read(args.csv), args.reviewer)
        args.output_dir.mkdir(exist_ok=False)
        for name, value in [('decisions.json', decisions), ('status.json', status)]:
            raw = canonical(value)
            (args.output_dir / name).write_bytes(raw)
            print(name, sha(raw))


if __name__ == '__main__':
    main()
