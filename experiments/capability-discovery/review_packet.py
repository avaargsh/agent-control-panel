"""Offline review preparation; a reviewer name is never proof of authority."""
import argparse
import hashlib
import json
import math
import re
from pathlib import Path

LIMIT = 64 * 1024 * 1024


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=False, allow_nan=False).encode('utf-8')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON key')
        result[key] = value
    return result


def unpack(bundle):
    raw, digest = bundle
    if type(raw) is not bytes or len(raw) > LIMIT or sha(raw) != digest:
        raise ValueError('artifact digest or size mismatch')
    return json.loads(raw.decode('utf-8'), object_pairs_hook=unique)


def fields(value, names):
    if type(value) is not dict or value.keys() != set(names.split()):
        raise ValueError('unexpected or missing fields')


def text(value):
    if type(value) is not str or not value.strip():
        raise ValueError('nonempty string required')
    return value


def label(value):
    if type(value) is not int or value not in (0, 1):
        raise ValueError('binary integer label required')
    return value


def packet(candidates):
    data = unpack(candidates)
    fields(data, 'schema evidence_kind training_approved source_split label_policy dataset_sha256 report_sha256 corpus_sha256 model_id model_revision counts pairs')
    if (data['schema'] != 'acp.discovery-training-candidates.v1'
            or data['evidence_kind'] != 'synthetic_dev_training_candidates_review_required'
            or data['training_approved'] is not False or data['source_split'] != 'dev'
            or data['label_policy'] != 'synthetic_closed_world_requires_owner_review'):
        raise ValueError('unapproved synthetic Dev candidates required')
    for key in ('dataset_sha256', 'report_sha256', 'corpus_sha256'):
        if not re.fullmatch(r'[a-f0-9]{64}', text(data[key])):
            raise ValueError('invalid source digest')
    text(data['model_id'])
    text(data['model_revision'])
    if type(data['pairs']) is not list or not 1 <= len(data['pairs']) <= 100000:
        raise ValueError('bounded nonempty pairs required')
    rows, seen, occurrences = [], set(), set()
    counts = dict(positive=0, hard_negative=0, no_answer_negative=0,
                  unretrieved_positive=0, unique_positive=0, unique_negative=0)
    for row in data['pairs']:
        fields(row, 'query capability_description label provenance')
        query, desc = text(row['query']), text(row['capability_description'])
        proposed = label(row['label'])
        pair_id = sha(canonical([query, desc]))
        if pair_id in seen:
            raise ValueError('duplicate text pair')
        seen.add(pair_id)
        counts['unique_positive' if proposed else 'unique_negative'] += 1
        if type(row['provenance']) is not list or not row['provenance']:
            raise ValueError('missing pair provenance')
        for source in row['provenance']:
            fields(source, 'task_id capability_id tenant effect kind rank logit')
            key = tuple(text(source[name]) for name in ('task_id', 'capability_id', 'tenant', 'effect'))
            if key in occurrences:
                raise ValueError('duplicate source occurrence')
            occurrences.add(key)
            kind = source['kind']
            if kind not in (('positive',) if proposed else ('hard_negative', 'no_answer_negative')):
                raise ValueError('label provenance mismatch')
            counts[kind] += 1
            rank, logit = source['rank'], source['logit']
            if rank is None:
                if not proposed or logit is not None:
                    raise ValueError('invalid unscored pair')
                counts['unretrieved_positive'] += 1
            elif (type(rank) is not int or not 1 <= rank <= 100 or type(logit) not in (int, float)
                  or not -1e6 <= logit <= 1e6 or not math.isfinite(logit)):
                raise ValueError('invalid score or rank')
        rows.append(dict(pair_id=pair_id, query=query, capability_description=desc,
                         proposed_label=proposed, provenance=row['provenance'], status='PENDING'))
    counts.update(unique_text_pairs=len(rows), source_occurrences=len(occurrences))
    fields(data['counts'], 'positive hard_negative no_answer_negative unretrieved_positive positive_outranked_tasks no_answer_tasks_with_candidates unique_text_pairs source_occurrences unique_positive unique_negative')
    if any(type(v) is not int or v < 0 for v in data['counts'].values()) or any(data['counts'][k] != v for k,v in counts.items()):
        raise ValueError('candidate count mismatch')
    return dict(schema='acp.discovery-review-packet.v1', evidence_kind='review_required_unattested',
                candidates_sha256=candidates[1], dataset_sha256=data['dataset_sha256'],
                report_sha256=data['report_sha256'], training_approved=False,
                rows=sorted(rows, key=lambda row: row['pair_id']))


def review(candidates, packet_bundle, decisions_bundle):
    expected = packet(candidates)
    supplied = unpack(packet_bundle)
    if canonical(supplied) != canonical(expected):
        raise ValueError('packet does not match candidate replay')
    decisions = unpack(decisions_bundle)
    fields(decisions, 'schema packet_sha256 reviewer decisions')
    if (decisions['schema'] != 'acp.discovery-review-decisions.v1'
            or decisions['packet_sha256'] != packet_bundle[1]):
        raise ValueError('review packet binding mismatch')
    text(decisions['reviewer'])
    rows = {row['pair_id']: row for row in expected['rows']}
    if type(decisions['decisions']) is not list or len(decisions['decisions']) > len(rows):
        raise ValueError('invalid decision coverage')
    seen = set()
    counts = dict(confirmed=0, relabeled=0, discarded=0, pending=len(rows))
    for decision in decisions['decisions']:
        fields(decision, 'pair_id action label reason')
        pair_id = text(decision['pair_id'])
        if pair_id not in rows or pair_id in seen:
            raise ValueError('unknown or duplicate decision')
        seen.add(pair_id)
        text(decision['reason'])
        action = decision['action']
        if action == 'discard':
            if decision['label'] is not None:
                raise ValueError('discard requires null label')
            counts['discarded'] += 1
        elif action in ('confirm', 'relabel'):
            same = label(decision['label']) == rows[pair_id]['proposed_label']
            if same != (action == 'confirm'):
                raise ValueError('decision inconsistent with proposed label')
            counts['confirmed' if same else 'relabeled'] += 1
        else:
            raise ValueError('unknown review action')
        counts['pending'] -= 1
    return dict(schema='acp.discovery-review-status.v1',
                status='HOLD_PENDING_REVIEW' if counts['pending'] else 'HOLD_UNVERIFIED_REVIEWER',
                training_approved=False, reviewer_authority='unverified', reviewer=decisions['reviewer'],
                candidates_sha256=candidates[1], packet_sha256=packet_bundle[1],
                decisions_sha256=decisions_bundle[1], counts=counts)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    for command in ('packet', 'review'):
        sub = commands.add_parser(command)
        for name in (('candidates',) if command == 'packet' else ('candidates', 'packet', 'decisions')):
            sub.add_argument('--' + name, type=Path, required=True)
            sub.add_argument('--' + name + '-sha256', required=True)
    args = parser.parse_args()
    def bundle(name):
        with getattr(args, name).open('rb') as stream:
            return stream.read(LIMIT + 1), getattr(args, name + '_sha256')
    result = packet(bundle('candidates')) if args.command == 'packet' else review(
        bundle('candidates'), bundle('packet'), bundle('decisions'))
    print(canonical(result).decode('utf-8'))


if __name__ == '__main__':
    main()
