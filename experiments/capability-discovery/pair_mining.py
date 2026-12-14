"""Mine review-required synthetic Dev relevance pairs; never train on held-out data."""
import argparse
import json
from pathlib import Path

from abstention import MAX_REPORT_BYTES, number
from benchmark import MAX_BYTES, text
from calibration import canonical, partition, unpack
from discovery import evaluate


def mine(dataset, report_bundle):
    data, corpus, labels, tasks, _, corpus_sha = partition(dataset, 'dev')
    report = unpack(report_bundle, MAX_REPORT_BYTES)
    if (type(report) is not dict
            or report.get('evidence_kind') != 'public_dev_reranker_diagnostic_only'
            or report.get('dataset_sha256') != dataset[1]
            or type(report.get('k')) is not int or report['k'] != data['k']
            or report.get('score_kind') != 'raw_logit_not_probability'
            or 'selected_threshold' not in report or report['selected_threshold'] is not None):
        raise ValueError('expected unfiltered Dev reranker report')
    text(report['model_id'])
    text(report['model_revision'])
    ranked = report['reranked']['predictions']
    scores = report['scores']
    if (type(ranked) is not dict or type(scores) is not dict
            or ranked.keys() != tasks.keys() or scores.keys() != tasks.keys()):
        raise ValueError('exact task coverage required')
    counts = dict(positive=0, hard_negative=0, no_answer_negative=0,
                  unretrieved_positive=0, positive_outranked_tasks=0,
                  no_answer_tasks_with_candidates=0)
    pairs = {}
    for tid in sorted(tasks):
        task, relevant = tasks[tid], labels[tid]
        ids, values = ranked[tid], scores[tid]
        if (type(ids) is not list or len(ids) > data['k']
                or any(type(cid) is not str for cid in ids)
                or len(set(ids)) != len(ids) or type(values) is not dict
                or values.keys() != set(ids)):
            raise ValueError('invalid scored candidate coverage')
        eligible = {cid for cid, cap in corpus.items()
                    if cap.tenant == task['tenant'] and cap.effect == task['effect']
                    and cap.active is True}
        if not set(ids) <= eligible:
            raise ValueError('candidate outside exact synthetic scope')
        for value in values.values():
            number(value, -1e6, 1e6)
        if ids != sorted(ids, key=lambda cid: -values[cid]):
            raise ValueError('reranked scores not descending')
        if relevant and any(
                values[negative] >= values[positive]
                for negative in ids if negative not in relevant
                for positive in ids if positive in relevant):
            counts['positive_outranked_tasks'] += 1
        if not relevant and ids:
            counts['no_answer_tasks_with_candidates'] += 1
        missing = sorted(relevant - set(ids))
        counts['unretrieved_positive'] += len(missing)
        for cid in ids + missing:
            label = int(cid in relevant)
            kind = ('positive' if label else
                    'hard_negative' if relevant else 'no_answer_negative')
            counts[kind] += 1
            key = task['query'], corpus[cid].description
            if key in pairs and pairs[key]['label'] != label:
                raise ValueError('conflicting labels for identical scorer input')
            pair = pairs.setdefault(key, {'query': key[0], 'capability_description': key[1],
                                          'label': label, 'provenance': []})
            pair['provenance'].append({'task_id': tid, 'capability_id': cid,
                                       'tenant': task['tenant'], 'effect': task['effect'],
                                       'kind': kind, 'rank': ids.index(cid) + 1 if cid in ids else None,
                                       'logit': values.get(cid)})
    if (type(report.get('scored_pairs')) is not int
            or report['scored_pairs'] != sum(map(len, ranked.values()))
            or evaluate(labels, ranked, data['k']) != report['reranked']['metrics']):
        raise ValueError('source report metrics or candidate count mismatch')
    counts['unique_text_pairs'] = len(pairs)
    counts['source_occurrences'] = counts['positive'] + counts['hard_negative'] + counts['no_answer_negative']
    counts['unique_positive'] = sum(row['label'] == 1 for row in pairs.values())
    counts['unique_negative'] = len(pairs) - counts['unique_positive']
    return {'schema': 'acp.discovery-training-candidates.v1',
            'evidence_kind': 'synthetic_dev_training_candidates_review_required',
            'training_approved': False, 'source_split': 'dev',
            'label_policy': 'synthetic_closed_world_requires_owner_review',
            'dataset_sha256': dataset[1], 'report_sha256': report_bundle[1],
            'corpus_sha256': corpus_sha, 'model_id': report['model_id'],
            'model_revision': report['model_revision'], 'counts': counts,
            'pairs': [pairs[key] for key in sorted(pairs)]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('dataset', 'report'):
        parser.add_argument('--' + name, type=Path, required=True)
        parser.add_argument('--' + name + '-sha256', required=True)
    args = parser.parse_args()
    def bundle(path, digest, limit):
        with path.open('rb') as stream:
            return stream.read(limit + 1), digest
    result = mine(bundle(args.dataset, args.dataset_sha256, MAX_BYTES),
                  bundle(args.report, args.report_sha256, MAX_REPORT_BYTES))
    print(canonical(result).decode('utf-8'))


if __name__ == '__main__':
    main()
