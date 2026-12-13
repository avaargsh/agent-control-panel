"""Paired public challenge diagnostics; not independent holdout evidence."""
import argparse
import json
from pathlib import Path

from benchmark import MAX_BYTES
from bm25 import compare as compare_bm25
from discovery import evaluate
from hierarchy import compare as compare_tree

STRATA = ('hard', 'paraphrase', 'cross', 'zh', 'scope', 'absent')


def diagnose(raw, expected_sha256):
    lexical_and_tree = compare_tree(raw, expected_sha256)
    lexical_and_bm25 = compare_bm25(raw, expected_sha256)
    baseline = lexical_and_tree['baseline']
    if baseline != lexical_and_bm25['baseline']:
        raise ValueError('baseline disagreement')
    data = json.loads(raw)
    tasks = {task['id']: task for task in data['tasks']}
    labels = {tid: set(task['relevant']) for tid, task in tasks.items()}
    strata = {kind: [] for kind in STRATA}
    for tid in tasks:
        kind, _, suffix = tid.partition('-')
        if kind not in strata or not suffix:
            raise ValueError('unknown challenge stratum')
        strata[kind].append(tid)
    if not all(strata.values()):
        raise ValueError('missing challenge stratum')
    methods = {'lexical': baseline, 'tree': lexical_and_tree['hierarchy'],
               'bm25': lexical_and_bm25['bm25']}
    report = {'evidence_kind': 'synthetic_challenge_dev_only',
              'dataset_sha256': baseline['dataset_sha256'], 'k': data['k'], 'methods': {}}
    for method, result in methods.items():
        predictions = result['predictions']
        if predictions.keys() != labels.keys():
            raise ValueError('incomplete trial coverage')
        metrics = evaluate(labels, predictions, data['k'])
        if metrics != result['metrics']:
            raise ValueError('metric mismatch')
        details = {}
        for tid, task in tasks.items():
            eligible = {row['id'] for row in data['corpus'] if row['tenant'] == task['tenant']
                        and row['effect'] == task['effect'] and row['active'] is True}
            got = set(predictions[tid])
            if not got <= eligible:
                raise ValueError('out-of-scope prediction')
            relevant = labels[tid]
            missing, extra = sorted(relevant - got), sorted(got - relevant)
            if not relevant:
                outcome = 'false_positive' if got else 'correct_empty'
            elif not got & relevant:
                outcome = 'miss'
            elif missing:
                outcome = 'partial'
            else:
                outcome = 'complete'
            details[tid] = {'retrieved': predictions[tid], 'missing': missing, 'extra': extra,
                            'outcome': outcome, 'truncated': tid in result.get('truncated_tasks', [])}
        report['methods'][method] = {'metrics': metrics, 'tasks': details, 'strata': {
            kind: {'task_count': len(ids), 'metrics': evaluate(
                {tid: labels[tid] for tid in ids}, {tid: predictions[tid] for tid in ids}, data['k'])}
            for kind, ids in strata.items()}, 'token_usage': None}
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dataset', type=Path, required=True)
    parser.add_argument('--expected-sha256', required=True)
    args = parser.parse_args()
    with args.dataset.open('rb') as stream:
        raw = stream.read(MAX_BYTES + 1)
    print(json.dumps(diagnose(raw, args.expected_sha256), sort_keys=True, ensure_ascii=False))


if __name__ == '__main__':
    main()
