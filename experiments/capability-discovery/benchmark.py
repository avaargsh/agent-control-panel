"""Run a frozen public synthetic dev fixture; no live authority or model calls."""
import argparse
import hashlib
import json
from pathlib import Path

from discovery import Capability, check_k, evaluate, rank

MAX_BYTES = 1024 * 1024


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON key')
        result[key] = value
    return result


def exact_fields(obj, names):
    if type(obj) is not dict or set(obj) != set(names.split()):
        raise ValueError('unexpected or missing fields')


def text(value):
    if type(value) is not str or not value.strip():
        raise ValueError('nonempty string required')
    return value


def run(raw, expected_sha256):
    if type(raw) is not bytes or len(raw) > MAX_BYTES:
        raise ValueError('bounded bytes required')
    digest = hashlib.sha256(raw).hexdigest()
    if digest != expected_sha256:
        raise ValueError('dataset digest mismatch')
    try:
        data = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_object)
    except (UnicodeError, RecursionError) as exc:
        raise ValueError('invalid dataset encoding or nesting') from exc
    exact_fields(data, 'schema split k corpus tasks')
    if data['schema'] != 'acp.discovery-benchmark.v1' or data['split'] != 'dev':
        raise ValueError('only public synthetic dev fixtures supported')
    k = data['k']
    check_k(k)
    for name in ('corpus', 'tasks'):
        if type(data[name]) is not list or not data[name]:
            raise ValueError('nonempty corpus and tasks required')
    corpus = {}
    for row in data['corpus']:
        exact_fields(row, 'id tenant effect description active')
        for name in ('id', 'tenant', 'effect', 'description'):
            text(row[name])
        if row['id'] in corpus or type(row['active']) is not bool:
            raise ValueError('duplicate capability or invalid active flag')
        corpus[row['id']] = Capability(**row)
    labels, predictions, eligible_counts = {}, {}, {}
    for task in data['tasks']:
        exact_fields(task, 'id tenant effect query relevant')
        for name in ('id', 'tenant', 'effect', 'query'):
            text(task[name])
        task_id = task['id']
        if task_id in labels or type(task['relevant']) is not list:
            raise ValueError('duplicate task or invalid labels')
        relevant = [text(x) for x in task['relevant']]
        eligible = {c.id for c in corpus.values() if c.tenant == task['tenant']
                    and c.effect == task['effect'] and c.active}
        if len(relevant) != len(set(relevant)) or not set(relevant) <= eligible:
            raise ValueError('duplicate or out-of-scope ground truth')
        labels[task_id] = set(relevant)
        predictions[task_id] = rank(corpus.values(), task['query'], task['tenant'], task['effect'], k)
        eligible_counts[task_id] = len(eligible)
    return {'evidence_kind': 'synthetic_dev_only', 'dataset_sha256': digest,
            'algorithm': 'distinct_token_overlap_v1', 'k': k,
            'predictions': predictions, 'eligible_counts': eligible_counts,
            'metrics': evaluate(labels, predictions, k), 'token_usage': None}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dataset', type=Path, required=True)
    parser.add_argument('--expected-sha256', required=True)
    args = parser.parse_args()
    with args.dataset.open('rb') as stream:
        raw = stream.read(MAX_BYTES + 1)
    print(json.dumps(run(raw, args.expected_sha256), sort_keys=True, ensure_ascii=False))


if __name__ == '__main__':
    main()
