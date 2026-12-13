"""Scoped offline BM25 baseline; no authorization or model calls."""
import argparse
import json
import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

from benchmark import MAX_BYTES, run
from discovery import Capability, check_k, evaluate, tokens

K1 = 1.2
B = 0.75


@dataclass(frozen=True)
class Index:
    postings: dict
    lengths: dict
    avgdl: float
    eligible_count: int


@dataclass(frozen=True)
class Result:
    ids: tuple
    postings_visited: int
    matched_candidates: int


def build(corpus, tenant, effect):
    if not tenant or not effect:
        raise ValueError('explicit scope required')
    seen, lengths = set(), {}
    postings = defaultdict(list)
    for cap in corpus:
        if not cap.id or cap.id in seen:
            raise ValueError('empty or duplicate capability ID')
        seen.add(cap.id)
        if cap.tenant != tenant or cap.effect != effect or cap.active is not True:
            continue
        counts = Counter(re.findall(r'\w+', cap.description.casefold()))
        lengths[cap.id] = sum(counts.values())
        for term, freq in counts.items():
            postings[term].append((cap.id, freq))
    n = len(lengths)
    return Index({term: tuple(sorted(rows)) for term, rows in postings.items()},
                 lengths, sum(lengths.values()) / n if n else 0.0, n)


def search(index, query, k):
    check_k(k)
    scores = defaultdict(float)
    visited = 0
    for term in sorted(tokens(query)):
        rows = index.postings.get(term, ())
        if not rows:
            continue
        df = len(rows)
        idf = math.log1p((index.eligible_count - df + 0.5) / (df + 0.5))
        for cid, tf in rows:
            visited += 1
            norm = K1 * (1 - B + B * index.lengths[cid] / index.avgdl)
            scores[cid] += idf * tf * (K1 + 1) / (tf + norm)
    ranked = sorted(scores, key=lambda cid: (-scores[cid], cid))[:k]
    return Result(tuple(ranked), visited, len(scores))


def compare(raw, expected_sha256):
    baseline = run(raw, expected_sha256)
    data = json.loads(raw)
    corpus = [Capability(**row) for row in data['corpus']]
    indices, labels, predictions, trials = {}, {}, {}, {}
    for task in data['tasks']:
        scope = task['tenant'], task['effect']
        if scope not in indices:
            indices[scope] = build(corpus, *scope)
        index = indices[scope]
        tid = task['id']
        if index.eligible_count != baseline['eligible_counts'][tid]:
            raise ValueError('eligible corpus mismatch')
        result = search(index, task['query'], data['k'])
        labels[tid] = set(task['relevant'])
        predictions[tid] = list(result.ids)
        trials[tid] = {'postings_visited': result.postings_visited,
                       'matched_candidates': result.matched_candidates}
    return {'baseline': baseline, 'bm25': {
        'algorithm': 'bm25_okapi_v1', 'k1': K1, 'b': B,
        'predictions': predictions, 'trials': trials,
        'metrics': evaluate(labels, predictions, data['k']), 'token_usage': None}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dataset', type=Path, required=True)
    parser.add_argument('--expected-sha256', required=True)
    args = parser.parse_args()
    with args.dataset.open('rb') as stream:
        raw = stream.read(MAX_BYTES + 1)
    print(json.dumps(compare(raw, args.expected_sha256), sort_keys=True, ensure_ascii=False))


if __name__ == '__main__':
    main()
