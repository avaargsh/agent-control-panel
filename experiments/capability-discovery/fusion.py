"""Scoped lexical fusion experiment; not semantic embeddings or authorization."""
import argparse
import json
import re
import unicodedata
from collections import defaultdict
from fractions import Fraction
from pathlib import Path

from benchmark import MAX_BYTES
from bm25 import compare as compare_bm25
from discovery import Capability, check_k, evaluate

RRF_CONSTANT = 60
HAN_RUN = re.compile(r'[\u3400-\u9fff]+(?:\s+[\u3400-\u9fff]+)*')


def fuse(sources, eligible, k):
    """Equal-weight reciprocal rank fusion; reject invalid input before return."""
    check_k(k)
    if type(sources) is not dict or not 1 <= len(sources) <= 16:
        raise ValueError('explicit bounded source mapping required')
    scores = defaultdict(Fraction)
    for name, ranked in sources.items():
        if type(name) is not str or not name.strip():
            raise ValueError('nonempty source name required')
        if type(ranked) not in (list, tuple) or len(ranked) > 100:
            raise ValueError('bounded ranked sequence required')
        seen = set()
        for position, cid in enumerate(ranked, 1):
            if type(cid) is not str or cid not in eligible or cid in seen:
                raise ValueError('invalid, duplicate or out-of-scope candidate')
            seen.add(cid)
            scores[cid] += Fraction(1, RRF_CONSTANT + position)
    return sorted(scores, key=lambda cid: (-scores[cid], cid))[:k]


def han_bigrams(text):
    """Basic Han block bigrams, ignoring spaces inside a Han run."""
    result = set()
    for run in HAN_RUN.findall(unicodedata.normalize('NFKC', text)):
        chars = ''.join(run.split())
        result.update(chars[i:i + 2] for i in range(len(chars) - 1))
    return result


def han_rank(corpus, query, tenant, effect, k):
    check_k(k)
    if not tenant or not effect:
        raise ValueError('explicit scope required')
    query_terms = han_bigrams(query)
    seen, scores = set(), {}
    for cap in corpus:
        if not cap.id or cap.id in seen:
            raise ValueError('empty or duplicate capability ID')
        seen.add(cap.id)
        if cap.tenant != tenant or cap.effect != effect or cap.active is not True:
            continue
        words = han_bigrams(cap.description)
        overlap = len(query_terms & words)
        if overlap:
            scores[cap.id] = Fraction(overlap, len(query_terms | words))
    return sorted(scores, key=lambda cid: (-scores[cid], cid))[:k]


def compare(raw, expected_sha256):
    paired = compare_bm25(raw, expected_sha256)
    baseline = paired['baseline']
    data = json.loads(raw)
    corpus = [Capability(**row) for row in data['corpus']]
    labels = {task['id']: set(task['relevant']) for task in data['tasks']}
    predictions = {'lexical': baseline['predictions'], 'bm25': paired['bm25']['predictions'],
                   'han_bigram': {}, 'rrf': {}}
    k = data['k']
    for task in data['tasks']:
        tid = task['id']
        eligible = {c.id for c in corpus if c.tenant == task['tenant']
                    and c.effect == task['effect'] and c.active is True}
        han = han_rank(corpus, task['query'], task['tenant'], task['effect'], k)
        predictions['han_bigram'][tid] = han
        predictions['rrf'][tid] = fuse({'bm25': predictions['bm25'][tid], 'han': han}, eligible, k)
        for arm in predictions.values():
            if not set(arm[tid]) <= eligible:
                raise ValueError('out-of-scope prediction')
    return {'evidence_kind': 'synthetic_dev_lexical_fusion_only',
            'dataset_sha256': baseline['dataset_sha256'], 'k': k,
            'rrf_constant': RRF_CONSTANT, 'methods': {
                name: {'predictions': ranked, 'metrics': evaluate(labels, ranked, k),
                       'token_usage': None} for name, ranked in predictions.items()}}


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
