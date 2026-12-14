"""Evaluate external dense vectors offline; metadata is not model attestation."""
import argparse
import hashlib
import json
import math
from pathlib import Path

from benchmark import MAX_BYTES, exact_fields, text, unique_object
from discovery import evaluate
from fusion import compare as compare_lexical, fuse

MAX_VECTOR_BYTES = 64 * 1024 * 1024


def normalize(vector, dimension):
    if type(vector) is not list or len(vector) != dimension:
        raise ValueError('vector dimension mismatch')
    values = []
    for value in vector:
        if type(value) not in (float, int):
            raise ValueError('numeric vector required')
        try:
            number = float(value)
        except OverflowError as exc:
            raise ValueError('vector value overflow') from exc
        if not math.isfinite(number):
            raise ValueError('finite vector required')
        values.append(number)
    scale = max(map(abs, values), default=0.0)
    if not scale:
        raise ValueError('zero vector')
    scaled = [value / scale for value in values]
    norm = math.hypot(*scaled)
    return tuple(value / norm for value in scaled)


def load_vectors(raw, digest, dataset_sha256, capability_ids, query_ids):
    if type(raw) is not bytes or len(raw) > MAX_VECTOR_BYTES:
        raise ValueError('bounded vector artifact bytes required')
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError('vector artifact digest mismatch')
    try:
        data = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_object)
    except (UnicodeError, RecursionError) as exc:
        raise ValueError('invalid vector artifact') from exc
    exact_fields(data, 'schema dataset_sha256 model_id model_revision dimension capabilities queries')
    if data['schema'] != 'acp.discovery-vectors.v1' or data['dataset_sha256'] != dataset_sha256:
        raise ValueError('vector artifact dataset binding mismatch')
    text(data['model_id'])
    text(data['model_revision'])
    dimension = data['dimension']
    if type(dimension) is not int or not 1 <= dimension <= 4096:
        raise ValueError('invalid vector dimension')
    normalized = []
    for field, expected in [('capabilities', capability_ids), ('queries', query_ids)]:
        rows = data[field]
        if type(rows) is not dict or rows.keys() != expected:
            raise ValueError('exact vector ID coverage required')
        normalized.append({cid: normalize(vector, dimension) for cid, vector in rows.items()})
    return data, *normalized


def compare(raw, expected_sha256, vectors_raw, vectors_sha256, min_similarity=0.0):
    if type(min_similarity) not in (int, float) or not 0 <= min_similarity <= 1:
        raise ValueError('similarity threshold must be in [0, 1]')
    lexical = compare_lexical(raw, expected_sha256)
    data = json.loads(raw)
    corpus = {row['id']: row for row in data['corpus']}
    tasks = {task['id']: task for task in data['tasks']}
    artifact, docs, queries = load_vectors(vectors_raw, vectors_sha256, expected_sha256,
                                           corpus.keys(), tasks.keys())
    k = data['k']
    labels = {tid: set(task['relevant']) for tid, task in tasks.items()}
    dense, fused, trials = {}, {}, {}
    for tid, task in tasks.items():
        eligible = {cid for cid, row in corpus.items() if row['tenant'] == task['tenant']
                    and row['effect'] == task['effect'] and row['active'] is True}
        scores = {cid: max(-1.0, min(1.0, math.fsum(a * b for a, b in zip(queries[tid], docs[cid]))))
                  for cid in sorted(eligible)}
        ranked = sorted((cid for cid, score in scores.items() if score > min_similarity),
                        key=lambda cid: (-scores[cid], cid))[:k]
        dense[tid] = ranked
        fused[tid] = fuse({'bm25': lexical['methods']['bm25']['predictions'][tid],
                           'han': lexical['methods']['han_bigram']['predictions'][tid],
                           'dense': ranked}, eligible, k)
        trials[tid] = {'eligible_count': len(eligible), 'scores': scores}
    methods = {name: lexical['methods'][name] for name in ('lexical', 'bm25', 'han_bigram')}
    methods['lexical_rrf'] = lexical['methods']['rrf']
    for name, predictions in [('dense', dense), ('rrf', fused)]:
        methods[name] = {'predictions': predictions, 'metrics': evaluate(labels, predictions, k),
                         'token_usage': None}
    return {'evidence_kind': 'external_vector_dev_only', 'vector_provenance': 'unverified_external_vectors',
            'dataset_sha256': expected_sha256, 'vectors_sha256': vectors_sha256,
            'model_id': artifact['model_id'], 'model_revision': artifact['model_revision'],
            'dimension': artifact['dimension'], 'min_similarity': min_similarity,
            'threshold_scope': 'dense_arm_only', 'k': k, 'methods': methods,
            'dense_trials': trials, 'token_usage': None}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dataset', type=Path, required=True)
    parser.add_argument('--expected-sha256', required=True)
    parser.add_argument('--vectors', type=Path, required=True)
    parser.add_argument('--vectors-sha256', required=True)
    parser.add_argument('--min-similarity', type=float, default=0.0)
    args = parser.parse_args()
    with args.dataset.open('rb') as stream:
        raw = stream.read(MAX_BYTES + 1)
    with args.vectors.open('rb') as stream:
        vectors = stream.read(MAX_VECTOR_BYTES + 1)
    print(json.dumps(compare(raw, args.expected_sha256, vectors, args.vectors_sha256,
                             args.min_similarity), sort_keys=True, ensure_ascii=False, allow_nan=False))


if __name__ == '__main__':
    main()
