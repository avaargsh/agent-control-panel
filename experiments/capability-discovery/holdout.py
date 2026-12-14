"""Evaluate caller-supplied holdout tasks without tuning on public Dev examples.

This reports candidate holdout evidence only. A digest binds bytes, not the
independence, origin, or secrecy of the supplied labels.
"""
import argparse
import hashlib
import json
import math
import unicodedata
from pathlib import Path

from benchmark import MAX_BYTES, exact_fields, text, unique_object
from bm25 import build as build_bm25, search as search_bm25
from dense import MAX_VECTOR_BYTES, load_vectors
from discovery import Capability, check_k, evaluate, rank, tokens
from fusion import fuse, han_rank

MAX_TASKS = 100000
MAX_CAPABILITIES = 100000


def query_fingerprint(query):
    text(query)
    normalized = sorted(tokens(unicodedata.normalize('NFKC', query).casefold()))
    if not normalized:
        raise ValueError('empty normalized query')
    return ' '.join(normalized)


def corpus_digest(corpus):
    rows = sorted(corpus, key=lambda row: row['id'])
    raw = json.dumps(rows, sort_keys=True, ensure_ascii=False,
                     separators=(',', ':'), allow_nan=False).encode('utf-8')
    return hashlib.sha256(raw).hexdigest()


def load_dataset(raw, expected_sha256, split):
    if type(raw) is not bytes or len(raw) > MAX_BYTES:
        raise ValueError('bounded dataset bytes required')
    digest = hashlib.sha256(raw).hexdigest()
    if digest != expected_sha256:
        raise ValueError('dataset digest mismatch')
    try:
        data = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_object)
    except (UnicodeError, RecursionError) as exc:
        raise ValueError('invalid dataset encoding or nesting') from exc
    exact_fields(data, 'schema split k corpus tasks')
    if data['schema'] != 'acp.discovery-benchmark.v1' or data['split'] != split:
        raise ValueError('unexpected dataset schema or split')
    check_k(data['k'])
    if type(data['corpus']) is not list or not 1 <= len(data['corpus']) <= MAX_CAPABILITIES:
        raise ValueError('bounded nonempty corpus required')
    if type(data['tasks']) is not list or not 1 <= len(data['tasks']) <= MAX_TASKS:
        raise ValueError('bounded nonempty task set required')
    corpus, corpus_rows = {}, []
    for row in data['corpus']:
        exact_fields(row, 'id tenant effect description active')
        for field in ('id', 'tenant', 'effect', 'description'):
            text(row[field])
        if type(row['active']) is not bool or row['id'] in corpus:
            raise ValueError('duplicate capability or invalid active flag')
        corpus[row['id']] = Capability(**row)
        corpus_rows.append(row)
    labels, task_rows, fingerprints = {}, {}, set()
    for task in data['tasks']:
        exact_fields(task, 'id tenant effect query relevant')
        for field in ('id', 'tenant', 'effect', 'query'):
            text(task[field])
        task_id = task['id']
        fingerprint = query_fingerprint(task['query'])
        if task_id in labels or (split == 'holdout' and fingerprint in fingerprints):
            raise ValueError('duplicate task ID or holdout query token set')
        fingerprints.add(fingerprint)
        if type(task['relevant']) is not list:
            raise ValueError('relevant labels must be a list')
        relevant = [text(cid) for cid in task['relevant']]
        if len(relevant) != len(set(relevant)):
            raise ValueError('duplicate relevant ID')
        eligible = {cap.id for cap in corpus.values() if cap.tenant == task['tenant']
                    and cap.effect == task['effect'] and cap.active is True}
        if not set(relevant) <= eligible:
            raise ValueError('ground truth outside exact capability scope')
        labels[task_id] = set(relevant)
        task_rows[task_id] = task
    return data, corpus, labels, task_rows, fingerprints, corpus_digest(corpus_rows)


def compare(holdout_raw, holdout_sha256, dev_raw, dev_sha256,
            vectors_raw=None, vectors_sha256=None, min_similarity=0.0):
    if type(min_similarity) not in (int, float) or type(min_similarity) is bool:
        raise ValueError('finite similarity threshold required')
    if not math.isfinite(min_similarity) or not 0 <= min_similarity <= 1:
        raise ValueError('similarity threshold must be in [0, 1]')
    dev, dev_corpus, _, dev_tasks, dev_queries, dev_corpus_sha = load_dataset(
        dev_raw, dev_sha256, 'dev')
    holdout, corpus, labels, tasks, holdout_queries, holdout_corpus_sha = load_dataset(
        holdout_raw, holdout_sha256, 'holdout')
    if dev['k'] != holdout['k'] or dev_corpus_sha != holdout_corpus_sha:
        raise ValueError('holdout must use the exact frozen Dev corpus and k')
    if set(dev_tasks) & set(tasks) or dev_queries & holdout_queries:
        raise ValueError('Dev and holdout task or normalized query leakage')
    if (vectors_raw is None) != (vectors_sha256 is None):
        raise ValueError('vector artifact and digest must be supplied together')
    if vectors_raw is None and min_similarity != 0.0:
        raise ValueError('similarity threshold requires dense vectors')

    k = holdout['k']
    capabilities = list(corpus.values())
    predictions = {'lexical': {}, 'bm25': {}, 'han_bigram': {}, 'rrf': {}}
    indices, trials = {}, {}
    for task_id, task in tasks.items():
        scope = task['tenant'], task['effect']
        eligible = {cid for cid, cap in corpus.items() if cap.tenant == scope[0]
                    and cap.effect == scope[1] and cap.active is True}
        predictions['lexical'][task_id] = rank(capabilities, task['query'], *scope, k)
        if scope not in indices:
            indices[scope] = build_bm25(capabilities, *scope)
        bm25_result = search_bm25(indices[scope], task['query'], k)
        predictions['bm25'][task_id] = list(bm25_result.ids)
        predictions['han_bigram'][task_id] = han_rank(
            capabilities, task['query'], *scope, k)
        predictions['rrf'][task_id] = fuse({
            'bm25': predictions['bm25'][task_id],
            'han': predictions['han_bigram'][task_id]}, eligible, k)
        for arm in predictions.values():
            if not set(arm[task_id]) <= eligible:
                raise ValueError('retrieval returned out-of-scope capability')
        trials[task_id] = {'eligible_count': len(eligible),
                           'bm25_postings_visited': bm25_result.postings_visited,
                           'bm25_matched_candidates': bm25_result.matched_candidates}

    methods = {name: {'predictions': result,
                      'metrics': evaluate(labels, result, k),
                      'token_usage': None}
               for name, result in predictions.items()}
    report = {'evidence_kind': 'external_holdout_candidate_unattested',
              'holdout_provenance': 'caller_supplied_not_attested',
              'dev_sha256': dev_sha256, 'holdout_sha256': holdout_sha256,
              'corpus_sha256': holdout_corpus_sha, 'k': k,
              'holdout_task_count': len(tasks),
              'leakage_checks': {'task_ids_disjoint': True,
                                 'query_token_sets_disjoint': True,
                                 'frozen_corpus_equal': True},
              'methods': methods, 'trials': trials, 'token_usage': None}

    if vectors_raw is not None:
        artifact, docs, queries = load_vectors(vectors_raw, vectors_sha256,
                                               holdout_sha256, corpus.keys(), tasks.keys())
        dense_predictions, dense_trials = {}, {}
        for task_id, task in tasks.items():
            eligible = {cid for cid, cap in corpus.items() if cap.tenant == task['tenant']
                        and cap.effect == task['effect'] and cap.active is True}
            scores = {cid: max(-1.0, min(1.0, math.fsum(
                a * b for a, b in zip(queries[task_id], docs[cid]))))
                for cid in sorted(eligible)}
            ranked = sorted((cid for cid, score in scores.items()
                             if score > min_similarity),
                            key=lambda cid: (-scores[cid], cid))[:k]
            dense_predictions[task_id] = ranked
            hybrid = fuse({'bm25': predictions['bm25'][task_id],
                           'han': predictions['han_bigram'][task_id],
                           'dense': ranked}, eligible, k)
            predictions.setdefault('hybrid_rrf', {})[task_id] = hybrid
            dense_trials[task_id] = {'eligible_count': len(eligible), 'scores': scores}
        methods['dense'] = {'predictions': dense_predictions,
                            'metrics': evaluate(labels, dense_predictions, k),
                            'token_usage': None}
        methods['hybrid_rrf'] = {'predictions': predictions['hybrid_rrf'],
                                 'metrics': evaluate(labels, predictions['hybrid_rrf'], k),
                                 'token_usage': None}
        report.update({'vector_provenance': 'unverified_external_vectors',
                       'vectors_sha256': vectors_sha256,
                       'model_id': artifact['model_id'],
                       'model_revision': artifact['model_revision'],
                       'dimension': artifact['dimension'],
                       'min_similarity': min_similarity,
                       'dense_trials': dense_trials})
    return report


def read_bounded(path, limit):
    with path.open('rb') as stream:
        return stream.read(limit + 1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dev-dataset', type=Path, required=True)
    parser.add_argument('--dev-sha256', required=True)
    parser.add_argument('--holdout-dataset', type=Path, required=True)
    parser.add_argument('--holdout-sha256', required=True)
    parser.add_argument('--vectors', type=Path)
    parser.add_argument('--vectors-sha256')
    parser.add_argument('--min-similarity', type=float, default=0.0)
    args = parser.parse_args()
    report = compare(read_bounded(args.holdout_dataset, MAX_BYTES), args.holdout_sha256,
                     read_bounded(args.dev_dataset, MAX_BYTES), args.dev_sha256,
                     read_bounded(args.vectors, MAX_VECTOR_BYTES) if args.vectors else None,
                     args.vectors_sha256, args.min_similarity)
    print(json.dumps(report, sort_keys=True, ensure_ascii=False, allow_nan=False))


if __name__ == '__main__':
    main()
