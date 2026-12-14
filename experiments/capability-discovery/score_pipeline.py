"""Produce split-aware raw Cross-Encoder scores for offline calibration.

Only local model files and caller-supplied offline vectors are used.
The pipeline digest identifies configuration, not authenticated provenance.
"""
import argparse
import hashlib
import json
import math
import re
import sys
from pathlib import Path

from abstention import MAX_REPORT_BYTES, number
from benchmark import MAX_BYTES, exact_fields, text, unique_object
from bm25 import build as build_bm25, search as search_bm25
from calibration import canonical, partition, score_rows, unpack
from dense import MAX_VECTOR_BYTES, load_vectors
from fusion import fuse, han_rank
from model_artifact import verify
from reranker import LocalCrossEncoder

SOURCES = ('score_pipeline.py', 'discovery.py', 'benchmark.py', 'bm25.py',
           'fusion.py', 'dense.py', 'holdout.py', 'model_artifact.py',
           'reranker.py', 'abstention.py', 'calibration.py')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def digest(value):
    if type(value) is not str or not re.fullmatch(r'[a-f0-9]{64}', value):
        raise ValueError('SHA-256 required')
    return value


def runtime(value, embedding):
    fields = 'device dtype max_length torch transformers'
    fields += ' pooling' if embedding else ' batch_size'
    exact_fields(value, fields)
    if value['device'] != 'cpu' or value['dtype'] != 'float32':
        raise ValueError('CPU FP32 required')
    if type(value['max_length']) is not int or not 1 <= value['max_length'] <= 512:
        raise ValueError('invalid max length')
    text(value['torch'])
    text(value['transformers'])
    if embedding:
        if value['pooling'] != 'attention_mask_mean':
            raise ValueError('unexpected pooling')
    elif value['max_length'] != 512 or type(value['batch_size']) is not int or value['batch_size'] != 8:
        raise ValueError('unexpected reranker runtime configuration')
    return value


def generate(dataset, vectors, embedding_receipt, reranker_config, scorer):
    raw = unpack(dataset, MAX_BYTES)
    if type(raw) is not dict or raw.get('split') not in ('calibration', 'holdout'):
        raise ValueError('calibration or holdout dataset required')
    part = partition(dataset, raw['split'])
    data, corpus, _, tasks, _, corpus_sha = part
    artifact, docs, queries = load_vectors(*vectors, dataset[1], corpus.keys(), tasks.keys())
    receipt = unpack(embedding_receipt, MAX_BYTES)
    if (receipt['evidence_kind'] != 'unattested_local_encoder_output'
            or receipt['dataset_sha256'] != dataset[1]
            or receipt['vectors_sha256'] != vectors[1]
            or any(receipt[key] != artifact[key] for key in ('model_id', 'model_revision', 'dimension'))):
        raise ValueError('embedding receipt binding mismatch')
    for key in ('model_id', 'model_revision'):
        text(receipt[key])
    digest(receipt['model_manifest_sha256'])
    if ('manifest_input_sha256' in receipt
            and receipt['manifest_input_sha256'] != receipt['model_manifest_sha256']):
        raise ValueError('manifest digest mismatch')
    if (receipt['normalization'] != 'l2'
            or type(receipt['batch_size']) is not int or not 1 <= receipt['batch_size'] <= 128
            or any(type(receipt[key]) is not str for key in ('query_prefix', 'passage_prefix'))):
        raise ValueError('invalid embedding configuration')
    runtime(receipt['runtime'], True)
    exact_fields(reranker_config, 'model_id model_revision manifest_sha256 runtime')
    text(reranker_config['model_id'])
    text(reranker_config['model_revision'])
    digest(reranker_config['manifest_sha256'])
    runtime(reranker_config['runtime'], False)

    root = Path(__file__).resolve().parent
    pipeline = {'schema': 'acp.discovery-score-pipeline.v1',
                'evidence_kind': 'unattested_local_pipeline_configuration',
                'source_sha256': {name: sha((root / name).read_bytes()) for name in SOURCES},
                'python': sys.version.split()[0], 'corpus_sha256': corpus_sha,
                'k': data['k'], 'retrieval': 'bm25_han_dense_rrf_v1',
                'dense_min_similarity': 0, 'rerank_order': 'descending_stable_rrf_ties',
                'embedding': {key: receipt[key] for key in (
                    'model_id', 'model_revision', 'model_manifest_sha256', 'dimension',
                    'normalization', 'query_prefix', 'passage_prefix', 'batch_size', 'runtime')},
                'reranker': reranker_config}
    pipeline_sha = sha(canonical(pipeline))
    rows, indices = {}, {}
    capabilities = list(corpus.values())
    k = data['k']
    for tid, task in tasks.items():
        scope = task['tenant'], task['effect']
        eligible = {cid for cid, cap in corpus.items() if cap.tenant == scope[0]
                    and cap.effect == scope[1] and cap.active is True}
        if scope not in indices:
            indices[scope] = build_bm25(capabilities, *scope)
        bm25 = list(search_bm25(indices[scope], task['query'], k).ids)
        han = han_rank(capabilities, task['query'], *scope, k)
        similarities = {cid: max(-1.0, min(1.0, math.fsum(
            a * b for a, b in zip(queries[tid], docs[cid])))) for cid in sorted(eligible)}
        dense = sorted((cid for cid, score in similarities.items() if score > 0),
                       key=lambda cid: (-similarities[cid], cid))[:k]
        ranked = fuse({'bm25': bm25, 'han': han, 'dense': dense}, eligible, k)
        pairs = [(task['query'], corpus[cid].description) for cid in ranked]
        values = scorer(pairs) if pairs else []
        if type(values) is not list or len(values) != len(ranked):
            raise ValueError('score coverage mismatch')
        scores = {cid: number(value, -1e6, 1e6) for cid, value in zip(ranked, values)}
        rows[tid] = {'ranked': sorted(ranked, key=lambda cid: -scores[cid]), 'scores': scores}
    result = {'schema': 'acp.discovery-calibration-scores.v1', 'dataset_sha256': dataset[1],
              'pipeline_sha256': pipeline_sha, 'score_kind': 'raw_relevance_logit', 'tasks': rows}
    encoded = canonical(result)
    score_rows((encoded, sha(encoded)), dataset, part, pipeline_sha)
    return result, pipeline


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('dataset', 'vectors', 'embedding-receipt', 'model-dir', 'manifest', 'output-dir'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('dataset-sha256', 'vectors-sha256', 'embedding-receipt-sha256',
                 'manifest-sha256', 'model-id', 'model-revision'):
        parser.add_argument('--' + name, required=True)
    args = parser.parse_args()

    def bundle(name, limit):
        with getattr(args, name).open('rb') as stream:
            return stream.read(limit + 1), getattr(args, name + '_sha256')

    manifest_bundle = bundle('manifest', MAX_BYTES)
    manifest = unpack(manifest_bundle, MAX_BYTES)
    verify(args.model_dir, manifest)
    scorer = LocalCrossEncoder(args.model_dir)
    config = {'model_id': args.model_id, 'model_revision': args.model_revision,
              'manifest_sha256': sha(canonical(manifest)),
              'runtime': {'torch': str(scorer.torch.__version__),
                          'transformers': scorer.version, 'device': 'cpu',
                          'dtype': 'float32', 'max_length': 512, 'batch_size': 8}}
    result, pipeline = generate(bundle('dataset', MAX_BYTES), bundle('vectors', MAX_VECTOR_BYTES),
                                bundle('embedding_receipt', MAX_BYTES), config, scorer)
    verify(args.model_dir, manifest)
    args.output_dir.mkdir(exist_ok=False)
    for name, value in [('scores.json', result), ('pipeline.json', pipeline)]:
        encoded = canonical(value)
        (args.output_dir / name).write_bytes(encoded)
        print(name, sha(encoded))


if __name__ == '__main__':
    main()
