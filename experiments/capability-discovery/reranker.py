"""Offline Cross-Encoder experiment on frozen RRF candidates; not calibration."""
import argparse
import json
from pathlib import Path

from abstention import MAX_REPORT_BYTES, compare_report, number
from benchmark import MAX_BYTES
from discovery import evaluate

THRESHOLDS = (-5, -2, 0, 2, 5)


def compare(raw, dataset_sha, report_raw, report_sha, scorer, thresholds=THRESHOLDS):
    if type(thresholds) not in (tuple, list) or not 1 <= len(thresholds) <= 100:
        raise ValueError('bounded threshold sequence required')
    for threshold in thresholds:
        number(threshold, -1e6, 1e6)
    if len(set(thresholds)) != len(thresholds):
        raise ValueError('duplicate thresholds')
    # Reuse validation of frozen input, metrics, complete task coverage and scope.
    checked = compare_report(raw, dataset_sha, report_raw, report_sha, (0,))
    data, report = json.loads(raw), json.loads(report_raw)
    ranked = report['methods']['rrf']['predictions']
    corpus = {c['id']: c['description'] for c in data['corpus']}
    labels, predictions, scores = {}, {}, {}
    for task in data['tasks']:
        tid = task['id']
        ids = ranked[tid]
        pairs = [(task['query'], corpus[cid]) for cid in ids]
        values = scorer(pairs) if pairs else []
        if type(values) is not list or len(values) != len(ids):
            raise ValueError('score coverage mismatch')
        scores[tid] = {cid: number(value, -1e6, 1e6) for cid, value in zip(ids, values)}
        predictions[tid] = sorted(ids, key=lambda cid: -scores[tid][cid])
        labels[tid] = set(task['relevant'])
    k = data['k']
    sweep = []
    for threshold in thresholds:
        gated = {tid: [cid for cid in ids if scores[tid][cid] > threshold]
                 for tid, ids in predictions.items()}
        sweep.append({'threshold': threshold, 'predictions': gated,
                      'metrics': evaluate(labels, gated, k),
                      'abstained_tasks': sum(not ids for ids in gated.values())})
    return {'evidence_kind': 'public_dev_reranker_diagnostic_only',
            'dataset_sha256': dataset_sha, 'input_report_sha256': report_sha,
            'input_metrics': checked['ungated_metrics'], 'k': k,
            'scored_pairs': sum(map(len, ranked.values())), 'scores': scores,
            'reranked': {'predictions': predictions, 'metrics': evaluate(labels, predictions, k)},
            'score_kind': 'raw_logit_not_probability', 'selected_threshold': None,
            'sweep': sweep}


class LocalCrossEncoder:
    def __init__(self, root):
        import torch
        import transformers
        self.torch = torch
        self.version = transformers.__version__
        self.tokenizer = transformers.AutoTokenizer.from_pretrained(
            str(root), local_files_only=True, trust_remote_code=False)
        self.model = transformers.AutoModelForSequenceClassification.from_pretrained(
            str(root), local_files_only=True, trust_remote_code=False,
            use_safetensors=True, torch_dtype=torch.float32).to('cpu').eval()
        if self.model.config.num_labels != 1:
            raise ValueError('single relevance logit required')

    def __call__(self, pairs):
        result = []
        for start in range(0, len(pairs), 8):
            batch = pairs[start:start + 8]
            inputs = self.tokenizer([q for q, _ in batch], [d for _, d in batch],
                                    padding=True, truncation=True, max_length=512,
                                    return_tensors='pt')
            with self.torch.inference_mode():
                logits = self.model(**inputs).logits
            if tuple(logits.shape) != (len(batch), 1):
                raise ValueError('unexpected logits shape')
            result.extend(logits[:, 0].tolist())
        return result


def read(path, limit):
    with path.open('rb') as stream:
        return stream.read(limit + 1)


def main():
    from model_artifact import canonical, sha, verify
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('dataset', 'report', 'model-dir', 'manifest'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('dataset-sha256', 'report-sha256', 'manifest-sha256', 'model-id', 'model-revision'):
        parser.add_argument('--' + name, required=True)
    args = parser.parse_args()
    manifest_raw = read(args.manifest, MAX_BYTES)
    if len(manifest_raw) > MAX_BYTES or sha(manifest_raw) != args.manifest_sha256:
        raise ValueError('manifest digest mismatch')
    manifest = json.loads(manifest_raw)
    verify(args.model_dir, manifest)
    scorer = LocalCrossEncoder(args.model_dir)
    result = compare(read(args.dataset, MAX_BYTES), args.dataset_sha256,
                     read(args.report, MAX_REPORT_BYTES), args.report_sha256, scorer)
    verify(args.model_dir, manifest)
    result.update({'model_id': args.model_id, 'model_revision': args.model_revision,
                   'manifest_sha256': args.manifest_sha256,
                   'runtime': {'torch': str(scorer.torch.__version__),
                               'transformers': scorer.version, 'device': 'cpu',
                               'dtype': 'float32', 'max_length': 512, 'batch_size': 8}})
    print(canonical(result).decode('utf-8'))


if __name__ == '__main__':
    main()
