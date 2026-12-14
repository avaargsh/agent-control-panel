"""Exploratory post-fusion relevance gating, not authorization or calibration."""
import argparse
import hashlib
import json
from pathlib import Path

from benchmark import MAX_BYTES, run, unique_object
from discovery import check_k, evaluate

MAX_REPORT_BYTES = 64 * 1024 * 1024
DEFAULT_THRESHOLDS = (0, .75, .8, .81, .82, .83, .84, .85, .9, 1)


def number(value, low, high):
    if type(value) not in (int, float) or not low <= value <= high:
        raise ValueError('invalid bounded numeric value')
    return value


def filter_candidates(ranked, scores, threshold):
    number(threshold, 0, 1)
    if type(ranked) is not list or type(scores) is not dict:
        raise ValueError('explicit ranked list and scores required')
    for cid, score in scores.items():
        if type(cid) is not str or not cid:
            raise ValueError('invalid score identity')
        number(score, -1, 1)
    seen, kept = set(), []
    for cid in ranked:
        if type(cid) is not str or cid not in scores or cid in seen:
            raise ValueError('missing score or duplicate candidate')
        seen.add(cid)
        if scores[cid] > threshold:
            kept.append(cid)
    return kept


def sweep(labels, predictions, scores, k, thresholds=DEFAULT_THRESHOLDS):
    check_k(k)
    if not labels or labels.keys() != predictions.keys() or labels.keys() != scores.keys():
        raise ValueError('exact nonempty task coverage required')
    if type(thresholds) not in (tuple, list) or not 1 <= len(thresholds) <= 100:
        raise ValueError('bounded threshold sequence required')
    for threshold in thresholds:
        number(threshold, 0, 1)
    if len(set(thresholds)) != len(thresholds):
        raise ValueError('duplicate thresholds')
    for ranked in predictions.values():
        if type(ranked) is not list or len(ranked) > k:
            raise ValueError('invalid input ranking')
    results = []
    for threshold in thresholds:
        gated = {tid: filter_candidates(predictions[tid], scores[tid], threshold)
                 for tid in labels}
        results.append({'threshold': threshold, 'predictions': gated,
                        'abstained_tasks': sum(not ids for ids in gated.values()),
                        'metrics': evaluate(labels, gated, k)})
    return results


def compare_report(raw, expected_sha256, report_raw, report_sha256,
                   thresholds=DEFAULT_THRESHOLDS):
    baseline = run(raw, expected_sha256)
    if (type(report_raw) is not bytes or len(report_raw) > MAX_REPORT_BYTES
            or hashlib.sha256(report_raw).hexdigest() != report_sha256):
        raise ValueError('report bytes or digest invalid')
    report = json.loads(report_raw.decode('utf-8'), object_pairs_hook=unique_object)
    data = json.loads(raw)
    if (report['evidence_kind'] != 'external_vector_dev_only'
            or report['dataset_sha256'] != expected_sha256 or report['k'] != data['k']):
        raise ValueError('report not bound to frozen Dev and k')
    labels = {task['id']: set(task['relevant']) for task in data['tasks']}
    predictions = report['methods']['rrf']['predictions']
    trials = report['dense_trials']
    if predictions.keys() != labels.keys() or trials.keys() != labels.keys():
        raise ValueError('incomplete report task coverage')
    scores = {}
    for task in data['tasks']:
        tid = task['id']
        eligible = {cap['id'] for cap in data['corpus'] if cap['tenant'] == task['tenant']
                    and cap['effect'] == task['effect'] and cap['active'] is True}
        scores[tid] = trials[tid]['scores']
        if (type(scores[tid]) is not dict or scores[tid].keys() != eligible
                or trials[tid]['eligible_count'] != baseline['eligible_counts'][tid]):
            raise ValueError('report scope mismatch')
        filter_candidates(predictions[tid], scores[tid], 0)
    original = evaluate(labels, predictions, data['k'])
    if original != report['methods']['rrf']['metrics']:
        raise ValueError('report metrics mismatch')
    return {'evidence_kind': 'public_dev_threshold_diagnostic_only',
            'dataset_sha256': expected_sha256, 'report_sha256': report_sha256,
            'model_id': report['model_id'], 'model_revision': report['model_revision'],
            'threshold_policy': 'strict_gt_post_fusion_no_backfill',
            'selected_threshold': None, 'ungated_metrics': original,
            'sweep': sweep(labels, predictions, scores, data['k'], thresholds)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dataset', type=Path, required=True)
    parser.add_argument('--dataset-sha256', required=True)
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--report-sha256', required=True)
    args = parser.parse_args()
    with args.dataset.open('rb') as stream:
        raw = stream.read(MAX_BYTES + 1)
    with args.report.open('rb') as stream:
        report = stream.read(MAX_REPORT_BYTES + 1)
    print(json.dumps(compare_report(raw, args.dataset_sha256, report, args.report_sha256),
                     sort_keys=True, ensure_ascii=False, allow_nan=False))


if __name__ == '__main__':
    main()
