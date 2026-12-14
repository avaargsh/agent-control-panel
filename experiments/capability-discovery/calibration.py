"""Fit on a separate calibration split, then evaluate a frozen policy on Holdout.

External labels, scores and pipeline identity are not independently attested.
No selected threshold authorizes a capability or proves production readiness.
"""
import argparse
import hashlib
import json
import re
from pathlib import Path

from abstention import MAX_REPORT_BYTES, number
from benchmark import MAX_BYTES, exact_fields, unique_object
from discovery import evaluate
from holdout import load_dataset


def unpack(bundle, limit):
    raw, digest = bundle
    if type(raw) is not bytes or len(raw) > limit or hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError('invalid artifact bytes or digest')
    return json.loads(raw.decode('utf-8'), object_pairs_hook=unique_object)


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False,
                      separators=(',', ':'), allow_nan=False).encode('utf-8')


def partition(bundle, split):
    data, corpus, labels, tasks, fingerprints, digest = load_dataset(*bundle, split)
    if split != 'dev':
        if len(fingerprints) != len(tasks):
            raise ValueError('duplicate query token set')
        if not any(labels.values()) or all(labels.values()):
            raise ValueError('positive and no-answer tasks required')
    return data, corpus, labels, tasks, fingerprints, digest


def disjoint(left, right):
    if left[0]['k'] != right[0]['k'] or left[5] != right[5]:
        raise ValueError('corpus or k drift')
    if left[3].keys() & right[3].keys() or left[4] & right[4]:
        raise ValueError('cross-split task or query leakage')


def score_rows(bundle, dataset_bundle, part, pipeline_sha):
    if type(pipeline_sha) is not str or not re.fullmatch(r'[a-f0-9]{64}', pipeline_sha):
        raise ValueError('explicit pipeline SHA-256 required')
    artifact = unpack(bundle, MAX_REPORT_BYTES)
    exact_fields(artifact, 'schema dataset_sha256 pipeline_sha256 score_kind tasks')
    if (artifact['schema'] != 'acp.discovery-calibration-scores.v1'
            or artifact['dataset_sha256'] != dataset_bundle[1]
            or artifact['pipeline_sha256'] != pipeline_sha
            or artifact['score_kind'] != 'raw_relevance_logit'):
        raise ValueError('score artifact binding mismatch')
    data, corpus, labels, tasks, _, _ = part
    rows = artifact['tasks']
    if type(rows) is not dict or rows.keys() != tasks.keys():
        raise ValueError('exact task score coverage required')
    for tid, task in tasks.items():
        row = rows[tid]
        exact_fields(row, 'ranked scores')
        ranked, scores = row['ranked'], row['scores']
        if (type(ranked) is not list or len(ranked) > data['k']
                or any(type(cid) is not str for cid in ranked)
                or len(set(ranked)) != len(ranked)
                or type(scores) is not dict or scores.keys() != set(ranked)):
            raise ValueError('invalid candidate or score coverage')
        eligible = {cid for cid, cap in corpus.items()
                    if cap.tenant == task['tenant'] and cap.effect == task['effect']
                    and cap.active is True}
        if not set(ranked) <= eligible:
            raise ValueError('candidate outside exact scope')
        for score in scores.values():
            number(score, -1e6, 1e6)
    return rows


def assess(part, rows, threshold):
    predictions = {tid: [cid for cid in row['ranked'] if row['scores'][cid] > threshold]
                   for tid, row in rows.items()}
    return {'threshold': threshold, 'predictions': predictions,
            'metrics': evaluate(part[2], predictions, part[0]['k']),
            'abstained_tasks': sum(not ids for ids in predictions.values())}


def fit(dev, calibration, calibration_scores, pipeline_sha256, threshold_grid,
        min_recall, min_no_answer):
    """Select a threshold without receiving any Holdout rows or labels."""
    number(min_recall, 0, 1)
    number(min_no_answer, 0, 1)
    if type(threshold_grid) not in (tuple, list) or not 1 <= len(threshold_grid) <= 100:
        raise ValueError('bounded nonempty threshold grid required')
    for threshold in threshold_grid:
        number(threshold, -1e6, 1e6)
    if len(set(threshold_grid)) != len(threshold_grid):
        raise ValueError('duplicate threshold')
    dev_part = partition(dev, 'dev')
    cal_part = partition(calibration, 'calibration')
    disjoint(dev_part, cal_part)
    rows = score_rows(calibration_scores, calibration, cal_part, pipeline_sha256)
    sweep = [assess(cal_part, rows, threshold) for threshold in threshold_grid]
    feasible = [trial for trial in sweep
                if trial['metrics']['recall_at_k'] >= min_recall
                and trial['metrics']['no_answer_accuracy'] >= min_no_answer]
    chosen = max(feasible, key=lambda trial: (
        trial['metrics']['no_answer_accuracy'], trial['metrics']['recall_at_k'],
        trial['metrics']['precision_at_k'], trial['threshold']), default=None)
    return {'schema': 'acp.discovery-calibration-policy.v1',
            'evidence_kind': 'external_calibration_candidate_unattested',
            'status': 'CALIBRATED' if chosen else 'HOLD',
            'dev_sha256': dev[1], 'calibration_sha256': calibration[1],
            'calibration_scores_sha256': calibration_scores[1],
            'pipeline_sha256': pipeline_sha256, 'corpus_sha256': cal_part[5],
            'k': cal_part[0]['k'], 'score_kind': 'raw_relevance_logit',
            'threshold_policy': 'strict_gt_preserve_rank_no_backfill',
            'selection_rule': 'floors_then_max_no_answer_recall_precision_threshold',
            'threshold_grid': list(threshold_grid), 'min_recall': min_recall,
            'min_no_answer': min_no_answer,
            'threshold': chosen['threshold'] if chosen else None,
            'selected_metrics': chosen['metrics'] if chosen else None,
            'sweep': [{key: value for key, value in trial.items() if key != 'predictions'}
                      for trial in sweep]}


def evaluate_holdout(dev, calibration, calibration_scores, policy_bundle,
                     holdout, holdout_scores, pipeline_sha256):
    """Verify the frozen policy by replaying calibration; never fit on Holdout."""
    policy = unpack(policy_bundle, MAX_REPORT_BYTES)
    if type(policy) is not dict or policy.get('status') != 'CALIBRATED':
        raise ValueError('no calibrated policy to evaluate')
    replay = fit(dev, calibration, calibration_scores, pipeline_sha256,
                 policy['threshold_grid'], policy['min_recall'], policy['min_no_answer'])
    if canonical(policy) != canonical(replay):
        raise ValueError('policy does not match calibration replay')
    dev_part, cal_part = partition(dev, 'dev'), partition(calibration, 'calibration')
    hold_part = partition(holdout, 'holdout')
    disjoint(dev_part, hold_part)
    disjoint(cal_part, hold_part)
    rows = score_rows(holdout_scores, holdout, hold_part, pipeline_sha256)
    result = assess(hold_part, rows, policy['threshold'])
    metrics = result['metrics']
    passed = (metrics['recall_at_k'] >= policy['min_recall']
              and metrics['no_answer_accuracy'] >= policy['min_no_answer'])
    return {'evidence_kind': 'external_holdout_calibration_unattested',
            'status': 'FLOORS_MET' if passed else 'HOLD',
            'policy_sha256': policy_bundle[1], 'dev_sha256': dev[1],
            'calibration_sha256': calibration[1], 'holdout_sha256': holdout[1],
            'holdout_scores_sha256': holdout_scores[1],
            'pipeline_sha256': pipeline_sha256, **result}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    for command in ('fit', 'evaluate'):
        sub = commands.add_parser(command)
        names = ('dev', 'calibration', 'calibration-scores')
        if command == 'evaluate':
            names += ('policy', 'holdout', 'holdout-scores')
        for name in names:
            sub.add_argument('--' + name, type=Path, required=True)
            sub.add_argument('--' + name + '-sha256', required=True)
        sub.add_argument('--pipeline-sha256', required=True)
        if command == 'fit':
            sub.add_argument('--threshold-grid', type=float, nargs='+', required=True)
            sub.add_argument('--min-recall', type=float, required=True)
            sub.add_argument('--min-no-answer', type=float, required=True)
    args = parser.parse_args()

    def bundle(name, limit):
        with getattr(args, name).open('rb') as stream:
            return stream.read(limit + 1), getattr(args, name + '_sha256')

    inputs = (bundle('dev', MAX_BYTES), bundle('calibration', MAX_BYTES),
              bundle('calibration_scores', MAX_REPORT_BYTES))
    if args.command == 'fit':
        result = fit(*inputs, args.pipeline_sha256, args.threshold_grid,
                     args.min_recall, args.min_no_answer)
    else:
        result = evaluate_holdout(*inputs, bundle('policy', MAX_REPORT_BYTES),
                                  bundle('holdout', MAX_BYTES),
                                  bundle('holdout_scores', MAX_REPORT_BYTES),
                                  args.pipeline_sha256)
    print(canonical(result).decode('utf-8'))


if __name__ == '__main__':
    main()
