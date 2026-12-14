"""Compare unapproved subgoal annotations to frozen Dev model results only."""
import argparse
import hashlib
import json
from pathlib import Path

from benchmark import MAX_BYTES, exact_fields, run, unique_object
from discovery import evaluate


def load(bundle):
    raw, digest = bundle
    if type(raw) is not bytes or len(raw) > MAX_BYTES or hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError('invalid artifact bytes or digest')
    return json.loads(raw.decode('utf-8'), object_pairs_hook=unique_object)


def diagnose(dataset, proposal_bundle, report_bundle):
    run(*dataset)
    data, proposal, report = map(load, (dataset, proposal_bundle, report_bundle))
    exact_fields(proposal, 'schema dataset_sha256 approval_status tasks')
    if (proposal['schema'] != 'acp.discovery-subgoal-candidate.v1'
            or proposal['dataset_sha256'] != dataset[1] or proposal['approval_status'] != 'UNREVIEWED'):
        raise ValueError('unreviewed Dev annotation candidate required')
    if (report['evidence_kind'] != 'public_dev_reranker_diagnostic_only'
            or report['dataset_sha256'] != dataset[1] or report['k'] != data['k']):
        raise ValueError('report does not bind frozen Dev')
    labels = {task['id']: set(task['relevant']) for task in data['tasks']}
    predictions = report['reranked']['predictions']
    groups = proposal['tasks']
    if type(groups) is not dict or type(predictions) is not dict or groups.keys() != labels.keys() or predictions.keys() != labels.keys():
        raise ValueError('incomplete task coverage')
    rows, expanded, complete, positive, absent, correct_empty = {}, 0, 0, 0, 0, 0
    recall = 0.0
    for task in data['tasks']:
        tid = task['id']
        eligible = {cap['id'] for cap in data['corpus'] if cap['tenant'] == task['tenant']
                    and cap['effect'] == task['effect'] and cap['active'] is True}
        ranked = predictions[tid]
        if (type(ranked) is not list or len(ranked) > data['k'] or any(type(cid) is not str for cid in ranked)
                or len(set(ranked)) != len(ranked) or not set(ranked) <= eligible):
            raise ValueError('invalid prediction scope or coverage')
        task_groups = groups[tid]
        if type(task_groups) is not list or len(task_groups) != len(labels[tid]):
            raise ValueError('must preserve existing required goal count')
        seen = set()
        covered = 0
        for group in task_groups:
            if (type(group) is not list or not group or any(type(cid) is not str for cid in group)
                    or len(group) != len(set(group)) or not set(group) <= eligible
                    or seen.intersection(group) or len(set(group) & labels[tid]) != 1):
                raise ValueError('invalid alternatives or overlapping subgoals')
            seen.update(group)
            covered += bool(set(group).intersection(ranked))
        if not labels[tid] <= seen:
            raise ValueError('original labels must be retained')
        additions = sorted(seen - labels[tid])
        expanded += bool(additions)
        if task_groups:
            positive += 1
            recall += covered / len(task_groups)
            complete += covered == len(task_groups)
        else:
            absent += 1
            correct_empty += not ranked
        rows[tid] = {'required_subgoals': len(task_groups), 'covered_subgoals': covered,
                     'all_subgoals_covered': covered == len(task_groups) if task_groups else None,
                     'proposed_alternatives': additions, 'predictions': ranked}
    original = evaluate(labels, predictions, data['k'])
    if original != report['reranked']['metrics']:
        raise ValueError('original metrics mismatch')
    return {'evidence_kind': 'unreviewed_dev_subgoal_diagnostic_only', 'approval_status': 'UNREVIEWED',
            'training_approved': False, 'dataset_sha256': dataset[1], 'proposal_sha256': proposal_bundle[1],
            'report_sha256': report_bundle[1], 'expanded_tasks': expanded, 'original_metrics': original,
            'candidate_metrics': {'macro_subgoal_recall': recall / positive if positive else None,
                                  'complete_positive_tasks': complete, 'positive_tasks': positive,
                                  'all_subgoal_coverage_rate': complete / positive if positive else None,
                                  'no_answer_accuracy': correct_empty / absent if absent else None}, 'tasks': rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('dataset', 'proposal', 'report'):
        parser.add_argument('--' + name, type=Path, required=True)
        parser.add_argument('--' + name + '-sha256', required=True)
    args = parser.parse_args()
    def bundle(name):
        with getattr(args, name).open('rb') as stream:
            return stream.read(MAX_BYTES + 1), getattr(args, name + '_sha256')
    print(json.dumps(diagnose(*(bundle(name) for name in ('dataset', 'proposal', 'report'))), sort_keys=True, ensure_ascii=False))


if __name__ == '__main__':
    main()
