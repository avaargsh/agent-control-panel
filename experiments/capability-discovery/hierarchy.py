"""Deterministic scoped lexical tree, not an LLM taxonomy or authorization."""
import argparse
import heapq
import json
from collections import Counter, deque
from dataclasses import asdict, dataclass
from pathlib import Path

from benchmark import MAX_BYTES, run
from discovery import Capability, check_k, evaluate, tokens


@dataclass
class Node:
    terms: frozenset
    items: tuple
    children: tuple = ()


@dataclass(frozen=True)
class Index:
    root: Node
    eligible_count: int


@dataclass(frozen=True)
class Result:
    ids: tuple
    visited_nodes: int
    scored_candidates: int
    truncated: bool


def node(items):
    return Node(frozenset().union(*(words for _, words in items)), tuple(items))


def bounded(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError('invalid integer bound')


def build(corpus, tenant, effect, leaf_size=2, max_depth=16):
    """BFS split on the most balanced nonconstant term, within exact scope."""
    bounded(leaf_size, 1, 1000)
    bounded(max_depth, 0, 32)
    if not tenant or not effect:
        raise ValueError('explicit scope required')
    seen, items = set(), []
    for cap in corpus:
        if not cap.id or cap.id in seen:
            raise ValueError('empty or duplicate capability ID')
        seen.add(cap.id)
        if cap.tenant == tenant and cap.effect == effect and cap.active is True:
            items.append((cap.id, frozenset(tokens(cap.description))))
    root = node(sorted(items))
    pending = deque([(root, 0)])
    while pending:
        current, depth = pending.popleft()
        count = len(current.items)
        if count <= leaf_size or depth >= max_depth:
            continue
        frequencies = Counter(word for _, words in current.items for word in words)
        choices = [(abs(count - 2 * n), word) for word, n in frequencies.items() if n < count]
        if not choices:
            continue
        _, pivot = min(choices)
        yes, no = [], []
        for item in current.items:
            (yes if pivot in item[1] else no).append(item)
        current.children = (node(yes), node(no))
        current.items = ()
        pending.extend((child, depth + 1) for child in current.children)
    return Index(root, len(items))


def search(index, query, k, node_budget=4096):
    """Explore positive-bound branches in deterministic priority order."""
    check_k(k)
    bounded(node_budget, 1, 100000)
    query_terms = tokens(query)
    frontier, matches = [], []
    visited = scored = 0

    def push(current, path):
        bound = len(query_terms & current.terms)
        if bound:
            heapq.heappush(frontier, (-bound, path, current))

    push(index.root, ())
    while frontier and visited < node_budget:
        _, path, current = heapq.heappop(frontier)
        visited += 1
        for i, child in enumerate(current.children):
            push(child, path + (i,))
        for cap_id, words in current.items:
            scored += 1
            score = len(query_terms & words)
            if score:
                matches.append((-score, cap_id))
    return Result(tuple(cap_id for _, cap_id in sorted(matches)[:k]), visited, scored, bool(frontier))


def compare(raw, expected_sha256, leaf_size=1, max_depth=16, node_budget=4096):
    """Reuse existing validated frozen fixture and metric definitions."""
    baseline = run(raw, expected_sha256)
    data = json.loads(raw)
    corpus = [Capability(**row) for row in data['corpus']]
    indices, labels, predictions, trials = {}, {}, {}, {}
    for task in data['tasks']:
        scope = task['tenant'], task['effect']
        if scope not in indices:
            indices[scope] = build(corpus, *scope, leaf_size=leaf_size, max_depth=max_depth)
        index = indices[scope]
        task_id = task['id']
        if index.eligible_count != baseline['eligible_counts'][task_id]:
            raise ValueError('eligible corpus mismatch')
        result = search(index, task['query'], data['k'], node_budget=node_budget)
        labels[task_id] = set(task['relevant'])
        predictions[task_id] = list(result.ids)
        trials[task_id] = asdict(result)
    return {'baseline': baseline, 'hierarchy': {
        'algorithm': 'balanced_term_bfs_v1', 'leaf_size': leaf_size,
        'max_depth': max_depth, 'node_budget': node_budget,
        'predictions': predictions, 'trials': trials,
        'truncated_tasks': [task for task, trial in trials.items() if trial['truncated']],
        'metrics': evaluate(labels, predictions, data['k']), 'token_usage': None}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dataset', type=Path, required=True)
    parser.add_argument('--expected-sha256', required=True)
    parser.add_argument('--node-budget', type=int, default=4096)
    args = parser.parse_args()
    with args.dataset.open('rb') as stream:
        raw = stream.read(MAX_BYTES + 1)
    print(json.dumps(compare(raw, args.expected_sha256, node_budget=args.node_budget),
                     sort_keys=True, ensure_ascii=False))


if __name__ == '__main__':
    main()
