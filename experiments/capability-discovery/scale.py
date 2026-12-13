"""Synthetic CPU scale experiment; timing is local, not a production SLO."""
import argparse
import hashlib
import json
import math
import platform
import time
import tracemalloc
from dataclasses import asdict

from discovery import Capability, evaluate, rank, tokens
from hierarchy import bounded, build, search
from inverted import build as build_inverted, search as search_inverted


def workload(size):
    bounded(size, 16, 10000)
    width = (size - 1).bit_length()
    corpus = [Capability(f'cap{i:05d}', 'a', 'read_only',
                         ' '.join(['shared', f'item{i:05d}'] +
                                  [f'bit{j}_{(i >> j) & 1}' for j in range(width)]), True)
              for i in range(size)]
    corpus += [Capability('foreign', 'b', 'read_only', 'denied', True),
               Capability('write', 'a', 'write', 'denied', True),
               Capability('stale', 'a', 'read_only', 'denied', False)]
    targets = [i * (size - 1) // 8 for i in range(9)]
    tasks = {f'q{i}': f'item{target:05d}' for i, target in enumerate(targets)}
    tasks.update(broad='shared', missing='missing', denied='denied')
    labels = {f'q{i}': {f'cap{target:05d}'} for i, target in enumerate(targets)}
    labels.update(broad={c.id for c in corpus[:size]}, missing=set(), denied=set())
    raw = json.dumps({'corpus': [asdict(c) for c in corpus], 'tasks': tasks,
                      'labels': {k: sorted(v) for k, v in labels.items()}},
                     sort_keys=True, separators=(',', ':')).encode()
    return corpus, tasks, labels, hashlib.sha256(raw).hexdigest()


def percentile(values, p):
    if not values or not 0 < p <= 100:
        raise ValueError('nonempty sample and valid percentile required')
    return sorted(values)[math.ceil(len(values) * p / 100) - 1]


def timed(fn):
    start = time.perf_counter_ns()
    value = fn()
    return value, (time.perf_counter_ns() - start) / 1e6


def experiment(size, repeats=3, leaf_size=16):
    bounded(repeats, 1, 10)
    bounded(leaf_size, 1, 1000)
    corpus, tasks, labels, digest = workload(size)
    k = 5
    index, build_ms = timed(lambda: build(corpus, 'a', 'read_only', leaf_size=leaf_size))
    # Separate traced build avoids instrumenting the latency measurements.
    if tracemalloc.is_tracing():
        raise ValueError('run outside an existing tracemalloc session')
    tracemalloc.start()
    try:
        measured = build(corpus, 'a', 'read_only', leaf_size=leaf_size)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    del measured
    flat_items, flat_build_ms = timed(lambda: [(c.id, tokens(c.description)) for c in corpus
                                              if c.tenant == 'a' and c.effect == 'read_only' and c.active])

    def cached_flat(query):
        terms = tokens(query)
        matches = [(-len(terms & words), cid) for cid, words in flat_items if terms & words]
        return [cid for _, cid in sorted(matches)[:k]]

    inverted, inverted_build_ms = timed(lambda: build_inverted(corpus, 'a', 'read_only'))
    if inverted.eligible_count != size or index.eligible_count != size:
        raise ValueError('eligible corpus mismatch')
    times = {name: [] for name in ('flat', 'cached_flat', 'tree', 'inverted')}
    classes = {name: {kind: [] for kind in ('selective', 'broad', 'empty')} for name in times}
    predictions = {name: {} for name in times}
    scored = visits = mismatch = truncated = postings_visited = matched = 0
    # Interleave arms, reverse order on alternating repeats; no warmup excluded.
    for repeat in range(repeats):
        for task_id, query in tasks.items():
            arms = [('flat', lambda: rank(corpus, query, 'a', 'read_only', k)),
                    ('cached_flat', lambda: cached_flat(query)),
                    ('tree', lambda: search(index, query, k, node_budget=100000)),
                    ('inverted', lambda: search_inverted(inverted, query, k))]
            results = {}
            for name, fn in (arms if repeat % 2 == 0 else reversed(arms)):
                value, elapsed = timed(fn)
                times[name].append(elapsed)
                kind = 'broad' if task_id == 'broad' else ('selective' if labels[task_id] else 'empty')
                classes[name][kind].append(elapsed)
                results[name] = value
            tree = results['tree']
            scored += tree.scored_candidates
            visits += tree.visited_nodes
            truncated += tree.truncated
            inv = results['inverted']
            postings_visited += inv.postings_visited
            matched += inv.matched_candidates
            results['tree'] = list(tree.ids)
            results['inverted'] = list(inv.ids)
            mismatch += any(value != results['flat'] for value in results.values())
            for name, value in results.items():
                if repeat and predictions[name][task_id] != value:
                    raise ValueError('nondeterministic prediction')
                predictions[name][task_id] = value
    trial_count = len(tasks) * repeats
    report = {'evidence_kind': 'generated_synthetic_scale_only', 'dataset_sha256': digest,
              'python': platform.python_version(), 'eligible_count': size, 'k': k,
              'repeats': repeats, 'leaf_size': leaf_size, 'trial_count': trial_count,
              'mismatch_trials': mismatch, 'truncated_trials': truncated, 'token_usage': None}
    for name, samples in times.items():
        report[name] = {'metrics': evaluate(labels, predictions[name], k),
                        'p50_ms': percentile(samples, 50), 'p95_ms': percentile(samples, 95),
                        'scored_candidates': (scored if name == 'tree' else
                                              matched if name == 'inverted' else size * trial_count),
                        'query_classes': {kind: {'samples': len(values),
                                                 'p50_ms': percentile(values, 50),
                                                 'p95_ms': percentile(values, 95)}
                                          for kind, values in classes[name].items()}}
    report['cached_flat']['build_ms'] = flat_build_ms
    report['inverted'].update(build_ms=inverted_build_ms, postings_visited=postings_visited,
                              matched_candidates=matched)
    report['tree'].update(build_ms=build_ms, index_peak_python_bytes=peak, visited_nodes=visits)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--size', type=int, required=True)
    parser.add_argument('--repeats', type=int, default=3)
    parser.add_argument('--leaf-size', type=int, default=16)
    args = parser.parse_args()
    report = experiment(args.size, args.repeats, args.leaf_size)
    print(json.dumps(report, sort_keys=True))
    if report['mismatch_trials'] or report['truncated_trials']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
