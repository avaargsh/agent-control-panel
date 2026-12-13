"""Offline synthetic discovery baseline; never an authorization decision."""
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Capability:
    id: str
    tenant: str
    effect: str
    description: str
    active: bool


def tokens(text):
    return set(re.findall(r'\w+', text.casefold()))


def check_k(k):
    if type(k) is not int or not 1 <= k <= 100:
        raise ValueError('k must be an integer in [1, 100]')


def rank(corpus, query, tenant, effect, k):
    """Rank exact-scope synthetic candidates by distinct token overlap."""
    check_k(k)
    if not tenant or not effect:
        raise ValueError('explicit scope required')
    ids = set()
    matches = []
    query_tokens = tokens(query)
    for item in corpus:
        if not item.id or item.id in ids:
            raise ValueError('empty or duplicate capability ID')
        ids.add(item.id)
        if item.tenant != tenant or item.effect != effect or item.active is not True:
            continue
        score = len(query_tokens & tokens(item.description))
        if score:
            matches.append((-score, item.id))
    return [item_id for _, item_id in sorted(matches)[:k]]


def evaluate(labels, predictions, k):
    """Macro metrics on positives; no-answer accuracy is separate."""
    check_k(k)
    if not labels or labels.keys() != predictions.keys():
        raise ValueError('exact nonempty task coverage required')
    hits = recalls = precisions = reciprocal = correct_empty = 0.0
    positives = negatives = 0
    for task, relevant in labels.items():
        ranked = predictions[task]
        if len(ranked) > k or len(ranked) != len(set(ranked)):
            raise ValueError('duplicate or overlong prediction')
        if not relevant:
            negatives += 1
            correct_empty += not ranked
            continue
        positives += 1
        found = len(relevant.intersection(ranked))
        hits += bool(found)
        recalls += found / len(relevant)
        precisions += found / k
        reciprocal += next((1 / i for i, item in enumerate(ranked, 1) if item in relevant), 0)
    return {
        'positive_count': positives,
        'no_answer_count': negatives,
        'hit_at_k': hits / positives if positives else None,
        'recall_at_k': recalls / positives if positives else None,
        'precision_at_k': precisions / positives if positives else None,
        'mrr_at_k': reciprocal / positives if positives else None,
        'no_answer_accuracy': correct_empty / negatives if negatives else None,
    }
