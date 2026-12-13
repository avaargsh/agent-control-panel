"""Exact lexical postings baseline for synthetic scoped discovery."""
import heapq
from collections import Counter, defaultdict
from dataclasses import dataclass
from types import MappingProxyType
from typing import Mapping

from discovery import check_k, tokens


@dataclass(frozen=True)
class Index:
    postings: Mapping[str, tuple[str, ...]]
    eligible_count: int


@dataclass(frozen=True)
class Result:
    ids: tuple[str, ...]
    matched_candidates: int
    postings_visited: int


def build(corpus, tenant, effect):
    if not tenant or not effect:
        raise ValueError('explicit scope required')
    seen, postings = set(), defaultdict(list)
    eligible = 0
    for cap in corpus:
        if not cap.id or cap.id in seen:
            raise ValueError('empty or duplicate capability ID')
        seen.add(cap.id)
        if cap.tenant != tenant or cap.effect != effect or cap.active is not True:
            continue
        eligible += 1
        for term in tokens(cap.description):
            postings[term].append(cap.id)
    frozen = {term: tuple(sorted(ids)) for term, ids in sorted(postings.items())}
    return Index(MappingProxyType(frozen), eligible)


def search(index, query, k):
    check_k(k)
    counts = Counter()
    visited = 0
    for term in sorted(tokens(query)):
        ids = index.postings.get(term, ())
        visited += len(ids)
        counts.update(ids)
    best = heapq.nsmallest(k, counts.items(), key=lambda pair: (-pair[1], pair[0]))
    return Result(tuple(cid for cid, _ in best), len(counts), visited)
