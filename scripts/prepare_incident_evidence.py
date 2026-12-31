#!/usr/bin/env python3
"""Prepare unsigned incident asset references for an existing ACP Workspace.

This offline helper performs no network call, database write, RunIntent
admission, task creation, object upload, workspace commit or permission grant.
"""
import argparse
import calendar
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

MAX_BINDING_BYTES = 8192
LIMITS = {'rca': 4 << 20, 'usage': 2 << 20, 'comparison': 32 << 10}
NAMES = {'rca': 'sre-rca', 'usage': 'usage-export', 'comparison': 'data-comparison'}
SHA = re.compile(r'[0-9a-f]{64}')
ID = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}')
UUID = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')
MINUTE = re.compile(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:00Z')
STAMP = re.compile(r'(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z')
NANO = 10**9
SCOPE_KEYS = ('tenant_id','cluster_id','namespace','service_name','service_uid')
TARGET_KEYS = ('tenant_id','project_id','session_id','workspace_id','run_intent_id','request_digest')
DATA_FLAGS = ('same_cluster_verified','source_authenticated','source_event_completeness_verified',
              'iam_verified','business_impact_verified','root_cause_verified',
              'answer_releasable','execution_authorized')
CONTEXT_FLAGS = ('same_cluster_verified','service_to_node_verified','service_to_gpu_verified',
                 'source_authenticated','independently_verified','root_cause_verified',
                 'business_impact_verified','recovery_verified','collection_authorized',
                 'capacity_authority','execution_authorized')
CHAIN_STATES = ('REPORTED_POD_REFERENCE_MATCH','NO_REPORTED_MATCH',
                'REFERENCE_WINDOWS_NOT_OVERLAPPING','ENDPOINT_SLICE_READ_UNBOUND')


def require(ok):
    if not ok:
        raise ValueError('invalid or unbound incident evidence')


def record(obj, fields):
    require(type(obj) is dict and set(obj) == set(fields))
    return obj


def false_flags(obj, fields):
    require(type(obj) is dict and all(obj.get(key) is False for key in fields))


def valid_id(value):
    return type(value) is str and ID.fullmatch(value) is not None and '..' not in value


def valid_hash(value):
    return type(value) is str and SHA.fullmatch(value) is not None


def pairs(items):
    obj, seen = {}, set()
    for key, value in items:
        folded = key.casefold()
        require(folded not in seen)
        seen.add(folded)
        obj[key] = value
    return obj


def reject_constant(_):
    raise ValueError('nonfinite JSON')


def read_pinned(path, pin, limit):
    """Open every component no-follow; hash the exact bounded bytes once."""
    require(valid_hash(pin))
    require(all(hasattr(os, f) for f in ('O_NOFOLLOW','O_NONBLOCK','O_DIRECTORY')))
    require('..' not in Path(path).parts)
    absolute = Path(os.path.abspath(path))
    require(bool(absolute.name))
    directory_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
    dir_fd = os.open('/',directory_flags)
    try:
        for part in absolute.parts[1:-1]:
            child = os.open(part,directory_flags,dir_fd=dir_fd)
            os.close(dir_fd)
            dir_fd = child
        before = os.stat(absolute.name,dir_fd=dir_fd,follow_symlinks=False)
        require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= limit)
        fd = os.open(absolute.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=dir_fd)
        try:
            opened = os.fstat(fd)
            require(stat.S_ISREG(opened.st_mode) and os.path.samestat(before,opened)
                    and before.st_size == opened.st_size)
            with os.fdopen(fd,'rb',closefd=False) as stream:
                raw = stream.read(limit+1)
            after = os.fstat(fd)
            require(os.path.samestat(opened,after) and len(raw) == opened.st_size == after.st_size
                    and len(raw) <= limit)
        finally:
            os.close(fd)
    finally:
        os.close(dir_fd)
    require(hashlib.sha256(raw).hexdigest() == pin)
    obj = json.loads(raw.decode('utf-8'),object_pairs_hook=pairs,parse_constant=reject_constant)
    return obj, len(raw)


def minute(value):
    require(type(value) is str and MINUTE.fullmatch(value) is not None)
    return datetime.fromisoformat(value).astimezone(timezone.utc)


def minute_text(value):
    return value.isoformat(timespec='seconds').replace('+00:00','Z')


def timestamp_ns(value):
    require(type(value) is str)
    match = STAMP.fullmatch(value)
    require(match is not None)
    return (calendar.timegm(datetime.fromisoformat(match[1]).timetuple()) * NANO
            + int((match[2] or '').ljust(9,'0')))


def validate_binding(binding):
    record(binding,('schema_version','target','service_scope','incident_start','incident_end','input_sha256'))
    require(binding['schema_version'] == 'acp.incident-evidence-target/v1')
    target = record(binding['target'],TARGET_KEYS)
    scope = record(binding['service_scope'],SCOPE_KEYS)
    require(all(valid_id(x) for x in scope.values())
            and all(valid_id(target[k]) for k in ('tenant_id','project_id','session_id','workspace_id'))
            and target['tenant_id'] == scope['tenant_id'])
    require(type(target['run_intent_id']) is str and UUID.fullmatch(target['run_intent_id']) is not None
            and type(target['request_digest']) is str and target['request_digest'].startswith('sha256:')
            and valid_hash(target['request_digest'][7:]))
    pins = record(binding['input_sha256'],LIMITS)
    require(all(valid_hash(v) for v in pins.values()) and len(set(pins.values())) == len(pins))
    start, end = minute(binding['incident_start']), minute(binding['incident_end'])
    require(timedelta(minutes=1) <= end-start <= timedelta(days=1))
    return start, end


def validate_rca(rca, scope, start, end):
    require(rca['schema_version'] == 'rca-report/v1')
    false_flags(rca,('independently_verified','execution_authorized'))
    ep, ctx = rca['endpoint_observation'], rca['ccp_gpu_context']
    require(ep['schema_version'] == 'endpoint-observation-summary/v1'
            and ctx['schema_version'] == 'sre.ccp-gpu-incident-context/v1')
    false_flags(ep,('source_authenticated','independently_verified','root_cause_verified','execution_authorized'))
    false_flags(ctx,CONTEXT_FLAGS)
    require(ep['target'] == {'namespace':scope['namespace'],'name':scope['service_name'],'uid':scope['service_uid']})
    capture = ep['capture_sha256']
    require(valid_hash(capture) and ctx['endpoint_capture_sha256'] == capture)
    incident_id = 'endpoint-'+capture
    require(rca['incident']['incident_id'] == incident_id
            and rca['incident']['scope'] == scope['namespace']+'/'+scope['service_name']
            and ep['reported_classification'] == 'NO_READY_ENDPOINTS_OBSERVED'
            and type(ep['reported_ready_endpoints']) is int and ep['reported_ready_endpoints'] == 0
            and ctx['association'] == 'REPORTED_NAMESPACE_AND_TIME_WINDOW_ONLY'
            and ctx['reported_namespace_matches'] is True and ctx['reported_time_windows_overlap'] is True)
    a,b = timestamp_ns(ep['reported_collection_started_at']),timestamp_ns(ep['reported_observed_at'])
    require(timestamp_ns(minute_text(start)) <= a <= b < timestamp_ns(minute_text(end)))
    gpu = ctx['gpu_observation']
    false_flags(gpu,('source_authenticated','independently_verified','root_cause_verified',
                     'physical_gpu_mapping_verified','live_observation','capacity_authority','execution_authorized'))
    require(gpu['schema_version'] == 'sre.ccp-gpu-capture-summary/v1'
            and gpu['scope']['namespace'] == scope['namespace']
            and valid_hash(gpu['archive_sha256']))
    chain = ctx['reported_reference_chain']
    false_flags(chain,('node_uid_independently_verified','physical_gpu_mapping_verified','complete_occupancy_known'))
    state = chain['status']
    require(type(state) is str and state in CHAIN_STATES)
    return incident_id, {'endpoint_capture_sha256':capture,'gpu_capture_sha256':gpu['archive_sha256'],
                         'reported_reference_state':state,
                         'reported_endpoint_classification':ep['reported_classification']}


def validate_comparison(comparison, usage, binding, context, start, end):
    scope, pins = binding['service_scope'], binding['input_sha256']
    require(comparison['schema_version'] == 'data-agent.reported-incident-usage/v1'
            and comparison['status'] == 'PINNED_REPORTED_WINDOW_COMPARISON')
    false_flags(comparison,DATA_FLAGS)
    require(comparison['affected_tenant_count'] is None and comparison['gpu_attributable_failed_requests'] is None)
    require(comparison['input_sha256'] == {key:pins[key] for key in ('rca','usage')}
            and comparison['scope'] == scope and comparison['reported_sre_context'] == context
            and comparison['bucket_coverage_complete'] is True)
    record(usage,('schema_version','data_origin','metric_contract','scope','interval_seconds','rows'))
    require(usage['schema_version'] == 'data-agent.inference-service-usage/v1'
            and usage['scope'] == scope and usage['data_origin'] in ('SYNTHETIC','OPERATOR_EXPORT_UNVERIFIED')
            and usage['data_origin'] == comparison['data_origin']
            and usage['metric_contract'] == comparison['metric_contract'] == 'terminal-inference-requests/v1'
            and type(usage['interval_seconds']) is int and usage['interval_seconds'] == 60)
    buckets = (end-start)//timedelta(minutes=1)
    for field,a,b in (('baseline',start-(end-start),start),('incident_window',start,end)):
        window = comparison[field]
        require(window['start'] == minute_text(a) and window['end_exclusive'] == minute_text(b)
                and type(window['bucket_count']) is int and window['bucket_count'] == buckets)
    # ACP only checks the operator-selected binding and Data Agent's receipt
    # references. It does not independently recompute/verify metric values.


def prepare(binding_path, binding_sha256, artifact_paths):
    binding,_ = read_pinned(binding_path,binding_sha256,MAX_BINDING_BYTES)
    start,end = validate_binding(binding)
    loaded = {key:read_pinned(artifact_paths[key],binding['input_sha256'][key],limit)
              for key,limit in LIMITS.items()}
    rca, usage, comparison = (loaded[key][0] for key in ('rca','usage','comparison'))
    incident_id,context = validate_rca(rca,binding['service_scope'],start,end)
    validate_comparison(comparison,usage,binding,context,start,end)
    assets = []
    for key in LIMITS:
        pin = binding['input_sha256'][key]
        # Existing workspace.Asset wire shape; content-specific logical paths
        # forbid an updated observation from silently replacing an older one.
        assets.append({'path':f'incidents/{incident_id}/{NAMES[key]}-{pin}.json',
                       'digest':'sha256:'+pin,'size_bytes':loaded[key][1]})
    return {'schema_version':'acp.incident-evidence-asset-candidates/v1',
            'status':'UNVERIFIED_ASSET_CANDIDATES_ONLY','target':binding['target'],
            'service_scope':binding['service_scope'],'incident_id':incident_id,
            'incident_start':binding['incident_start'],'incident_end':binding['incident_end'],
            'binding_sha256':binding_sha256,'data_origin':usage['data_origin'],
            'reported_sre_context':context,
            'asset_candidates':sorted(assets,key=lambda asset:asset['path']),
            'run_intent_verified':False,'task_created':False,'workspace_committed':False,
            'iam_verified':False,'signed_evidence':False,'source_authenticated':False,
            'same_cluster_verified':False,'source_event_completeness_verified':False,
            'business_impact_verified':False,'root_cause_verified':False,
            'answer_releasable':False,'execution_authorized':False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    for flag in ('binding','binding-sha256','rca','usage','comparison'):
        parser.add_argument('--'+flag,required=True)
    args = parser.parse_args(argv)
    try:
        result=prepare(args.binding,args.binding_sha256,{key:getattr(args,key) for key in LIMITS})
        output=json.dumps(result,sort_keys=True,indent=2,allow_nan=False)
    except (OSError,ValueError,TypeError,KeyError,AttributeError,OverflowError,RecursionError):
        print('UNKNOWN: incident evidence binding rejected; no asset candidates emitted',file=sys.stderr)
        return 2
    print(output)
    return 0


if __name__ == '__main__':
    sys.exit(main())
