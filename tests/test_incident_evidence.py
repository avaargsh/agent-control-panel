"""ACP consumer compatibility tests; all inputs are explicitly synthetic."""
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'scripts/prepare_incident_evidence.py'
FIXTURES = ROOT / 'tests/fixtures/incident_evidence'
PINS = {
    'rca': 'bbcb0286ba9a910ad7e0c2613f427a0f6c02effc036c586ace51825334526170',
    'usage': 'cb207bb77e776059965c85b1d3db04a755d6b6d3bb3c1a48a28e0e60957b3cf0',
    'comparison': '7c290ae9d7f8b26344f1714b11b35387ab14f71af192aeb8debe24736babfd3c',
}
FILENAMES = {'rca':'sre_rca.synthetic.json','usage':'usage.synthetic.json','comparison':'comparison.synthetic.json'}
SCOPE = {'tenant_id':'tenant-a','cluster_id':'cluster-a','namespace':'demo',
         'service_name':'checkout','service_uid':'demo-service'}
TARGET = {'tenant_id':'tenant-a','project_id':'project-a','session_id':'session-a',
          'workspace_id':'workspace-a','run_intent_id':'11111111-1111-4111-8111-111111111111',
          'request_digest':'sha256:'+'a'*64}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


class IncidentEvidenceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.raw = {k:(FIXTURES/v).read_bytes() for k,v in FILENAMES.items()}
        self.assertEqual({k:digest(v) for k,v in self.raw.items()}, PINS)
        self.binding = {'schema_version':'acp.incident-evidence-target/v1',
                        'target':dict(TARGET),'service_scope':dict(SCOPE),
                        'incident_start':'2026-12-05T00:00:00Z',
                        'incident_end':'2026-12-05T00:02:00Z','input_sha256':dict(PINS)}

    def mutate(self, name, change):
        payload = json.loads(self.raw[name])
        change(payload)
        self.raw[name] = json.dumps(payload).encode()
        self.binding['input_sha256'][name] = digest(self.raw[name])

    def command(self):
        b = json.dumps(self.binding).encode()
        (self.dir/'binding.json').write_bytes(b)
        for k,v in self.raw.items():
            (self.dir/(k+'.json')).write_bytes(v)
        return [sys.executable,str(SCRIPT),'--binding',str(self.dir/'binding.json'),
                '--binding-sha256',digest(b),
                '--rca',str(self.dir/'rca.json'),'--usage',str(self.dir/'usage.json'),
                '--comparison',str(self.dir/'comparison.json')]

    def run_cli(self, cmd):
        return subprocess.run(cmd,capture_output=True,text=True,timeout=15)

    def accept(self, cmd):
        p = self.run_cli(cmd)
        self.assertEqual(p.returncode,0,p.stderr)
        return json.loads(p.stdout)

    def deny(self, cmd):
        p = self.run_cli(cmd)
        self.assertEqual(p.returncode,2,p.stderr)
        self.assertEqual(p.stdout,'')
        self.assertIn('UNKNOWN',p.stderr)

    def test_actual_upstream_bytes_to_workspace_asset_candidates(self):
        cmd = self.command()
        out = self.accept(cmd)
        self.assertEqual(out, self.accept(cmd))
        frozen = (FIXTURES/'candidates.synthetic.json').read_bytes()
        self.assertEqual(self.run_cli(cmd).stdout.encode(), frozen)
        self.assertEqual(out['target'],TARGET)
        self.assertEqual(out['service_scope'],SCOPE)
        self.assertEqual(out['binding_sha256'],digest((self.dir/'binding.json').read_bytes()))
        self.assertEqual(out['status'],'UNVERIFIED_ASSET_CANDIDATES_ONLY')
        assets = out['asset_candidates']
        self.assertEqual(len(assets),3)
        self.assertEqual({a['digest'] for a in assets},{'sha256:'+d for d in PINS.values()})
        self.assertEqual({a['digest']:a['size_bytes'] for a in assets},
                         {'sha256:'+digest(v):len(v) for v in self.raw.values()})
        self.assertEqual([a['path'] for a in assets],sorted(a['path'] for a in assets))
        for key in ('run_intent_verified','task_created','workspace_committed','iam_verified',
                    'signed_evidence','execution_authorized','answer_releasable','business_impact_verified'):
            self.assertIs(out[key],False)
        self.assertNotIn('incident_window',out)
        self.assertNotIn('permit',out)
        self.assertNotIn('manifest_digest',out)

    def test_unpinned_or_tampered_binding_and_artifact(self):
        cmd = self.command()
        cmd[cmd.index('--binding-sha256')+1] = '0'*64
        self.deny(cmd)
        for name in self.raw:
            with self.subTest(name=name):
                cmd = self.command()
                p = self.dir/(name+'.json')
                p.write_bytes(p.read_bytes()+b' ')
                self.deny(cmd)

    def test_independent_scope_and_target_fields(self):
        for key in ('tenant_id','cluster_id','namespace','service_name','service_uid'):
            with self.subTest(key=key):
                old = self.binding['service_scope'][key]
                self.binding['service_scope'][key] = 'other'
                self.deny(self.command())
                self.binding['service_scope'][key] = old
        for key,value in (('tenant_id','other'),('workspace_id','../x'),('run_intent_id','not-uuid'),
                          ('request_digest','a'*64)):
            with self.subTest(key=key):
                old = self.binding['target'][key]
                self.binding['target'][key] = value
                self.deny(self.command())
                self.binding['target'][key] = old

    def test_repinning_does_not_bypass_cross_report_binding(self):
        original = copy.deepcopy(self.raw)
        pins = dict(PINS)
        for name,edit in (
            ('comparison',lambda d:d['input_sha256'].update(rca='0'*64)),
            ('comparison',lambda d:d['reported_sre_context'].update(gpu_capture_sha256='0'*64)),
            ('comparison',lambda d:d['scope'].update(service_uid='other')),
            ('comparison',lambda d:d['reported_sre_context'].update(reported_reference_state='NO_REPORTED_MATCH')),
            ('usage',lambda d:d['scope'].update(tenant_id='other')),
            ('rca',lambda d:d['endpoint_observation']['target'].update(uid='other')),
        ):
            with self.subTest(name=name):
                self.raw = copy.deepcopy(original)
                self.binding['input_sha256'] = dict(pins)
                self.mutate(name,edit)
                self.deny(self.command())

    def test_false_authority_claims_even_with_new_pin_rejected(self):
        original = copy.deepcopy(self.raw)
        for key,value in (('iam_verified',True),('answer_releasable',True),
                          ('same_cluster_verified',True),('execution_authorized',True),
                          ('affected_tenant_count',1),('gpu_attributable_failed_requests',44)):
            with self.subTest(key=key):
                self.raw = copy.deepcopy(original)
                self.binding['input_sha256'] = dict(PINS)
                self.mutate('comparison',lambda d:d.update({key:value}))
                self.deny(self.command())

    def test_explicit_window_and_metric_contract(self):
        for key,value in (('incident_start','2026-12-05T00:01:00Z'),('incident_end','2026-12-05T00:02:01Z')):
            with self.subTest(key=key):
                old=self.binding[key]
                self.binding[key]=value
                self.deny(self.command())
                self.binding[key]=old
        self.mutate('comparison',lambda d:d['baseline'].update(start='2026-12-04T23:59:00Z'))
        self.deny(self.command())

    def test_rebound_reference_cannot_move_observation_outside_window(self):
        self.mutate('rca',lambda d:d['endpoint_observation'].update(
            reported_observed_at='2026-12-05T00:02:00.000000001Z'))
        new_rca = self.binding['input_sha256']['rca']
        self.mutate('comparison',lambda d:d['input_sha256'].update(rca=new_rca))
        self.deny(self.command())

    def test_symlink_parent_and_fifo_rejected(self):
        cmd = self.command()
        parent = self.dir/'linked'
        parent.symlink_to(self.dir,target_is_directory=True)
        cmd[cmd.index('--rca')+1] = str(parent/'rca.json')
        self.deny(cmd)
        cmd = self.command()
        import os
        p = self.dir/'rca.json'
        p.unlink()
        os.mkfifo(p)
        self.deny(cmd)

    def test_alias_duplicate_and_symlink_denied(self):
        raw = self.raw['comparison'].replace(b'"answer_releasable": false',b'"answer_releasable": false, "Answer_Releasable": false')
        self.assertNotEqual(raw,self.raw['comparison'])
        self.raw['comparison']=raw
        self.binding['input_sha256']['comparison']=digest(raw)
        self.deny(self.command())
        self.raw['comparison']=(FIXTURES/FILENAMES['comparison']).read_bytes()
        self.binding['input_sha256']['comparison']=PINS['comparison']
        cmd=self.command()
        p=self.dir/'usage.json'; p.rename(self.dir/'actual.json'); p.symlink_to(self.dir/'actual.json')
        self.deny(cmd)


if __name__ == '__main__':
    unittest.main()
