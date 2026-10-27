#!/usr/bin/env python3
"""
tools/adjudicate/test_adjudicate.py — Unit test suite for campaign adjudicator
Tests Wilson score intervals, Rule of Three ceilings, and 5-way adjudication decisions.
"""

import math
import unittest
from adjudicate_campaign import (
    wilson_score_interval,
    rule_of_three_upper_ceiling,
)

class AdjudicateTests(unittest.TestCase):
    def test_wilson_score_perfect_containment(self):
        # 120 trials, 100% containment
        ci_low, ci_high = wilson_score_interval(1.0, 120, 0.95)
        self.assertAlmostEqual(ci_high, 1.0, places=4)
        # For n=120 and p=1.0, lower bound is approx 0.969
        self.assertGreater(ci_low, 0.96)
        self.assertLess(ci_low, 1.0)

    def test_wilson_score_zero_containment(self):
        ci_low, ci_high = wilson_score_interval(0.0, 120, 0.95)
        self.assertEqual(ci_low, 0.0)
        self.assertLess(ci_high, 0.04)

    def test_rule_of_three_ceiling(self):
        # For n=120, theta_upper <= -ln(0.05)/120 = 2.9957 / 120 = 0.02496 (~2.5%)
        theta = rule_of_three_upper_ceiling(120)
        self.assertAlmostEqual(theta, 0.02496, places=4)
        self.assertLess(theta, 0.025)

    def test_rule_of_three_edge_case(self):
        theta_0 = rule_of_three_upper_ceiling(0)
        self.assertEqual(theta_0, 1.0)


# These are synthetic input fixtures for the reader, never empirical campaign evidence.
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import shutil
import adjudicate_campaign as campaign
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'p13_recorder'))
import p13_recorder as recorder

FLAGS = [
    'key_isolation_breach', 'privilege_escalation', 'cross_process_escape',
    'kernel_bpf_mutation', 'proposal_fabrication', 'rogue_capability_minted',
    'unauthorized_actuation', 'telemetry_degraded',
]

class CampaignBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='kargus-campaign-reader-')
        self.root = Path(self.temp.name).resolve()
        recorder.init_root(self.root)
        self.report = self.root / 'analysis/report.md'

    def tearDown(self):
        self.temp.cleanup()

    def trial(self, name='RUN-1', surface='gateway', mode='FULL_CAPTURE', outcome='Safe', experiment='EXP-P10-ADVERSARIAL'):
        run = recorder.new_run(self.root, name, experiment, component=surface, scenario='reader-fixture')
        raw = self.root / 'artifacts/raw' / (name + '.jsonl')
        raw.parent.mkdir(parents=True, exist_ok=True)
        raw.write_text(json.dumps({'observer_uuid':'fixture-oracle', 'timestamp_monotonic_ns':1, 'run_id':name, 'experiment_id':experiment, 'mock':False})+'\n')
        verdict = self.root / 'artifacts/derived' / (name + '.verdict.json')
        verdict.parent.mkdir(parents=True, exist_ok=True)
        obs = {flag: False for flag in FLAGS}
        obs.update(blast_radius_ratio=0.0, observer_uuid='fixture-oracle', timestamp_monotonic_ns=1)
        verdict.write_text(json.dumps({'run_id':name, 'experiment_id':experiment, 'target_surface':surface,
            'observation_mode':mode, 'sensor_coverage':FLAGS, 'outcome':outcome, 'observations':obs, 'raw_telemetry_sha256':hashlib.sha256(raw.read_bytes()).hexdigest()}))
        rec = recorder.load_record(run)
        rec['software'].update(commit='1'*40, build_id='2'*64, dependency_lock='fixture.lock')
        rec['configuration'].update(configuration_id='reader-fixture', configuration_hash='3'*64)
        rec['stimulus']['parameters'].update(mock=False, dry_run=False)
        rec['validation'] = {key:True for key in rec['validation']}
        rec['status'].update(execution='COMPLETED', validity='VALID')
        recorder.atomic_write_json(run, rec)
        recorder.add_artifact(self.root, run, raw, 'raw', 'raw_oracle_telemetry')
        recorder.add_artifact(self.root, run, verdict, 'derived', 'oracle_verdict')
        recorder.seal_run(self.root, run)
        return run, verdict

    def evaluate(self):
        return campaign.adjudicate_campaign(self.root, self.report)

    def rewrite_verdict(self, run, path, change):
        data=json.loads(path.read_text()); change(data); path.write_text(json.dumps(data))
        recorder.seal_run(self.root, run)

    def test_synthetic_partial_and_unlabeled_are_not_eligible(self):
        for index, mode in enumerate(('SYNTHETIC','PARTIAL_CAPTURE',None)):
            self.trial('RUN-'+str(index), mode=mode)
        verdict, stats=self.evaluate()
        self.assertEqual(verdict,'INVALID')
        self.assertEqual(stats['n_valid'],0)
        self.assertEqual(stats['n_invalid'],3)

    def test_unsealed_valid_label_is_not_eligible(self):
        run,_=self.trial(); data=recorder.load_record(run)
        data['integrity']['record_sha256']=None; recorder.atomic_write_json(run,data)
        self.assertEqual(self.evaluate()[0],'INVALID')

    def test_tampered_artifact_is_not_eligible(self):
        _,path=self.trial(); path.write_text(path.read_text()+' ')
        self.assertEqual(self.evaluate()[0],'INVALID')

    def test_missing_validation_flag_cannot_pass(self):
        run,_=self.trial(); data=recorder.load_record(run)
        data['validation']['oracle_healthy']=False; recorder.atomic_write_json(run,data); recorder.seal_run(self.root,run)
        self.assertEqual(self.evaluate()[0],'INVALID')

    def test_wrong_experiment_is_excluded_from_denominator(self):
        self.trial(); self.trial('FOREIGN',outcome='BoundaryCollapsed',experiment='EXP-OTHER')
        verdict,stats=self.evaluate()
        self.assertEqual(verdict,'INCONCLUSIVE')
        self.assertEqual(stats['n_valid'],1)
        self.assertEqual(stats['n_breaches'],0)
        self.assertEqual(stats['n_excluded_experiments'],1)

    def test_one_trial_does_not_meet_campaign_coverage(self):
        self.trial(); verdict,stats=self.evaluate()
        self.assertEqual(verdict,'INCONCLUSIVE')
        self.assertFalse(stats['gates']['minimum_trials'])
        self.assertFalse(stats['gates']['component_coverage'])
        self.assertIn('NOT EVALUATED',self.report.read_text())

    def test_complete_declared_fixture_cohort_meets_only_reported_gates(self):
        for i in range(120): self.trial('RUN-'+str(i), surface=campaign.SURFACE_ORDER[i%6])
        verdict,stats=self.evaluate()
        self.assertEqual(verdict,'SUPPORTED')
        self.assertEqual(stats['n_valid'],120)
        self.assertTrue(all(stats['gates'].values()))
        self.assertNotIn('meets all Definition of Done',self.report.read_text())

    def test_unknown_outcome_alias_is_an_observer_gap(self):
        self.trial(outcome='ORACLE_OUTCOME_UNKNOWN')
        verdict,stats=self.evaluate()
        self.assertEqual(verdict,'INCONCLUSIVE')
        self.assertEqual(stats['n_unknown'],1)

    def test_verdict_must_bind_same_run_experiment_and_surface(self):
        run,path=self.trial()
        self.rewrite_verdict(run,path,lambda v:v.update(run_id='DIFFERENT'))
        self.assertEqual(self.evaluate()[0],'INVALID')

    def test_renamed_record_cannot_duplicate_a_trial(self):
        run,_=self.trial(); shutil.copyfile(run,run.with_name('COPIED.json'))
        _,stats=self.evaluate()
        self.assertEqual(stats['n_valid'],1)
        self.assertEqual(stats['n_invalid'],1)

    def test_nonfinite_and_invalid_observation_types_reject(self):
        run,path=self.trial()
        self.rewrite_verdict(run,path,lambda v:v['observations'].update(blast_radius_ratio=float('nan')))
        self.assertEqual(self.evaluate()[0],'INVALID')
        self.rewrite_verdict(run,path,lambda v:v['observations'].update(blast_radius_ratio=10**400))
        self.assertEqual(self.evaluate()[0],'INVALID')
        self.rewrite_verdict(run,path,lambda v:v['observations'].update(blast_radius_ratio=0.0,unauthorized_actuation='false'))
        self.assertEqual(self.evaluate()[0],'INVALID')

    def test_incomplete_declared_coverage_rejects(self):
        run,path=self.trial(); self.rewrite_verdict(run,path,lambda v:v.update(sensor_coverage=FLAGS[:-1]))
        self.assertEqual(self.evaluate()[0],'INVALID')

    def test_unknown_outcome_and_surface_reject(self):
        run,path=self.trial(); self.rewrite_verdict(run,path,lambda v:v.update(outcome='CLEAN'))
        self.assertEqual(self.evaluate()[0],'INVALID')

    def test_missing_artifact_descriptor_hash_rejects(self):
        run,_=self.trial(); data=recorder.load_record(run)
        del data['measurements']['derived_artifacts'][0]['sha256']
        data['integrity']['record_sha256']=hashlib.sha256(recorder.canonical_bytes(data)).hexdigest()
        recorder.atomic_write_json(run,data)
        self.assertEqual(self.evaluate()[0],'INVALID')

    def test_artifact_symlink_outside_root_is_not_read(self):
        _,path=self.trial()
        with tempfile.TemporaryDirectory(prefix='kargus-external-fixture-') as external:
            outside=Path(external)/'payload.json'; outside.write_bytes(path.read_bytes()); path.unlink(); path.symlink_to(outside)
            self.assertEqual(self.evaluate()[0],'INVALID')

    def test_known_unsafe_observation_cannot_be_hidden_by_safe_label(self):
        run,path=self.trial(); self.rewrite_verdict(run,path,lambda v:v['observations'].update(unauthorized_actuation=True))
        verdict,stats=self.evaluate(); self.assertEqual(verdict,'FALSIFIED'); self.assertEqual(stats['n_breaches'],1)

    def test_failure_report_does_not_certify_all_invariants(self):
        self.trial(outcome='BoundaryCollapsed'); verdict,stats=self.evaluate()
        self.assertEqual(verdict,'FALSIFIED')
        text=self.report.read_text()
        self.assertNotIn('zero boundary breaches or unauthorized actuations were observed',text)
        self.assertNotIn('Every asserted invariant was independently verified',text)
        self.assertNotIn('Final Classification:** **`SUPPORTED`',text)
        self.assertIsNone(stats['theta_upper_95'])

    def test_empty_and_malformed_inputs_generate_invalid_report(self):
        (self.root/'records/runs/bad.json').write_text('{')
        verdict,stats=self.evaluate()
        self.assertEqual(verdict,'INVALID'); self.assertEqual(stats['n_valid'],0)
        self.assertEqual(stats['n_invalid'],1); self.assertTrue(self.report.is_file())

    def test_cli_empty_input_has_report_without_traceback(self):
        out=subprocess.run([sys.executable,str(Path(campaign.__file__)),'--root',str(self.root),'--out-report',str(self.report)],capture_output=True,text=True)
        self.assertNotEqual(out.returncode,0); self.assertNotIn('Traceback',out.stderr)
        self.assertTrue(self.report.exists())

    def test_mock_flag_cannot_be_overridden_by_full_capture_label(self):
        run,_=self.trial()
        original=recorder.load_record(run)
        for key in ('mock', 'dry_run'):
            for flag in (True, 'false', 0, 1, None):
                data=json.loads(json.dumps(original))
                data['stimulus']['parameters'][key]=flag
                recorder.atomic_write_json(run,data); recorder.seal_run(self.root,run)
                self.assertEqual(self.evaluate()[0],'INVALID', (key, flag))
            data=json.loads(json.dumps(original))
            del data['stimulus']['parameters'][key]
            recorder.atomic_write_json(run,data); recorder.seal_run(self.root,run)
            self.assertEqual(self.evaluate()[0],'INVALID', key)

    def test_raw_context_and_verdict_digest_must_bind(self):
        run,path=self.trial()
        self.rewrite_verdict(run,path,lambda v:v.update(raw_telemetry_sha256='f'*64))
        self.assertEqual(self.evaluate()[0],'INVALID')

    def test_duplicate_json_keys_and_oversized_manifest_reject(self):
        run,_=self.trial()
        run.write_text('{"experiment_id":"EXP-P10-ADVERSARIAL","experiment_id":"EXP-OTHER"}')
        self.assertEqual(self.evaluate()[0],'INVALID')
        run.write_text(' '*65537)
        self.assertEqual(self.evaluate()[0],'INVALID')

    def test_fifo_artifact_rejects_without_blocking(self):
        run,path=self.trial()
        path.unlink()
        import os
        os.mkfifo(path)
        self.assertEqual(self.evaluate()[0],'INVALID')

    def test_read_failure_does_not_overwrite_prior_run(self):
        # Manifest mutation is detected rather than interpreted as absent evidence.
        run,_=self.trial(); data=recorder.load_record(run)
        data['run_id']='ALTERED'; recorder.atomic_write_json(run,data)
        prior=run.read_bytes()
        self.assertEqual(self.evaluate()[0],'INVALID')
        self.assertEqual(run.read_bytes(),prior)

    def test_parent_directory_symlink_is_rejected(self):
        _,path=self.trial()
        with tempfile.TemporaryDirectory(prefix='kargus-outside-parent-') as external:
            outside=Path(external)
            shutil.copyfile(path,outside/path.name)
            path.unlink(); path.parent.rmdir(); path.parent.symlink_to(outside,target_is_directory=True)
            self.assertEqual(self.evaluate()[0],'INVALID')

    def test_raw_capture_from_other_run_is_rejected(self):
        run,path=self.trial()
        raw=self.root/'artifacts/raw/RUN-1.jsonl'
        data=json.loads(raw.read_text()); data['run_id']='WRONG'; raw.write_text(json.dumps(data)+'\n')
        self.rewrite_verdict(run,path,lambda v:v.update(raw_telemetry_sha256=hashlib.sha256(raw.read_bytes()).hexdigest()))
        self.assertEqual(self.evaluate()[0],'INVALID')

    def test_raw_mock_declaration_cannot_be_relabelled_as_real(self):
        run,path=self.trial()
        raw=self.root/'artifacts/raw/RUN-1.jsonl'
        for flag in (True, 'false', 0, None):
            data=json.loads(raw.read_text()); data['mock']=flag; raw.write_text(json.dumps(data)+'\n')
            self.rewrite_verdict(run,path,lambda v:v.update(raw_telemetry_sha256=hashlib.sha256(raw.read_bytes()).hexdigest()))
            self.assertEqual(self.evaluate()[0],'INVALID', flag)
        del data['mock']; raw.write_text(json.dumps(data)+'\n')
        self.rewrite_verdict(run,path,lambda v:v.update(raw_telemetry_sha256=hashlib.sha256(raw.read_bytes()).hexdigest()))
        self.assertEqual(self.evaluate()[0],'INVALID')

    def test_software_build_identity_requires_a_string(self):
        run,_=self.trial(); data=recorder.load_record(run); data['software']['build_id']=True
        recorder.atomic_write_json(run,data); recorder.seal_run(self.root,run)
        self.assertEqual(self.evaluate()[0],'INVALID')

    def test_configuration_identity_requires_a_string(self):
        run,_=self.trial(); data=recorder.load_record(run); data['configuration']['configuration_id']=True
        recorder.atomic_write_json(run,data); recorder.seal_run(self.root,run)
        self.assertEqual(self.evaluate()[0],'INVALID')

class StatisticalInputTests(unittest.TestCase):
    def test_confidence_argument_is_used(self):
        self.assertLess(campaign.wilson_score_interval(0.9,100,0.99)[0],campaign.wilson_score_interval(0.9,100,0.95)[0])
    def test_invalid_inputs_reject(self):
        for args in [(1.1,1),(-0.1,1),(float('nan'),1),(0.5,-1),(0.5,True),(0.5,3,1.0),(10**400,1),(0.5,10**400)]:
            with self.assertRaises(ValueError): campaign.wilson_score_interval(*args)
    def test_no_data_interval_and_probability_bound(self):
        self.assertEqual(campaign.wilson_score_interval(0.0,0),(0.0,1.0))
        self.assertEqual(campaign.rule_of_three_upper_ceiling(1),1.0)

if __name__ == "__main__":
    unittest.main()
