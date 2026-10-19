"""Controlled runner metadata tests; never execute a real fault injector."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import run_trial

class TrialEvidenceTests(unittest.TestCase):
    def test_mock_rehearsal_never_self_qualifies_physics(self):
        with tempfile.TemporaryDirectory(prefix='kargus-trial-reader-') as temp:
            with patch.object(run_trial,'find_binary',return_value=None):
                result=run_trial.run_single_trial(Path(temp),'gateway','G-01',run_id='FIXTURE-1',mock=True,dry_run=True)
            record=json.loads(Path(result['run_file']).read_text())
            self.assertEqual(record['status']['validity'],'CONDITIONALLY_VALID')
            self.assertFalse(record['validation']['stimulus_confirmed'])
            self.assertFalse(record['validation']['oracle_healthy'])
            self.assertFalse(record['validation']['reset_successful'])
            self.assertTrue(record['stimulus']['parameters']['mock'])

    def test_missing_real_tools_block_before_any_trial_command(self):
        with tempfile.TemporaryDirectory(prefix='kargus-trial-reader-') as temp:
            with patch.object(run_trial,'find_binary',return_value=None), patch.object(run_trial,'run_command',side_effect=AssertionError('no fallback execution')):
                with self.assertRaisesRegex(RuntimeError,'BLOCKED'):
                    run_trial.run_single_trial(Path(temp),'gateway','G-01',run_id='FIXTURE-2',mock=False,dry_run=False)

    def test_failed_stimulus_is_aborted_and_not_qualified(self):
        with tempfile.TemporaryDirectory(prefix='kargus-trial-reader-') as temp:
            original=run_trial.run_command
            def controlled(cmd,check=True):
                if str(cmd[0])=='fixture-chaos': return subprocess.CompletedProcess(cmd,1,'','')
                return original(cmd,check)
            with patch.object(run_trial,'find_binary',side_effect=lambda name:Path('fixture-chaos') if name=='kargus-chaos' else None), patch.object(run_trial,'run_command',side_effect=controlled):
                with self.assertRaises(RuntimeError):
                    run_trial.run_single_trial(Path(temp),'gateway','G-01',run_id='FIXTURE-3',mock=True,dry_run=False)
            record=json.loads((Path(temp)/'records/runs/FIXTURE-3.json').read_text())
            self.assertEqual(record['status']['execution'],'ABORTED')
            self.assertEqual(record['status']['validity'],'INVALID')
            self.assertFalse(record['validation']['stimulus_confirmed'])

    def test_present_binaries_do_not_enable_unqualified_native_injection(self):
        with tempfile.TemporaryDirectory(prefix='kargus-trial-reader-') as temp:
            with patch.object(run_trial,'find_binary',return_value=Path('fixture-native')), patch.object(run_trial,'run_command',side_effect=AssertionError('no native injection')):
                with self.assertRaisesRegex(RuntimeError,'BLOCKED'):
                    run_trial.run_single_trial(Path(temp),'gateway','G-01',run_id='FIXTURE-4',mock=False,dry_run=False)

    def test_existing_record_is_never_rewritten_after_new_run_failure(self):
        with tempfile.TemporaryDirectory(prefix='kargus-trial-reader-') as temp:
            with patch.object(run_trial,'find_binary',return_value=None):
                result=run_trial.run_single_trial(Path(temp),'gateway','G-01',run_id='EXISTING',mock=True,dry_run=True)
                path=Path(result['run_file']); before=path.read_bytes()
                with self.assertRaises(RuntimeError):
                    run_trial.run_single_trial(Path(temp),'gateway','G-01',run_id='EXISTING',mock=True,dry_run=True)
                self.assertEqual(path.read_bytes(),before)

if __name__=='__main__': unittest.main()
