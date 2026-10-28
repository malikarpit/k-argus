"""No runtime canary may modify unowned services or trace system PID 1."""
import importlib.util
import unittest
from pathlib import Path
from unittest import mock

MODULE = Path(__file__).resolve().parents[2] / 'testbed/scripts/test_c04_b01_deployment_isolation.py'
spec = importlib.util.spec_from_file_location('assessor_probe_under_test', MODULE)
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class RuntimeProbeSafetyTests(unittest.TestCase):
    def test_unqualified_linux_probe_is_blocked_before_subprocess(self):
        case = probe.TestAssessorDeploymentIsolation('test_06_linux_runtime_probes')
        with mock.patch.object(probe.platform, 'system', return_value='Linux'), mock.patch.object(
            probe.subprocess, 'run', side_effect=AssertionError('unowned command attempted')
        ) as command:
            with self.assertRaisesRegex(unittest.SkipTest, 'BLOCKED.*owned'):
                case.test_06_linux_runtime_probes()
            command.assert_not_called()

    def test_lima_presence_does_not_authorize_automatic_privileged_probe(self):
        case = probe.TestAssessorDeploymentIsolation('test_06_linux_runtime_probes')
        with mock.patch.object(probe.platform, 'system', return_value='Darwin'), mock.patch.object(
            probe.shutil, 'which', return_value='/fixture/limactl'
        ), mock.patch.object(probe.os.path, 'isdir', return_value=True), mock.patch.object(
            probe.subprocess, 'run', side_effect=AssertionError('unowned VM command attempted')
        ) as command:
            with self.assertRaisesRegex(unittest.SkipTest, 'BLOCKED.*owned'):
                case.test_06_linux_runtime_probes()
            command.assert_not_called()
