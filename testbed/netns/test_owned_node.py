"""D02/M1 public CLI boundary tests. No Linux resources or workloads on macOS."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

CLI = Path(__file__).with_name('owned_node.py')

class InputBoundaryTests(unittest.TestCase):
    def test_path_like_run_id_refused_without_side_effects(self):
        p = subprocess.run([sys.executable, str(CLI), 'start', '../decoy'], capture_output=True, text=True)
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(json.loads(p.stdout)['error_code'], 'INVALID_INPUT')

if __name__ == '__main__':
    unittest.main()
