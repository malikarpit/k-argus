"""Check actual guest unit generation without starting or configuring a guest."""
import importlib.util
from pathlib import Path
import shlex
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


class NormalAuthorityWiringTests(unittest.TestCase):
    def test_normal_authority_presents_to_normal_pep(self):
        source = Path(__file__).resolve().parents[1] / "guest/guest.py"
        spec = importlib.util.spec_from_file_location("normal_wiring_guest", source)
        guest = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(guest)
        commands = {}
        identities = {"_kd_assess": 2101, "_kd_auth": 2102, "_kd_pep": 2103}

        class UnitsCaptured(Exception):
            pass

        def capture(name, user, command, extra=""):
            commands[name] = shlex.split(command)
            if name == "pep":
                raise UnitsCaptured

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            with (
                patch.object(guest, "ROOT", root),
                patch.object(guest.platform, "system", return_value="Linux"),
                patch.object(guest.Path, "read_text", return_value="lockdown,bpf"),
                patch.object(guest.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=2200)),
                patch.object(guest, "directory"),
                patch.object(guest, "run") as run,
                patch.object(guest, "provision_key", side_effect=lambda folder, name, user: root / name),
                patch.object(guest, "public_key", return_value=bytes(32)),
                patch.object(guest, "uid", side_effect=lambda user: identities[user]),
                patch.object(guest, "unit", side_effect=capture),
            ):
                with self.assertRaises(UnitsCaptured):
                    guest.setup()
                self.assertTrue(all(call.args[0][0] == "usermod" for call in run.call_args_list))

        auth, pep = commands["auth"], commands["pep"]
        self.assertIn("--pep-socket", auth)
        self.assertEqual(auth[auth.index("--pep-socket") + 1], pep[pep.index("--socket-path") + 1])
        self.assertEqual(auth[auth.index("--pep-socket") + 1], "/run/kargus-demo/normal-pep/pep.sock")
        self.assertEqual(pep[pep.index("--allowed-client-uid") + 1], str(identities["_kd_auth"]))
        self.assertIn("--presenter-key-file", auth)
        self.assertNotIn("--disallow-strict-certificate-binding", auth)


if __name__ == "__main__":
    unittest.main()
