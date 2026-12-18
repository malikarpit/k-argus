import copy
import json
import os
import sys
import tracemalloc
import unittest

guest_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../guest"))
if guest_dir not in sys.path:
    sys.path.insert(0, guest_dir)

try:
    from d05_manifest import validate_manifest
except ImportError:
    from testbed.phase2.guest.d05_manifest import validate_manifest


def sample():
    return {"schema": "kargus.demo.workload.v1", "node": "node-1", "programs": [
        {"id": "parent", "path": "bin/parent", "args": ["--label", "λ"],
         "env": {"LANG": "C"}, "start": 0},
        {"id": "child", "path": "bin/child.py", "args": [], "env": {}, "start": 0},
    ]}


class ManifestTests(unittest.TestCase):
    def test_valid_order_concurrency_and_independent_copy(self):
        data = sample()
        result = validate_manifest(data)
        self.assertEqual(result, data)
        result["programs"][0]["args"].append("new")
        result["programs"][0]["env"]["LANG"] = "changed"
        self.assertEqual(data["programs"][0]["args"], ["--label", "λ"])
        self.assertEqual(data["programs"][0]["env"]["LANG"], "C")
        self.assertEqual(validate_manifest({**sample(), "programs": sample()["programs"][:1]})["node"], "node-1")

    def test_fields_and_types_fail_closed(self):
        for bad in [None, [], "{}", 1, {**sample(), "extra": 0},
                    {**sample(), "schema": "other"}, {**sample(), "node": ""},
                    {**sample(), "programs": []}, {**sample(), "programs": [None]}]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                validate_manifest(bad)
        for key, value in [("id", ""), ("args", "x"), ("env", []), ("start", True),
                           ("start", -1), ("start", 0.5), ("args", [None]),
                           ("env", {"K": None}), ("env", {1: "x"})]:
            data = sample()
            data["programs"][0][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                validate_manifest(data)
        data = sample()
        data["programs"][0]["extra"] = 1
        with self.assertRaises(ValueError):
            validate_manifest(data)

    def test_duplicate_ids_and_unsafe_paths(self):
        data = sample()
        data["programs"][1]["id"] = "parent"
        with self.assertRaises(ValueError):
            validate_manifest(data)
        for path in ["", "/abs", "../x", "a/../x", "./x", "a/./x", "a//x", "x/", "a\0b"]:
            data = sample()
            data["programs"][0]["path"] = path
            with self.subTest(path=path), self.assertRaises(ValueError):
                validate_manifest(data)

    def test_unicode_and_string_byte_limits(self):
        for bad in ["\ud800", "x\0y", "é" * 2049]:
            data = sample()
            data["programs"][0]["args"] = [bad]
            with self.subTest(bad=repr(bad)), self.assertRaises(ValueError):
                validate_manifest(data)
        data = sample()
        data["programs"][0]["args"] = ["é" * 2048]
        self.assertEqual(validate_manifest(data), data)

    def test_exact_serialized_size_limit(self):
        data = sample()
        data["programs"][0]["args"] = ["a" * 4000] * 16 + [""]
        size = lambda: len(json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode())
        data["programs"][0]["args"][-1] = "b" * (65536 - size())
        self.assertEqual(size(), 65536)
        self.assertEqual(validate_manifest(data), data)
        data["programs"][0]["args"][-1] += "b"
        self.assertEqual(size(), 65537)
        with self.assertRaises(ValueError):
            validate_manifest(data)

    def test_very_large_string_is_refused(self):
        data = sample()
        data["programs"][0]["args"] = ["x" * 4000000]
        tracemalloc.start()
        try:
            with self.assertRaises(ValueError):
                validate_manifest(data)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 2000000)

    def test_count_and_aggregate_boundaries(self):
        data = sample()
        for key, value in [("args", ["x"] * 33), ("env", {str(i): "x" for i in range(17)})]:
            modified = copy.deepcopy(data)
            modified["programs"][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate_manifest(modified)
        data["programs"] = [{**data["programs"][0], "id": str(i)} for i in range(17)]
        with self.assertRaises(ValueError):
            validate_manifest(data)
        data = sample()
        data["programs"][0]["args"] = ["a" * 4096] * 16
        with self.assertRaises(ValueError):
            validate_manifest(data)
        data["programs"][0]["args"] = ["a" * 4000] * 16
        self.assertLess(len(json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode()), 65536)
        self.assertEqual(validate_manifest(data), data)


if __name__ == "__main__":
    unittest.main()
