"""Execute production hook bodies with a typed-dispatch model, without loading BPF.

Adapters supply only arguments declared by BPF_PROG, including the appended return
when present. This also reproduces the old omission without undefined C calls.
Compiler instrumentation counts all function entries beneath the hook; it must
stay silent on inherited nonzero results. This is not a kernel chaining oracle.
"""
import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


SOURCE = Path(__file__).resolve().parents[1] / "src/kargus_lsm_exec.bpf.c"
HOOKS = {
    "kargus_bprm_check_security": "valid ? &bprm : NULL",
    "kargus_socket_connect": "valid ? &sock : NULL, NULL, 0",
    "kargus_file_open": "valid ? &file : NULL",
    "kargus_task_alloc": "valid ? &task : NULL, 0",
}


class PriorReturnTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        compiler = shutil.which("clang")
        if compiler is None:
            raise RuntimeError("clang is required for the production-hook oracle")
        cls.owned = tempfile.TemporaryDirectory(prefix="kargus-prior-return-")
        cls.addClassCleanup(cls.owned.cleanup)
        root = Path(cls.owned.name)
        source = SOURCE.read_text()
        adapters = []
        for name, args in HOOKS.items():
            signature = re.search(r"int BPF_PROG\(" + name + r",([^)]*)\)", source)
            if signature is None:
                raise RuntimeError("Missing production hook: " + name)
            if re.search(r",\s*int ret\s*$", signature.group(1)):
                args += ", inherited"
            adapters.append(
                f'if (strcmp(name, "{name}") == 0) return {name}({args});'
            )
        c_source = root / "oracle.c"
        c_source.write_text(
            '#include <limits.h>\n#include <stdio.h>\n#include <string.h>\n'
            '#define KARGUS_HOST_SYNTAX_CHECK 1\n#include ' + json.dumps(str(SOURCE)) + '\n'
            + r'''
#define NO_INSTRUMENT __attribute__((no_instrument_function))
static volatile unsigned int helper_entries;
void NO_INSTRUMENT __cyg_profile_func_enter(void *function, void *caller)
{
    (void)caller;
    if (function != (void *)kargus_bprm_check_security &&
        function != (void *)kargus_socket_connect &&
        function != (void *)kargus_file_open &&
        function != (void *)kargus_task_alloc)
        helper_entries++;
}
void NO_INSTRUMENT __cyg_profile_func_exit(void *function, void *caller)
{
    (void)function;
    (void)caller;
}
static int NO_INSTRUMENT dispatch(const char *name, int inherited, int valid)
{
    struct file file = {0};
    struct linux_binprm bprm = {.file = &file};
    struct socket sock = {0};
    struct task_struct task = {0};
    (void)inherited;
''' + '\n'.join(adapters) + r'''
    return INT_MIN;
}
int NO_INSTRUMENT main(int argc, char **argv)
{
    if (argc != 2)
        return 2;
    const int results[] = {INT_MIN, -4095, -13, -1, 0, 1, INT_MAX};
    unsigned int failures = 0;
    for (unsigned int i = 0; i < sizeof(results) / sizeof(results[0]); i++) {
        for (int valid = 0; valid <= 1; valid++) {
            helper_entries = 0;
            int actual = dispatch(argv[1], results[i], valid);
            if (actual != results[i] || (results[i] != 0 && helper_entries != 0) ||
                (results[i] == 0 && valid && helper_entries == 0)) {
                fprintf(stderr, "%s inherited=%d valid=%d actual=%d helpers=%u\n",
                        argv[1], results[i], valid, actual, helper_entries);
                failures++;
            }
        }
    }
    return failures ? 1 : 0;
}
'''
        )
        cls.binary = root / "oracle"
        result = subprocess.run(
            [compiler, "-O0", "-finstrument-functions", "-Wall", "-Wextra", "-Werror",
             str(c_source), "-o", str(cls.binary)],
            capture_output=True, text=True, timeout=30, check=False,
        )
        if result.returncode:
            raise RuntimeError("Production-hook oracle compilation failed:\n" + result.stderr)

    def test_previous_result_preserved_before_helpers(self):
        for name in HOOKS:
            with self.subTest(hook=name):
                result = subprocess.run(
                    [str(self.binary), name], capture_output=True, text=True,
                    timeout=5, check=False,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_void_task_free_has_no_inherited_return_argument(self):
        signature = re.search(r"int BPF_PROG\(kargus_task_free,([^)]*)\)", SOURCE.read_text())
        self.assertIsNotNone(signature)
        self.assertEqual(signature.group(1).strip(), "struct task_struct *task")


if __name__ == "__main__":
    unittest.main()
