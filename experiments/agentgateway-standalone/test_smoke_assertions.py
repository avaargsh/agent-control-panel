"""Ensure the native smoke refuses Python optimization before imports or startup."""
import os
import pathlib
import subprocess
import sys
import unittest

SMOKE = pathlib.Path(__file__).with_name("model_mcp_smoke.py")

class SmokeAssertionsTest(unittest.TestCase):
    def test_optimized_python_refuses_before_dependency_imports(self):
        for flag in ("-O", "-OO"):
            with self.subTest(flag=flag):
                proc = subprocess.run(
                    [sys.executable, flag, "-S", str(SMOKE), "--help"],
                    capture_output=True, text=True, timeout=10,
                )
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("Python optimization disables smoke assertions", proc.stderr)

    def test_environment_optimization_refuses_before_dependency_imports(self):
        proc = subprocess.run(
            [sys.executable, "-S", str(SMOKE), "--help"],
            env={**os.environ, "PYTHONOPTIMIZE": "1"},
            capture_output=True, text=True, timeout=10,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("Python optimization disables smoke assertions", proc.stderr)

if __name__ == "__main__":
    unittest.main()
