#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
# SPDX-License-Identifier: GPL-3.0-or-later

"""Unit tests for fail-closed behavior in formal/mutants.py."""

import os
import stat
import subprocess
import sys
import tempfile
import unittest

FORMAL_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, FORMAL_DIR)
import mutants  # noqa: E402


def _write_fake_tamarin(directory: str, name: str, body: str) -> str:
    path = os.path.join(directory, name)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("#!/bin/sh\nset -eu\n" + body + "\n")
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)
    return path


class MutantsFailClosedTests(unittest.TestCase):
    def setUp(self):
        self.model = os.path.basename(mutants.FRESH)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def _run_mutants(self, fake_bin: str, formal_models: str | None = None, extra_env: dict[str, str] | None = None):
        env = dict(os.environ)
        env["FORMAL_MODELS"] = self.model if formal_models is None else formal_models
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [sys.executable, os.path.join(FORMAL_DIR, "mutants.py"), fake_bin],
            capture_output=True,
            text=True,
            env=env,
        )

    def test_succeeds_when_attack_verified_cleanly(self):
        fake = _write_fake_tamarin(
            self.tmp.name,
            "ok",
            'echo "  attack (exists-trace): verified (3 steps)"',
        )
        res = self._run_mutants(fake)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("attack found", res.stdout)

    def test_fails_closed_on_nonzero_exit_despite_verified_line(self):
        fake = _write_fake_tamarin(
            self.tmp.name,
            "nonzero",
            'echo "  attack (exists-trace): verified (3 steps)"\nexit 1',
        )
        res = self._run_mutants(fake)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("NO ATTACK FOUND", res.stdout)

    def test_fails_closed_on_wellformedness_error_despite_verified_line(self):
        fake = _write_fake_tamarin(
            self.tmp.name,
            "wf-fail",
            'echo "WARNING: 1 wellformedness check failed!" >&2\necho "  attack (exists-trace): verified (3 steps)"',
        )
        res = self._run_mutants(fake)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("NO ATTACK FOUND (wellformedness check failed)", res.stdout)

    def test_fails_closed_when_zero_mutants_match(self):
        fake = _write_fake_tamarin(
            self.tmp.name,
            "ok",
            'echo "  attack (exists-trace): verified (3 steps)"',
        )
        res = self._run_mutants(fake, formal_models="nonexistent-model.spthy")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("no mutants matched FORMAL_MODELS=", res.stderr)

    def test_retries_with_single_thread_on_ghc_loop(self):
        calls_log = os.path.join(self.tmp.name, "calls.log")
        fake = _write_fake_tamarin(
            self.tmp.name,
            "loop-retry",
            """printf '%s\\n' "$*" >>"$CALLS_LOG"
has_n1=0
for arg in "$@"; do
  if [ "$arg" = "-N1" ]; then
    has_n1=1
  fi
done
if [ "$has_n1" -eq 0 ]; then
  echo "tamarin-prover: <<loop>>" >&2
  exit 1
fi
echo "  attack (exists-trace): verified (3 steps)" """,
        )
        res = self._run_mutants(fake, extra_env={"CALLS_LOG": calls_log})
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("retrying with +RTS -N1 -M8G -RTS", res.stdout)
        with open(calls_log, encoding="utf-8") as handle:
            log_text = handle.read()
        self.assertIn("+RTS -M8G -RTS", log_text)
        self.assertIn("+RTS -N1 -M8G -RTS", log_text)


if __name__ == "__main__":
    unittest.main()
