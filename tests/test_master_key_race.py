# SPDX-License-Identifier: Elastic-2.0
# Copyright (c) 2026 PiQrypt Inc.
# e-Soleau: DSO2026006483 (19/02/2026) -- DSO2026009143 (12/03/2026)
#
# Licensed under the Elastic License 2.0 (ELv2).
# You may not provide this software as a hosted or managed service
# to third parties without a commercial license.
# Commercial license: contact@piqrypt.com

"""
Deux premiers déverrouillages simultanés créent une seule clé maître.
Le home est redirigé : le vrai ~/.piqrypt n'est jamais touché.
"""

import os
import subprocess
import sys
import textwrap
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_two_first_time_unlocks_get_the_same_master_key(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    env = dict(os.environ, HOME=str(home), USERPROFILE=str(home),
               PYTHONPATH=str(REPO_ROOT), PYTHONUTF8="1")
    code = """
        import sys
        from aiss.memory import _load_master_key
        print("KEY=" + _load_master_key("a long enough passphrase").hex())
        """
    procs = [subprocess.Popen([sys.executable, "-c", textwrap.dedent(code)], env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)
             for _ in range(2)]
    keys = []
    for p in procs:
        out, err = p.communicate(timeout=180)
        assert p.returncode == 0, err.decode("utf-8", "replace")
        keys.append([ln for ln in out.decode().splitlines() if ln.startswith("KEY=")][-1])
    assert keys[0] == keys[1]
    reload_code = code
    p = subprocess.run([sys.executable, "-c", textwrap.dedent(reload_code)], env=env,
                       capture_output=True, timeout=180)
    assert p.returncode == 0, p.stderr.decode("utf-8", "replace")
    again = [ln for ln in p.stdout.decode().splitlines() if ln.startswith("KEY=")][-1]
    assert again == keys[0]
