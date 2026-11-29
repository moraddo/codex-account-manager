import subprocess
import sys


def run_cli(source, args, env):
    # Test data lives in temporary homes. Ignore unrelated live Codex processes.
    bootstrap = """
import sys
from unittest.mock import patch
sys.path.insert(0, sys.argv.pop(1))
import codex_account_manager as cam
with patch.object(cam, 'reject_running_codex'):
    sys.exit(cam.main(sys.argv[1:]))
"""
    return subprocess.run([sys.executable, '-c', bootstrap, str(source.parent), *args],
                          env=env, text=True, capture_output=True)
