import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SOURCE = Path(__file__).resolve().parents[1] / "codex_account_manager.py"


class NvmMigrationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.nvm = self.root / "nvm with spaces"
        self.old = self.nvm / "versions/node/v22.4.0"
        self.new = self.nvm / "versions/node/v26.1.0"
        self.package = Path("lib/node_modules/@openai/codex")
        self.env = dict(os.environ, NVM_DIR=str(self.nvm), NVM_BIN=str(self.old / "bin"),
                        PATH=f"{self.old / 'bin'}:/usr/bin:/bin",
                        CAM_CODEX_HOME=str(self.root / "codex-data"), CAM_HOME=str(self.root / "cam-data"))
        self.executable(self.old / "bin/node", '#!/bin/sh\necho v22.4.0\n')
        (self.nvm / "nvm.sh").write_text("""
nvm() {
    local bin="$NVM_DIR/versions/node/v26.1.0/bin"
    case "$1" in
        --version) echo 0.40.4 ;;
        which) test -x "$bin/node" && printf '%s\\n' "$bin/node" ;;
        install)
            test "$2" = --skip-default-packages || return 1
            test "$3" = 26 || return 1
            mkdir -p "$bin"
            printf '#!/bin/sh\\necho v26.1.0\\n' > "$bin/node"
            chmod +x "$bin/node"
            ;;
        use)
            test "$2" = --silent || return 1
            export PATH="$bin:${PATH#*:}" NVM_BIN="$bin"
            ;;
        *) return 1 ;;
    esac
}
""")
        old_package = self.old / self.package
        self.executable(old_package / "bin/codex.js", """#!/bin/sh
set -eu
package="$(dirname "$(dirname "$(readlink -f "$0")")")"
native="$package/node_modules/@openai/codex-linux-x64/native"
if [ ! -x "$native" ]; then
    native="$package/../codex-linux-x64/native"
fi
exec "$native" "$@"
""")
        (old_package / "package.json").write_text(
            '{"name":"@openai/codex","bin":{"codex":"bin/codex.js"},'
            '"optionalDependencies":{"@openai/codex-linux-x64":"npm:@openai/codex@0.123.0-linux-x64"}}')
        self.executable(old_package.parent / "codex-linux-x64/native", """#!/bin/sh
set -eu
runtime="$(node --version)"
test "$runtime" = "$(basename "${NVM_BIN%/bin}")"
test "$runtime" != "${TEST_FAIL_NODE:-}"
echo 'codex-cli 0.123.0'
""")
        (self.old / "bin/codex").symlink_to(Path("..") / self.package / "bin/codex.js")

    def executable(self, path, contents):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(contents)
        path.chmod(0o755)

    def cam(self, *args):
        return subprocess.run([sys.executable, SOURCE, "migrate", *args], env=self.env,
                              capture_output=True, text=True, timeout=30)

    def test_status_checks_current_runtime_and_missing_nvm(self):
        result = self.cam("nvm")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Current Node.js: v22.4.0", result.stdout)
        self.assertIn("NVM: 0.40.4", result.stdout)
        self.assertFalse(self.new.exists())
        (self.nvm / "nvm.sh").unlink()
        result = self.cam("nvm")
        self.assertEqual(result.returncode, 1)
        self.assertIn("NVM is unavailable", result.stderr)

    def test_install_copy_and_retry_keep_existing_data(self):
        session = self.root / "codex-data/sessions/rollout.jsonl"
        account = self.root / "cam-data/accounts/test/canonical-home.json"
        for path in (session, account):
            path.parent.mkdir(parents=True)
            path.write_text(path.name)
        result = self.cam("26")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("nvm use v26.1.0", result.stdout)
        self.assertEqual((self.new / self.package / "node_modules/@openai/codex-linux-x64/native").read_bytes(),
                         (self.old / self.package.parent / "codex-linux-x64/native").read_bytes())
        result = self.cam("nvm", "v26.1.0")
        self.assertEqual(result.returncode, 0, result.stderr)
        # A retry can recover a fully copied package whose launcher was never published.
        (self.new / "bin/codex").unlink()
        result = self.cam("26")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.old.rename(self.root / "removed-node")
        env = dict(self.env, NVM_BIN=str(self.new / "bin"), PATH=f"{self.new / 'bin'}:/usr/bin:/bin")
        result = subprocess.run([self.new / "bin/codex", "--version"], env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "codex-cli 0.123.0")
        self.assertEqual(session.read_text(), session.name)
        self.assertEqual(account.read_text(), account.name)

    def test_failed_runtime_check_does_not_publish_a_package(self):
        self.env["TEST_FAIL_NODE"] = "v26.1.0"
        result = self.cam("26")
        self.assertEqual(result.returncode, 1)
        self.assertIn("--version failed", result.stderr)
        self.assertFalse((self.new / self.package).exists())
        self.assertFalse((self.new / "bin/codex").is_symlink())
        del self.env["TEST_FAIL_NODE"]
        result = self.cam("26")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_target_with_a_different_codex_is_preserved(self):
        self.executable(self.new / "bin/node", '#!/bin/sh\necho v26.1.0\n')
        launch = self.new / "bin/codex"
        existing = '#!/bin/sh\necho codex-cli 0.999.0\n'
        self.executable(launch, existing)
        result = self.cam("26")
        self.assertEqual(result.returncode, 1)
        self.assertIn("already has codex-cli 0.999.0", result.stderr)
        self.assertEqual(launch.read_text(), existing)
