import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

from cam_test_fixture import run_cli

SOURCE = Path(__file__).resolve().parents[1] / 'codex_account_manager.py'
spec = importlib.util.spec_from_file_location('cxa', SOURCE)
cxa = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cxa)


class SecureCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.codex_home = self.root / 'codex'
        self.cxa_home = self.root / 'cxa'
        self.bin = self.root / 'bin'
        self.bin.mkdir()
        self.codex_home.mkdir()
        (self.codex_home / 'config.toml').write_text('model = "gpt-test"\ncli_auth_credentials_store = "file"\n[mcp_servers.local]\ncommand = "node"\n')
        self.mock = self.bin / 'codex'
        self.mock.write_text('#!/usr/bin/env python3\nimport sys,os,json,pathlib\n'
                             'pathlib.Path(os.environ["TEST_LOG"]).open("a").write(json.dumps({' 
                             '"cmd": sys.argv[1:], "home": os.environ["CODEX_HOME"], '
                             '"sqlite": os.environ["CODEX_SQLITE_HOME"]})+"\\n")\n')
        self.mock.chmod(0o755)
        self.log = self.root / 'log.jsonl'
        self.env = {**os.environ, 'CAM_CODEX_HOME': str(self.codex_home), 'CAM_HOME': str(self.cxa_home),
                    'PATH': f'{self.bin}:{os.environ.get("PATH", "")}', 'TEST_LOG': str(self.log),
                    'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/mock-user-bus',
                    'TEST_KEYRING_HOMES': str(self.root / 'keyring-homes.json')}
        self.env.pop('CODEX_SQLITE_HOME', None)

        # Fake Secret Service for offline integration tests. Real credentials
        # never leave the user's system; this mock uses a dummy token only.
        self.secret_tool = self.bin / 'secret-tool'
        self.secret_tool.write_text('''#!/usr/bin/env python3
import json, os, pathlib, sys
args = sys.argv[1:]
db = pathlib.Path(os.environ["TEST_SECRET_DB"])
entry = db.read_bytes() if db.exists() else b""
if args[0] == "lookup":
    sys.stdout.buffer.write(entry)
    sys.exit(0 if entry else 1)
if args[0] == "store":
    if os.environ.get("TEST_REJECT_STORE"):
        sys.exit(1)
    db.write_bytes(sys.stdin.buffer.read())
    sys.exit(0)
if args[0] == "clear":
    db.unlink(missing_ok=True)
    sys.exit(0)
sys.exit(2)
''' )
        self.secret_tool.chmod(0o755)
        self.secret_db = self.root / 'keyring.fixture'
        self.env['TEST_SECRET_DB'] = str(self.secret_db)
        with self.mock.open('a') as f:
            f.write('''
args = sys.argv[1:]
if args == ['--help'] and os.environ.get('TEST_NO_DAEMON_SUPPORTED'):
    print('      --no-daemon  Run without the shared background server')
keyring_homes = pathlib.Path(os.environ['TEST_KEYRING_HOMES'])
homes = json.loads(keyring_homes.read_text()) if keyring_homes.exists() else []
home = os.environ['CODEX_HOME']
if args in (["login"], ["login", "--device-auth"]):
    if os.environ.get('TEST_WRITE_FAILURE'):
        sys.exit(1)
    if home not in homes:
        keyring_homes.write_text(json.dumps(homes + [home]))
if args == ["login", "status"] and os.environ.get('TEST_AUTH_STATUS_ERROR'):
    print(os.environ['TEST_AUTH_STATUS_ERROR'], file=sys.stderr)
    sys.exit(1)
if os.environ.get("TEST_ENFORCE_AUTH") and sys.argv[1:] and sys.argv[-2:] == ["login", "status"]:
    mode = "keyring" if any("keyring" in a for a in sys.argv) else "file"
    if len(sys.argv) == 3 and sys.argv[1:] == ["login", "status"]:
        cfg = pathlib.Path(os.environ["CODEX_HOME"]) / "config.toml"
        if cfg.exists() and 'cli_auth_credentials_store = "keyring"' in cfg.read_text(): mode = "keyring"
    if mode == "keyring" and (os.environ.get("TEST_KEYRING_VERIFY_FAIL") or not pathlib.Path(os.environ["TEST_SECRET_DB"]).exists()): sys.exit(1)
    if mode == "file" and not (pathlib.Path(os.environ["CODEX_HOME"]) / "auth.json").exists(): sys.exit(1)
''' )

        self.busctl = self.bin / 'busctl'
        self.busctl.write_text('''#!/usr/bin/env python3
import hashlib, json, os, pathlib, sys

args = [arg for arg in sys.argv[1:] if not arg.startswith('--')]
base = '/org/freedesktop/secrets/collection/'
default = base + 'login'
collection = base + os.environ.get('TEST_KEYRING_COLLECTION', 'login')
locked = os.environ.get('TEST_KEYRING_LOCKED') == '1'
if args[0] == 'get-property':
    prop = args[-1]
    result = {'Collections': ('ao', list(dict.fromkeys([default, collection]))),
              'Locked': ('b', locked and args[2] == collection)}[prop]
else:
    method = args[4]
    if method == 'NameHasOwner' and os.environ.get('TEST_DBUS_UNAVAILABLE'):
        sys.exit(1)
    provider_stopped = os.environ.get('TEST_PROVIDER_STOPPED')
    if method == 'ReadAlias' and args[1] == 'org.freedesktop.secrets' and '--auto-start=yes' not in sys.argv:
        sys.exit(1)
    if method == 'SearchItems':
        attributes = dict(zip(args[7::2], args[8::2]))
        homes_file = pathlib.Path(os.environ['TEST_KEYRING_HOMES'])
        homes = json.loads(homes_file.read_text()) if homes_file.exists() else []
        if not os.environ.get('TEST_ENFORCE_AUTH') or pathlib.Path(os.environ['TEST_SECRET_DB']).exists():
            homes.append(os.environ['CAM_CODEX_HOME'])
        key = attributes.get('username')
        found = any(key == 'cli|' + hashlib.sha256(str(pathlib.Path(home).resolve()).encode()).hexdigest()[:16]
                    for home in homes)
        if os.environ.get('TEST_KEYRING_MISSING'):
            found = False
        items = [collection + '/1'] if found else []
        result = ('aoao', [[], items] if locked else [items, []])
    else:
        result = {'NameHasOwner': ('b', [not (provider_stopped or os.environ.get('TEST_PROVIDER_MISSING'))]),
                  'ListActivatableNames': ('as', [['org.freedesktop.secrets'] if provider_stopped else []]),
                  'GetNameOwner': ('s', [':1.17']),
                  'GetConnectionUnixProcessID': ('u', [os.getpid()]), 'ReadAlias': ('o', [default])}[method]
print(json.dumps({'type': result[0], 'data': result[1]}))
''')
        self.busctl.chmod(0o755)

    def create_file_auth(self):
        path = self.codex_home / 'auth.json'
        path.write_text('''{"auth_mode":"chatgpt","tokens":{"access_token":"FAKE_ACCESS_TOKEN"}}''' )
        path.chmod(0o600)
        self.env['TEST_ENFORCE_AUTH'] = '1'
        return path

    def test_init_migrates_existing_login_without_reauth(self):
        source = self.create_file_auth()
        data = source.read_bytes()
        result = self.cmd('init')
        self.assertIn('Migrated login', result.stdout)
        self.assertFalse(source.exists())
        self.assertEqual(data, self.secret_db.read_bytes())
        self.assertIn('cli_auth_credentials_store = "keyring"', (self.codex_home / 'config.toml').read_text())
        self.assertEqual([e['cmd'] for e in self.events()],
                         [['-c', 'cli_auth_credentials_store="file"', 'login', 'status'],
                          ['-c', 'cli_auth_credentials_store="keyring"', 'login', 'status'],
                          ['-c', 'cli_auth_credentials_store="keyring"', 'login', 'status']])

    def test_import_current_auto_migrates_existing_file(self):
        self.create_file_auth()
        self.cmd('import-current', 'my_existing_account')
        self.assertFalse((self.codex_home / 'auth.json').exists())
        self.assertTrue((self.cxa_home / 'accounts/my_existing_account/canonical-home.json').exists())
        self.assertIn('my_existing_account', self.cmd('list').stdout)

    def test_migrate_auth_command_is_idempotent_when_no_file(self):
        self.create_file_auth()
        self.cmd('migrate-auth')
        self.assertIn('nothing to migrate', self.cmd('migrate-auth').stdout)

    def test_migration_rejects_existing_keyring_entry_without_overwriting(self):
        source = self.create_file_auth()
        self.secret_db.write_text('OTHER_ACCOUNT_SECRET')
        result = self.cmd('init', success=False)
        self.assertIn('different keyring entry', result.stderr)
        self.assertTrue(source.exists())
        self.assertEqual(self.secret_db.read_text(), 'OTHER_ACCOUNT_SECRET')
        self.assertIn('cli_auth_credentials_store = "file"', (self.codex_home / 'config.toml').read_text())

    def test_migration_failed_keyring_write_preserves_file_and_config(self):
        source = self.create_file_auth()
        self.env['TEST_REJECT_STORE'] = '1'
        result = self.cmd('init', success=False)
        self.assertIn('rejected the credentials', result.stderr)
        self.assertTrue(source.exists())
        self.assertIn('cli_auth_credentials_store = "file"', (self.codex_home / 'config.toml').read_text())

    def test_migration_failed_keyring_verification_preserves_file_and_config(self):
        source = self.create_file_auth()
        self.env['TEST_KEYRING_VERIFY_FAIL'] = '1'
        result = self.cmd('init', success=False)
        self.assertIn('could not verify keyring-only login', result.stderr)
        self.assertTrue(source.exists())
        self.assertIn('cli_auth_credentials_store = "file"', (self.codex_home / 'config.toml').read_text())

    def test_migration_refuses_symlinked_auth(self):
        actual = self.root / 'should-not-be-read'
        actual.write_text('token')
        (self.codex_home / 'auth.json').symlink_to(actual)
        failure = self.cmd('init', success=False)
        self.assertIn('unsafe auth.json', failure.stderr)
        self.assertTrue((self.codex_home / 'auth.json').is_symlink())
        self.assertFalse(self.secret_db.exists())

    def test_migration_rejects_broad_file_permissions(self):
        source = self.create_file_auth()
        source.chmod(0o644)
        failure = self.cmd('init', success=False)
        self.assertIn('chmod 600', failure.stderr)
        self.assertTrue(source.exists())
        self.assertFalse(self.secret_db.exists())

    def test_migration_missing_secret_tool(self):
        source = self.create_file_auth()
        self.secret_tool.unlink()
        failure = self.cmd('init', success=False)
        # If real system secret-tool exists, command will still fail as the
        # test is not running against the real desktop's keyring.
        self.assertNotEqual(failure.returncode, 0)
        self.assertTrue(source.exists())

    def cmd(self, *args, success=True):
        result = run_cli(SOURCE, args, self.env)
        if success:
            self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        return result

    def events(self):
        return [json.loads(s) for s in self.log.read_text().splitlines()] if self.log.exists() else []

    def test_installer_exposes_both_commands(self):
        home = self.root / 'fake-user'
        home.mkdir()
        installed = subprocess.run(['bash', str(SOURCE.parent / 'install.sh')],
                                   env={**os.environ, 'HOME': str(home)},
                                   capture_output=True, text=True)
        self.assertEqual(installed.returncode, 0, installed.stderr)
        for alias in ('cam', 'codex-account-manager'):
            executable = home / '.local/bin' / alias
            self.assertTrue(executable.is_file())
            self.assertTrue(os.access(executable, os.X_OK))
            output = subprocess.run([str(executable), '--help'], text=True, capture_output=True)
            self.assertEqual(output.returncode, 0, output.stderr)
            self.assertIn('Codex multi-account', output.stdout)

    def test_help_lists_commands_and_supports_command_help(self):
        overview = self.cmd('--help').stdout
        self.assertEqual(self.cmd('help').stdout, overview)
        commands = ('init', 'migrate-auth', 'import-current', 'add', 'relogin', 'switch', 'remove',
                    'list', 'doctor', 'keyring', 'run', 'resume', 'backup', 'restore', 'help')
        for command in commands:
            with self.subTest(command=command):
                self.assertRegex(overview, rf'(?m)^\s+{re.escape(command)}\s+\S')
        login_help = self.cmd('help', 'relogin').stdout
        self.assertEqual(login_help, self.cmd('relogin', '--help').stdout)
        self.assertIn('--device-auth', login_help)
        self.assertIn('headless', login_help)
        self.assertFalse(self.cxa_home.exists())

    def test_previous_secure_install_keeps_storage_location(self):
        # Prior secure CLI used this root. Rebranding must not break logins.
        home = self.root / 'previous-home'
        legacy = home / '.local/share/cxa-secure'
        legacy.mkdir(parents=True)
        env = {**os.environ, 'HOME': str(home)}
        for key in ('CAM_HOME', 'CXA_HOME'):
            env.pop(key, None)
        result = subprocess.run([sys.executable, '-c',
                                 'import sys; sys.path.insert(0, sys.argv[1]); '
                                 'import codex_account_manager as m; print(m.manager_home())',
                                 str(SOURCE.parent)],
                                env=env, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), str(legacy))

    def test_keyring_default_and_preserve_other_config(self):
        self.cmd('init')
        cfg = (self.codex_home / 'config.toml').read_text()
        self.assertIn('cli_auth_credentials_store = "keyring"', cfg)
        self.assertIn('command = "node"', cfg)
        self.assertIn('model = "gpt-test"', cfg)
        self.assertIn('cli_auth_credentials_store = "file"', (self.codex_home / 'config.toml.cxa-pre-keyring').read_text())

    def test_two_accounts_no_token_files_shared_sessions(self):
        self.cmd('init')
        self.cmd('add', 'first')
        self.cmd('add', 'second')
        self.assertEqual([x['cmd'] for x in self.events()], [['login'], ['login', 'status'], ['login'], ['login', 'status']])
        first = self.cxa_home / 'accounts' / 'first'
        second = self.cxa_home / 'accounts' / 'second'
        self.assertNotEqual(first, second)
        for name in ('first', 'second'):
            home = self.cxa_home / 'accounts' / name
            self.assertFalse((home / 'auth.json').exists())
            self.assertTrue((home / 'config.toml').is_symlink())
            self.assertEqual((home / 'sessions').resolve(), (self.codex_home / 'sessions').resolve())
        self.cmd('switch', 'first')
        self.cmd('run')
        ev = self.events()[-1]
        self.assertEqual(ev['home'], str(first))
        self.assertEqual(ev['sqlite'], str(self.codex_home))
        self.cmd('switch', 'second')
        self.cmd('run')
        self.assertEqual(self.events()[-1]['home'], str(second))
        self.assertFalse(any(self.cxa_home.rglob('auth.json')))

    def test_device_auth_relogin_targets_the_named_profile(self):
        self.cmd('init')
        self.cmd('add', 'remote', '--device-auth')
        self.assertEqual(self.events()[0]['cmd'], ['login', '--device-auth'])
        self.cmd('add', 'local')
        self.cmd('relogin', 'remote', '--device-auth')
        self.assertEqual(self.events()[-2]['cmd'], ['login', '--device-auth'])
        self.assertEqual(self.events()[-1]['home'], str(self.cxa_home / 'accounts' / 'remote'))
        self.assertEqual(self.cmd('list').stdout.splitlines(), ['  remote', '* local'])

    def test_locked_keyring_blocks_credential_commands_without_a_terminal(self):
        self.cmd('init')
        self.cmd('add', 'first')
        self.cmd('add', 'second')
        before = self.events()
        self.env['TEST_KEYRING_LOCKED'] = '1'
        for args in (('switch', 'first'), ('run',), ('resume',), ('add', 'new'),
                     ('relogin', 'first', '--device-auth'), ('import-current', 'original'),
                     ('remove', 'first', '--forget-login'), ('keyring', 'unlock')):
            with self.subTest(args=args):
                result = self.cmd(*args, success=False)
                self.assertEqual(result.returncode, 1)
                self.assertIn('Keyring is locked', result.stderr)
                self.assertIn('ssh -t', result.stderr)
        self.assertEqual(self.events(), before)
        self.assertEqual(self.cmd('list').stdout.splitlines(), ['  first', '* second'])

    def test_switch_checks_credentials_without_starting_oauth(self):
        self.cmd('init')
        self.cmd('add', 'first')
        self.cmd('add', 'second')
        before = len(self.events())
        self.cmd('switch', 'first')
        self.assertEqual([event['cmd'] for event in self.events()[before:]], [['login', 'status']])

    def test_local_launches_bypass_stale_codex_daemon(self):
        self.cmd('init')
        self.cmd('add', 'first')
        self.env['TEST_NO_DAEMON_SUPPORTED'] = '1'
        for args, expected in (
            (('run',), ['--no-daemon']),
            (('resume', '--last'), ['--no-daemon', 'resume', '--last']),
            (('run', '--', '--remote'), ['--no-daemon', '--', '--remote']),
        ):
            with self.subTest(args=args):
                self.cmd(*args)
                self.assertEqual(self.events()[-1]['cmd'], expected)
                self.assertEqual(self.events()[-1]['home'], str(self.cxa_home / 'accounts' / 'first'))

    def test_launch_preserves_explicit_remote_and_daemon_arguments(self):
        self.cmd('init')
        self.cmd('add', 'first')
        self.env['TEST_NO_DAEMON_SUPPORTED'] = '1'
        for args in (('run', '--remote=unix://'), ('run', '--no-daemon'),
                     ('run', 'app-server', 'daemon', 'version'), ('run', 'remote-control', 'status')):
            with self.subTest(args=args):
                self.cmd(*args)
                self.assertEqual(self.events()[-1]['cmd'], list(args[1:]))

    def test_run_activates_installed_secret_service(self):
        self.cmd('init')
        self.cmd('add', 'first')
        self.env['TEST_PROVIDER_STOPPED'] = '1'
        doctor = self.cmd('keyring', 'doctor', success=False)
        self.assertIn('installed but stopped', doctor.stderr)
        self.cmd('run', '--version')
        self.assertEqual(self.events()[-1]['cmd'], ['--version'])

    def test_missing_provider_and_session_are_reported_separately(self):
        self.cmd('init')
        for flag, expected in (('TEST_DBUS_UNAVAILABLE', 'D-Bus user session unavailable'),
                               ('TEST_PROVIDER_MISSING', 'Secret Service unavailable')):
            with self.subTest(flag=flag):
                self.env[flag] = '1'
                result = self.cmd('add', 'first', success=False)
                self.assertEqual(result.returncode, 1)
                self.assertIn(expected, result.stderr)
                self.env.pop(flag)
        self.assertEqual(self.events(), [])

    def test_missing_expired_invalid_and_read_failure_do_not_trigger_oauth(self):
        self.cmd('init')
        self.cmd('add', 'first')
        self.env['TEST_KEYRING_MISSING'] = '1'
        self.assertIn('is missing', self.cmd('switch', 'first', success=False).stderr)
        self.env.pop('TEST_KEYRING_MISSING')
        added_commands = len(self.events())
        for message, expected in (
            ('OAuth refresh token expired', 'is expired'),
            ('failed to deserialize CLI auth from keyring', 'is invalid'),
            ('failed to load CLI auth from keyring: denied\nNot logged in', 'could not read credentials'),
        ):
            with self.subTest(message=message):
                self.env['TEST_AUTH_STATUS_ERROR'] = message
                result = self.cmd('run', success=False)
                self.assertEqual(result.returncode, 1)
                self.assertIn(expected, result.stderr)
        result = self.cmd('relogin', 'first', '--device-auth', success=False)
        self.assertIn('could not read credentials', result.stderr)
        self.assertTrue(all(event['cmd'] == ['login', 'status'] for event in self.events()[added_commands:]))

    def test_login_write_failure_does_not_activate_profile(self):
        self.cmd('init')
        self.cmd('add', 'first')
        self.env['TEST_WRITE_FAILURE'] = '1'
        result = self.cmd('add', 'second', '--device-auth', success=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn('Codex sign-in failed', result.stderr)
        self.assertIn('* first', self.cmd('list').stdout)

    def test_keyring_status_uses_item_collection_instead_of_default(self):
        self.cmd('init')
        self.cmd('add', 'first')
        self.env['TEST_KEYRING_COLLECTION'] = 'work'
        output = self.cmd('keyring', 'status').stdout
        self.assertIn('Default collection: /org/freedesktop/secrets/collection/login', output)
        self.assertIn('Relevant collection: /org/freedesktop/secrets/collection/work', output)
        self.assertIn('Stored Codex credentials: readable', output)

    def test_switch_without_name_rotates_in_registration_order_and_wraps(self):
        self.cmd('init')
        # These are intentionally not in alphabetical order.
        for name in ('zeta', 'alpha', 'beta'):
            self.cmd('add', name)
        self.assertEqual(self.cmd('list').stdout.splitlines(), ['  zeta', '  alpha', '* beta'])
        self.cmd('switch', 'zeta')
        for expected in ('alpha', 'beta', 'zeta', 'alpha'):
            self.assertIn(f'Active account: {expected}', self.cmd('switch').stdout)
            self.assertEqual(json.loads((self.cxa_home / 'active.json').read_text())['active'], expected)
            self.cmd('run')
            self.assertEqual(self.events()[-1]['home'], str(self.cxa_home / 'accounts' / expected))
        self.assertEqual(json.loads((self.cxa_home / 'account-order.json').read_text()),
                         ['zeta', 'alpha', 'beta'])

    def test_switch_no_name_with_resume_uses_next_profile(self):
        self.cmd('init')
        self.cmd('import-current', 'original')
        self.cmd('add', 'second')
        self.cmd('switch', 'original')
        result = self.cmd('switch', '--resume')
        self.assertIn('Active account: second', result.stdout)
        self.assertEqual(self.events()[-1]['cmd'], ['resume', '--last'])
        self.assertEqual(self.events()[-1]['home'], str(self.cxa_home / 'accounts/second'))
        self.cmd('switch', '--resume')
        self.assertEqual(self.events()[-1]['home'], str(self.codex_home))

    def test_switch_no_name_requires_at_least_two_accounts(self):
        self.cmd('init')
        fail = self.cmd('switch', success=False)
        self.assertIn('at least two', fail.stderr)
        self.cmd('add', 'only')
        fail = self.cmd('switch', success=False)
        self.assertIn('at least two', fail.stderr)
        self.assertEqual(json.loads((self.cxa_home / 'active.json').read_text())['active'], 'only')

    def test_switch_no_name_after_removal_and_no_active(self):
        self.cmd('init')
        for name in ('zeta', 'alpha', 'beta'):
            self.cmd('add', name)
        self.cmd('remove', 'beta')  # Last registered account was active.
        self.assertEqual(json.loads((self.cxa_home / 'active.json').read_text()), {'active': None})
        self.assertIn('Active account: zeta', self.cmd('switch').stdout)
        self.assertIn('Active account: alpha', self.cmd('switch').stdout)
        self.cmd('remove', 'zeta')
        self.cmd('add', 'gamma')
        # Newly registered account is appended even when its name sorts earlier.
        self.assertEqual(json.loads((self.cxa_home / 'account-order.json').read_text()),
                         ['alpha', 'gamma'])
        self.cmd('switch', 'alpha')
        self.assertIn('Active account: gamma', self.cmd('switch').stdout)

    def test_switch_no_name_does_not_select_unsafe_auth(self):
        self.cmd('init')
        self.cmd('add', 'first')
        self.cmd('add', 'second')
        self.cmd('switch', 'first')
        (self.cxa_home / 'accounts/second/auth.json').write_text('unexpected')
        self.assertNotEqual(self.cmd('switch', success=False).returncode, 0)
        self.assertEqual(json.loads((self.cxa_home / 'active.json').read_text())['active'], 'first')

    def test_preexisting_accounts_without_order_file_are_supported(self):
        self.cmd('init')
        for name in ('zeta', 'alpha'):
            self.cmd('add', name)
        # Earlier CLI releases did not have order metadata.
        (self.cxa_home / 'account-order.json').unlink()
        self.cmd('switch', 'alpha')
        self.assertIn('Active account: zeta', self.cmd('switch').stdout)
        self.cmd('add', 'beta')
        self.assertEqual(json.loads((self.cxa_home / 'account-order.json').read_text()),
                         ['alpha', 'zeta', 'beta'])
        self.cmd('switch', 'zeta')
        self.assertIn('Active account: beta', self.cmd('switch').stdout)

    def test_session_id_comes_from_canonical_shared_storage(self):
        self.cmd('init')
        self.cmd('add', 'first')
        self.cmd('add', 'second')
        parent = self.codex_home / 'sessions' / '2026' / '10' / '31'
        parent.mkdir(parents=True)
        session_id = '019e1f37-f41d-7092-a8a6-6133763ad522'
        (parent / f'rollout-2026-10-31-{session_id}.jsonl').write_text(json.dumps({
            'type': 'session_meta', 'payload': {'cwd': str(Path.cwd()), 'id': session_id}}) + '\n')
        self.cmd('switch', 'second', '--resume')
        self.assertEqual(self.events()[-1]['cmd'], ['resume', session_id])
        self.assertEqual(self.events()[-1]['home'], str(self.cxa_home / 'accounts' / 'second'))

    def test_import_current_uses_original_home_without_reauthentication(self):
        self.cmd('init')
        self.cmd('import-current', 'original')
        self.assertEqual([x['cmd'] for x in self.events()], [['login', 'status']])
        self.assertEqual(self.events()[0]['home'], str(self.codex_home))
        marker = self.cxa_home / 'accounts/original/canonical-home.json'
        self.assertEqual(json.loads(marker.read_text()), {'use_canonical_home': True})
        self.cmd('run')
        self.assertEqual(self.events()[-1]['home'], str(self.codex_home))
        self.cmd('add', 'secondary')
        self.cmd('switch', 'secondary')
        self.cmd('run')
        self.assertEqual(self.events()[-1]['home'], str(self.cxa_home / 'accounts/secondary'))
        self.cmd('switch', 'original')
        self.cmd('run')
        self.assertEqual(self.events()[-1]['home'], str(self.codex_home))
        self.assertFalse(any(x['cmd'] == ['login'] and x['home'] == str(self.codex_home) for x in self.events()))
        self.assertEqual(self.cmd('import-current', 'duplicate', success=False).returncode, 1)

    def test_remove_active_profile_preserves_shared_data_and_other_account(self):
        self.cmd('init')
        self.cmd('add', 'typo')
        self.cmd('add', 'second')
        self.cmd('switch', 'typo')
        sessions = self.codex_home / 'sessions'
        (sessions / 'important.jsonl').write_text('original work')
        profile = self.cxa_home / 'accounts/typo'
        (profile / 'local-cache.txt').write_text('local data')
        result = self.cmd('remove', 'typo')
        self.assertIn("Removed account 'typo'", result.stdout)
        self.assertFalse(profile.exists())
        self.assertIn('second', self.cmd('list').stdout)
        self.assertNotIn('typo', self.cmd('list').stdout)
        self.assertEqual(json.loads((self.cxa_home / 'active.json').read_text()), {'active': None})
        self.assertEqual((sessions / 'important.jsonl').read_text(), 'original work')
        self.assertTrue((self.codex_home / 'config.toml').exists())
        archive = list((self.cxa_home / 'removed-accounts').glob('typo-*'))
        self.assertEqual(len(archive), 1)
        self.assertEqual((archive[0] / 'local-cache.txt').read_text(), 'local data')
        self.assertTrue((archive[0] / 'sessions').is_symlink())
        self.assertNotIn(['logout'], [x['cmd'] for x in self.events()])
        self.cmd('add', 'correct')
        self.assertIn('correct', self.cmd('list').stdout)
        self.cmd('switch', 'second')
        self.cmd('run')
        self.assertEqual(self.events()[-1]['home'], str(self.cxa_home / 'accounts/second'))

    def test_remove_imported_then_reimport_correct_name_without_login(self):
        self.cmd('init')
        self.cmd('import-current', 'typo')
        self.cmd('remove', 'typo')
        self.cmd('import-current', 'correct')
        self.cmd('run')
        self.assertEqual(self.events()[-1]['home'], str(self.codex_home))
        commands = [x['cmd'] for x in self.events()]
        self.assertEqual(commands.count(['login']), 0)
        self.assertEqual(commands.count(['login', 'status']), 3)  # Two imports and the run preflight.
        self.assertNotIn(['logout'], commands)
        self.assertIn('correct', self.cmd('list').stdout)
        self.assertNotIn('typo', self.cmd('list').stdout)

    def test_remove_inactive_does_not_change_active(self):
        self.cmd('init')
        self.cmd('add', 'first')
        self.cmd('add', 'second')
        self.cmd('remove', 'first')
        self.assertEqual(json.loads((self.cxa_home / 'active.json').read_text()), {'active': 'second'})
        self.cmd('run')
        self.assertEqual(self.events()[-1]['home'], str(self.cxa_home / 'accounts/second'))

    def test_remove_managed_with_optional_logout(self):
        self.cmd('init')
        self.cmd('add', 'managed')
        self.cmd('remove', 'managed', '--forget-login')
        self.assertEqual(self.events()[-1]['cmd'], ['logout'])
        self.assertEqual(self.events()[-1]['home'], str(self.cxa_home / 'accounts/managed'))
        self.assertFalse((self.cxa_home / 'accounts/managed').exists())

    def test_remove_imported_refuses_to_logout_original(self):
        self.cmd('init')
        self.cmd('import-current', 'original')
        result = self.cmd('remove', 'original', '--forget-login', success=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Refusing --forget-login', result.stderr)
        self.assertTrue((self.cxa_home / 'accounts/original').is_dir())
        self.assertFalse(any(x['cmd'] == ['logout'] for x in self.events()))
        self.cmd('run')
        self.assertEqual(self.events()[-1]['home'], str(self.codex_home))

    def test_remove_invalid_unknown_symlink_and_logout_failure(self):
        self.cmd('init')
        self.cmd('add', 'managed')
        for label in ('absent', '../managed'):
            self.assertNotEqual(self.cmd('remove', label, success=False).returncode, 0)
        self.assertTrue((self.cxa_home / 'accounts/managed').is_dir())
        # Logout errors must not unregister the profile.
        self.mock.write_text(self.mock.read_text() + '\nif sys.argv[1:] == ["logout"]: sys.exit(2)\n')
        result = self.cmd('remove', 'managed', '--forget-login', success=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue((self.cxa_home / 'accounts/managed').is_dir())
        # Even if the logout mock is failing, regular safe removal remains available.
        self.cmd('remove', 'managed')

    def test_remove_disallows_plaintext_auth(self):
        self.cmd('init')
        self.cmd('add', 'first')
        path = self.cxa_home / 'accounts/first/auth.json'
        path.write_text('DO_NOT_COPY')
        failure = self.cmd('remove', 'first', success=False)
        self.assertNotEqual(failure.returncode, 0)
        self.assertTrue(path.exists())
        self.assertFalse((self.cxa_home / 'removed-accounts').exists())

    def test_import_current_refuses_existing_auth_json_without_reading_it(self):
        secret = self.codex_home / 'auth.json'
        secret.write_text('DO_NOT_READ_OR_DELETE')
        self.cmd('init', success=False)
        result = self.cmd('import-current', 'original', success=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('auth.json', result.stderr)
        self.assertEqual(secret.read_text(), 'DO_NOT_READ_OR_DELETE')
        self.assertFalse((self.cxa_home / 'accounts/original/canonical-home.json').exists())

    def test_import_current_refuses_missing_keyring_login(self):
        self.cmd('init')
        # Mock `codex login status` failure; must not create account metadata.
        self.mock.write_text(self.mock.read_text() + '\nif sys.argv[1:] == ["login", "status"]: sys.exit(1)\n')
        result = self.cmd('import-current', 'original', success=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.cxa_home / 'accounts/original').exists())

    def test_fail_closed_on_profile_plaintext(self):
        self.cmd('init')
        self.cmd('add', 'first')
        (self.cxa_home / 'accounts' / 'first' / 'auth.json').write_text('SENSITIVE')
        self.assertNotEqual(self.cmd('run', success=False).returncode, 0)

    def test_reject_file_mode_regression(self):
        self.cmd('init')
        self.cmd('add', 'first')
        (self.codex_home / 'config.toml').write_text('cli_auth_credentials_store = "auto"\n')
        self.assertNotEqual(self.cmd('run', success=False).returncode, 0)

    def test_no_legacy_auth_deleted(self):
        (self.codex_home / 'auth.json').write_text('legacy')
        original = (self.codex_home / 'config.toml').read_text()
        failure = self.cmd('init', success=False)
        self.assertNotEqual(failure.returncode, 0)
        self.assertEqual((self.codex_home / 'auth.json').read_text(), 'legacy')
        self.assertEqual((self.codex_home / 'config.toml').read_text(), original)
        self.assertIn('plaintext credentials', self.cmd('doctor').stdout)


if __name__ == '__main__':
    unittest.main()
