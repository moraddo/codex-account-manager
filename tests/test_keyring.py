import contextlib
import io
import unittest
from unittest.mock import Mock, patch

import codex_account_manager as cam


class UnlockTests(unittest.TestCase):
    def setUp(self):
        self.keyring = object.__new__(cam.LinuxKeyring)
        self.attributes = ['service', 'Codex Auth', 'username', 'cli|test']
        self.collection = '/org/freedesktop/secrets/collection/work'
        self.locked = cam.KeyringEntry(self.collection, True, True, True)
        self.unlocked = cam.KeyringEntry(self.collection, False, False, True)
        self.keyring.inspect = Mock(return_value=self.locked)
        self.keyring._gnome_python = Mock(return_value='/usr/bin/python3')
        self.keyring._unlock_collection = Mock(return_value=0)
        self.stderr = io.StringIO()
        self.enterContext(contextlib.redirect_stderr(self.stderr))
        self.enterContext(patch.object(cam.sys.stdin, 'isatty', return_value=True))
        self.password = self.enterContext(patch.object(cam.getpass, 'getpass', return_value='fixture-password'))

    def test_unlocked_entry_needs_no_password(self):
        self.keyring.inspect.return_value = self.unlocked
        self.assertEqual(self.keyring.prepare(self.attributes), self.unlocked)
        self.password.assert_not_called()

    def test_unlocks_actual_collection_and_verifies_it(self):
        self.keyring.inspect.side_effect = [self.locked, self.unlocked]
        self.assertEqual(self.keyring.prepare(self.attributes), self.unlocked)
        self.keyring._unlock_collection.assert_called_once_with('/usr/bin/python3', self.collection, 'fixture-password')
        self.assertIn('Keyring unlocked successfully', self.stderr.getvalue())
        self.assertNotIn('fixture-password', self.stderr.getvalue())

    def test_wrong_password_retries_are_limited(self):
        self.keyring._unlock_collection.return_value = 2
        with self.assertRaisesRegex(cam.CxaError, 'three password attempts'):
            self.keyring.prepare(self.attributes)
        self.assertEqual(self.password.call_count, 3)
        self.assertEqual(self.keyring._unlock_collection.call_count, 3)

    def test_incorrect_password_then_success(self):
        self.keyring._unlock_collection.side_effect = [2, 0]
        self.keyring.inspect.side_effect = [self.locked, self.locked, self.unlocked]
        self.assertEqual(self.keyring.prepare(self.attributes), self.unlocked)
        self.assertEqual(self.password.call_count, 2)

    def test_cancellation(self):
        for exception in (EOFError, KeyboardInterrupt):
            with self.subTest(exception=exception):
                self.password.side_effect = exception
                with self.assertRaises(KeyboardInterrupt):
                    self.keyring.prepare(self.attributes)
        self.keyring._unlock_collection.assert_not_called()
        self.assertIn('unlock cancelled', self.stderr.getvalue())

    def test_provider_success_with_locked_collection_or_item_is_a_failure(self):
        for state in (self.locked, cam.KeyringEntry(self.collection, False, True, True)):
            with self.subTest(state=state):
                self.keyring.inspect.side_effect = [self.locked, state]
                with self.assertRaisesRegex(cam.CxaError, 'did not unlock the credential'):
                    self.keyring.prepare(self.attributes)
        self.assertNotIn('unlocked successfully', self.stderr.getvalue())

    def test_non_linux_behavior_remains_unchanged(self):
        with patch.object(cam.sys, 'platform', 'darwin'), patch.object(cam, 'LinuxKeyring') as provider:
            self.assertEqual(cam.main(['keyring', 'status']), 1)
        self.assertIn('Linux only', self.stderr.getvalue())
        provider.assert_not_called()
