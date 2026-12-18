# SPDX-License-Identifier: GPL-3.0-only
import io
import json
import subprocess
import unittest
from contextlib import ExitStack, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import helper_cli as cli
import hotspot_access as app


class AutomationTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.stack = stack
        self.root = Path(stack.enter_context(TemporaryDirectory()))
        self.config = self.root / 'settings'
        stack.enter_context(patch.object(app, 'settings_path', return_value=self.config))
        stack.enter_context(patch.object(app, 'SYSTEMD', self.root))
        stack.enter_context(patch.object(app, 'RUNTIME_DIR', self.root / 'run'))
        self.uid = stack.enter_context(patch.object(app.os, 'geteuid', return_value=0))
        self.read = stack.enter_context(patch('builtins.input', side_effect=AssertionError))
        self.admin = stack.enter_context(patch.object(cli, 'admin', side_effect=AssertionError))

    def report(self, *argv, expected=0):
        with redirect_stdout(io.StringIO()) as output:
            code = cli.main([*argv, '--json'])
        self.read.assert_not_called()
        self.admin.assert_not_called()
        self.assertEqual(code, expected, output.getvalue())
        data = json.loads(output.getvalue())
        self.assertEqual(data['exit_code'], code)
        self.assertEqual(data['ok'], code == 0)
        self.assertEqual(data['schema_version'], 1)
        return data

    def test_status_and_unknown_options(self):
        self.assertFalse(self.report('status')['configured'])
        for args in ([], ['bad'], ['status', '--invalid']):
            self.assertEqual(self.report(*args, expected=2)['code'], 'INVALID_ARGUMENTS')

    def test_status_privilege_and_privacy(self):
        self.config.write_text('secret network name')
        self.uid.return_value = 1000
        self.assertEqual(self.report('status', expected=3)['code'], 'ROOT_REQUIRED')
        self.uid.return_value = 0
        with (
            patch.object(app, 'service_state', return_value='active'),
            patch.object(app, 'access_state', return_value='allowed'),
        ):
            data = self.report('--json', 'status')
            self.assertEqual(data['access'], 'allowed')
            self.assertNotIn('secret', str(data))

    def test_subprocess_errors_are_redacted(self):
        self.config.touch()
        with patch.object(app, 'service_state', side_effect=RuntimeError('secret network name')):
            self.assertNotIn('secret', str(self.report('status', expected=1)))
        with patch.object(app, 'service_state', side_effect=subprocess.TimeoutExpired('secret', 1)):
            self.assertEqual(self.report('status', expected=1)['code'], 'TIMEOUT')

    def network(self):
        return [
            'configure',
            '--interface',
            'wlan0',
            '--profile',
            '12345678-1234-4234-8234-123456789abc',
            '--peer',
            '192.168.1.7',
        ]

    def test_reject_invalid_or_incomplete_inputs_before_escalation(self):
        self.uid.return_value = 1000
        with patch.object(app, 'main') as privileged:
            self.report('configure', expected=2)
            self.report(*self.network()[:-1], '224.0.0.1', expected=2)
            self.report(*self.network(), expected=3)
            self.report('remove', expected=2)
            self.report('remove', '--yes', expected=3)
            privileged.assert_not_called()

    def test_configuration_uses_locked_install_path_and_suppresses_chatter(self):
        def install(_):
            print('private details')
            return True

        with patch.object(app, 'install', side_effect=install) as apply:
            data = self.report(*self.network(), '--non-interactive')
            self.assertTrue(data['changed'])
            self.assertEqual(apply.call_args.args[0].peer, '192.168.1.7')
            self.assertTrue((self.root / 'run/admin.lock').exists())

    def test_unchanged_result(self):
        with (
            patch.object(app, 'preflight'),
            patch.object(app, 'configuration_current', return_value=True),
            patch.object(app, 'stop_feature_units') as stop,
        ):
            self.assertFalse(self.report(*self.network())['changed'])
            stop.assert_not_called()

    def test_unattended_management(self):
        self.config.touch()
        with patch.object(app, 'main') as privileged:
            self.report('remove', expected=2)
            privileged.assert_not_called()
            for action in ('pause', 'resume', 'remove'):
                args = ['--yes'] if action == 'remove' else []
                self.report(action, *args)
                privileged.assert_called_with([action])
