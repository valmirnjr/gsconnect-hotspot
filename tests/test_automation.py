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
