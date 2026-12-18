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

    def connected(self):
        args = self.network()
        profile = app.hotspot_config.NetworkProfile(*args[2::2])
        self.config.write_text(profile.serialize())
        self.stack.enter_context(patch.object(cli.automation, 'missing_dependencies', return_value=[]))
        self.stack.enter_context(patch.object(app, 'run', return_value='Status: active'))
        self.stack.enter_context(patch.object(app, 'service_state', return_value='active'))
        self.access = self.stack.enter_context(patch.object(app, 'access_state', return_value='allowed'))
        self.nm = self.stack.enter_context(
            patch.object(app, 'nm', side_effect=[f'{profile.profile_uuid}:wlan0', '192.168.1.2/24'])
        )

    def test_doctor_checks_subnet_without_claiming_reachability(self):
        self.connected()
        report = self.report('doctor')
        self.assertTrue(report['healthy'])
        self.assertEqual(report['peer'], 'on_link')
        self.assertEqual(report['issues'], [])
        for private in self.network()[2::2]:
            self.assertNotIn(private, str(report))

    def test_doctor_prioritizes_unexpected_access_on_other_network(self):
        self.connected()
        self.nm.side_effect = ['other:wlan0']
        report = self.report('doctor', expected=4)
        self.assertEqual(report['suggested_action'], 'pause_and_inspect')
        self.assertIn('PROFILE_INACTIVE', report['issues'])

    def test_doctor_reports_unavailable_peer_and_closed_access(self):
        self.connected()
        self.nm.side_effect = [f'{self.network()[4]}:wlan0', '10.0.0.5/24']
        self.access.return_value = 'closed'
        report = self.report('doctor', expected=4)
        self.assertEqual(report['issues'], ['PEER_OFF_LINK'])
        self.assertEqual(report['suggested_action'], 'reconfigure')

    def test_doctor_does_not_escalate(self):
        self.connected()
        self.uid.return_value = 1000
        self.assertEqual(self.report('doctor', expected=3)['issues'], ['ROOT_REQUIRED'])
        self.nm.assert_not_called()
        self.access.assert_not_called()

    def test_doctor_reports_missing_requirements_and_inactive_ufw(self):
        with (
            patch.object(cli.automation, 'missing_dependencies', return_value=['nft']),
            patch.object(app, 'run', return_value='Status: inactive'),
        ):
            report = self.report('doctor', expected=4)
        self.assertEqual(report['issues'], ['MISSING_DEPENDENCY', 'NOT_CONFIGURED', 'UFW_INACTIVE'])

    def test_dry_run_never_locks_installs_or_probes_kernel(self):
        self.connected()
        self.uid.return_value = 1000
        with patch.object(app, 'main') as action, patch.object(app, 'preflight') as check:
            for args in [self.network(), ['remove'], ['pause'], ['resume']]:
                report = self.report(*args, '--dry-run')
                self.assertTrue(report['dry_run'])
                self.assertFalse(report['changed'])
                self.assertTrue(report['planned_actions'])
            self.assertEqual(list(self.root.iterdir()), [self.config])
            action.assert_not_called()
            check.assert_not_called()

    def test_preview_rejects_wrong_network(self):
        self.connected()
        self.nm.side_effect = ['other:wlan0']
        self.assertEqual(self.report(*self.network(), '--dry-run', expected=4)['code'], 'PROFILE_INACTIVE')

    def test_repeat_install_preserves_files_and_handles_changed_code(self):
        self.connected()
        settings = app.hotspot_config.NetworkProfile.read(self.config)
        lib = self.root / 'lib'
        with (
            patch.object(app, 'LIB', lib),
            patch.object(app, 'MANAGER', self.root / 'manager'),
            patch.object(app, 'HELPER', self.root / 'helper'),
            patch.object(app, 'preflight'),
            patch.object(app, 'check_secure_directory'),
            patch.object(app.os, 'fchown'),
            patch.object(app, 'run', return_value='enabled'),
            patch.object(app, 'detach_old_startup_dependency'),
            patch.object(app, 'stop_feature_units') as stop,
            patch.object(app.runtime, 'Firewall'),
            redirect_stdout(io.StringIO()),
        ):
            self.assertTrue(app.install(settings))
            self.assertFalse(app.install(settings))
            stop.assert_called_once()
            (lib / 'helper_cli.py').write_text('older code')
            self.assertTrue(app.install(settings))

    def test_missing_settings_with_existing_service_needs_inspection(self):
        (self.root / app.SERVICE).write_text(app.service_text())
        self.uid.return_value = 1000
        self.assertEqual(self.report('status', expected=4)['code'], 'SERVICE_WITHOUT_SETTINGS')
        with patch.object(cli.automation, 'missing_dependencies', return_value=[]):
            self.assertEqual(self.report('doctor', expected=4)['suggested_action'], 'inspect_installation')
