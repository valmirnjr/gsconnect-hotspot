# SPDX-License-Identifier: GPL-3.0-only
import io
import unittest
from contextlib import ExitStack, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from fixtures import HOTSPOT, STATE

import helper_cli as cli
import hotspot_access as app

WIFI = f'{HOTSPOT.profile_uuid}:wlan0:802-11-wireless:Test Wi-Fi'
ADDRESS = '192.168.50.2/24'


class WizardTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.units = Path(stack.enter_context(TemporaryDirectory()))
        stack.enter_context(patch.object(app, 'SYSTEMD', self.units))
        self.output = stack.enter_context(redirect_stdout(io.StringIO()))
        self.read = stack.enter_context(patch('builtins.input'))
        self.admin = stack.enter_context(patch.object(cli, 'admin'))
        self.nm = stack.enter_context(patch.object(app, 'nm'))

    def test_hotspot(self):
        self.nm.side_effect = [WIFI, ADDRESS, '192.168.50.1']
        self.read.side_effect = ['1', 'yes']
        cli.configure()
        self.admin.assert_called_once_with(
            'install', '--interface', 'wlan0', '--profile', HOTSPOT.profile_uuid, '--peer', 'gateway'
        )

    def test_shared_network_reprompts_and_never_trusts_gateway_keyword(self):
        self.nm.side_effect = [WIFI, ADDRESS]
        self.read.side_effect = ['?', '2', 'gateway', '10.0.0.1', '192.168.50.2', '192.168.50.7', 'y']
        cli.configure()
        self.admin.assert_called_once_with(
            'install', '--interface', 'wlan0', '--profile', HOTSPOT.profile_uuid, '--peer', '192.168.50.7'
        )

    def test_pick_wired_from_multiple_profiles(self):
        ethernet = '22222222-3333-4444-8555-666666666666'
        other = f'{ethernet}:enp1s0:802-3-ethernet:Local\\: Office\x1b'
        self.nm.side_effect = [WIFI + '\n' + other, ADDRESS, '10.1.2.3/24']
        self.read.side_effect = ['0', 'x', '2', '2', '10.1.2.8', 'y']
        cli.configure()
        self.admin.assert_called_once_with(
            'install', '--interface', 'enp1s0', '--profile', ethernet, '--peer', '10.1.2.8'
        )
        self.assertIn('Selected network: Local: Office (enp1s0)', self.output.getvalue())
        self.assertNotIn('\x1b', self.output.getvalue())

    def test_no_ipv4_or_only_loopback(self):
        self.nm.side_effect = [WIFI + f'\n{HOTSPOT.profile_uuid}:lo:loopback:lo', '']
        with self.assertRaisesRegex(RuntimeError, 'IPv4'):
            cli.configure()
        self.admin.assert_not_called()
        self.read.assert_not_called()

    def test_cancel_default(self):
        self.nm.side_effect = [WIFI, ADDRESS, '192.168.50.1']
        self.read.side_effect = ['1', '']
        cli.configure()
        self.admin.assert_not_called()

    def test_missing_gateway(self):
        self.nm.side_effect = [WIFI, ADDRESS, '']
        self.read.side_effect = ['1']
        with self.assertRaisesRegex(RuntimeError, 'gateway'):
            cli.configure()
        self.admin.assert_not_called()

    def test_existing_service_is_disclosed_before_confirmation(self):
        (self.units / app.SERVICE).write_text(app.service_text())
        self.nm.side_effect = [WIFI, ADDRESS, '192.168.50.1']
        self.read.side_effect = ['1', '']
        cli.configure()
        self.admin.assert_not_called()
        self.assertIn('replace the current network configuration', self.output.getvalue())

    def test_status_suggests_resume_for_paused_service(self):
        config = self.units / 'test.conf'
        config.write_text(HOTSPOT.serialize())
        with (
            patch.object(app, 'settings_path', return_value=config),
            patch.object(app, 'service_state', return_value='inactive'),
            patch.object(app.runtime, 'Firewall') as factory,
        ):
            fw = factory.return_value
            fw.guard.return_value = {'peers': {}}
            fw.snapshot.return_value = ([], [], [])
            app.status()
        self.assertIn('Firewall access: closed', self.output.getvalue())
        self.assertIn('gsconnect-helper resume', self.output.getvalue())

    def test_management_commands(self):
        for command in ('pause', 'resume', 'status'):
            with patch.object(cli.sys, 'argv', ['helper', command]):
                cli.main()
            self.admin.assert_called_once_with(command)
            self.admin.reset_mock()
        with patch.object(cli.sys, 'argv', ['helper', 'logs']), patch.object(cli.subprocess, 'run') as run:
            cli.main()
            self.assertIn(app.SERVICE, run.call_args.args[0])
            self.admin.assert_not_called()

    def test_removal_requires_confirmation(self):
        self.read.side_effect = ['', 'yes']
        with patch.object(cli.sys, 'argv', ['helper', 'remove']):
            cli.main()
            self.admin.assert_not_called()
            cli.main()
            self.admin.assert_called_once_with('remove')

    def test_verification_requires_running_service_sets_and_one_jump(self):
        with (
            patch.object(app, 'run', return_value='active') as run,
            patch.object(app.runtime, 'Firewall') as factory,
            patch.object(app.hotspot_config.NetworkProfile, 'read', return_value=HOTSPOT),
            patch.object(app, 'check_network', return_value=STATE),
        ):
            fw = factory.return_value
            fw.guard.return_value = {
                'peers': {'elem': [{'concat': [STATE['interface'], STATE['phone'], STATE['laptop']]}]},
                'phones': {'elem': [{'concat': [STATE['interface'], STATE['phone']]}]},
                'locals': {'elem': [{'concat': [STATE['interface'], STATE['laptop']]}]},
            }
            rules = app.runtime.bridge_rules(STATE, HOTSPOT.interface)
            jumps = [app.runtime.jump_rule()]
            fw.snapshot.return_value = ([], rules, jumps)
            app.verify_install()
            fw.snapshot.return_value = ([], rules[-1:], jumps)
            self.assertEqual(app.access_state(), 'unexpected')
            fw.snapshot.return_value = ([], rules, jumps)
            with patch.object(app, 'check_network', return_value={**STATE, 'phone': '192.168.50.88'}):
                self.assertEqual(app.access_state(), 'unexpected')
            fw.guard.return_value['phones']['elem'][0]['concat'][1] = '192.168.50.88'
            self.assertEqual(app.access_state(), 'unexpected')
            for active, sets, jumps in [
                ('failed', fw.guard.return_value, ['jump']),
                ('active', None, []),
                ('active', {'peers': {}}, ['jump']),
                ('active', fw.guard.return_value, []),
            ]:
                run.return_value = active
                fw.guard.return_value = sets
                fw.snapshot.return_value = ([], [], jumps)
                with self.assertRaisesRegex(RuntimeError, 'could not be verified'):
                    app.verify_install()
