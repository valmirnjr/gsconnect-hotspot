# SPDX-License-Identifier: GPL-3.0-only
import io
import unittest
from contextlib import ExitStack, redirect_stdout
from unittest.mock import patch

from fixtures import HOTSPOT

import helper_cli as cli
import hotspot_access as app

WIFI = f'{HOTSPOT.profile_uuid}:wlan0:802-11-wireless'
ADDRESS = '192.168.50.2/24'


class WizardTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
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

    def test_verification_requires_running_service_sets_and_one_jump(self):
        with (
            patch.object(app, 'run', return_value='active') as run,
            patch.object(app.runtime, 'Firewall') as factory,
        ):
            fw = factory.return_value
            fw.guard.return_value = {'peers': {'elem': ['peer']}}
            fw.snapshot.return_value = ([], [], ['jump'])
            app.verify_install()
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
