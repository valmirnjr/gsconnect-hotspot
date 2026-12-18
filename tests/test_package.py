# SPDX-License-Identifier: GPL-3.0-only
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import hotspot_access as app

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(shutil.which('dpkg-deb'), 'requires dpkg-deb')
class PackageTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)

    def test_package_contents_and_cli(self):
        subprocess.run([ROOT / 'packaging/build-deb.sh', self.directory], check=True, capture_output=True)
        (package,) = self.directory.glob('*.deb')
        dest = self.directory / 'extracted'
        subprocess.run(['dpkg-deb', '--raw-extract', package, dest], check=True)
        lib = dest / 'usr/lib/gsconnect-helper'
        for name in app.MODULES:
            self.assertEqual((lib / name).read_bytes(), (ROOT / 'src' / name).read_bytes())
        self.assertFalse((dest / 'etc').exists())
        self.assertFalse((dest / 'usr/local').exists())
        for script in ('prerm', 'postinst'):
            self.assertTrue(os.access(dest / 'DEBIAN' / script, os.X_OK))
            subprocess.run(['/bin/sh', '-n', dest / 'DEBIAN' / script], check=True)
        for entry in (dest / 'usr/bin/gsconnect-helper', lib / 'gsconnect-hotspot', lib / 'setup'):
            self.assertTrue(os.access(entry, os.X_OK))
            subprocess.run(['/bin/sh', '-n', entry], check=True)
        result = subprocess.run(
            ['/usr/bin/python3', '-EsB', lib / 'helper_cli.py', '--help'],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn('configure', result.stdout)
        self.assertIn('pause', result.stdout)
        result = subprocess.run(
            ['/usr/bin/python3', '-EsB', lib / 'helper_cli.py', 'configure', '--json'],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=5,
        )
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stdout)['code'], 'NETWORK_ARGUMENTS_REQUIRED')

    def test_postinst_only_attempts_upgrade_on_configured_systems(self):
        script = (
            (ROOT / 'packaging/postinst')
            .read_text()
            .replace('/run/systemd/system', str(self.directory))
            .replace('/usr/lib/gsconnect-helper/gsconnect-hotspot', 'echo')
        )

        def invoke(*args):
            return subprocess.run(
                ['/bin/sh', '-c', script, 'postinst', *args], capture_output=True, text=True, check=True
            ).stdout

        self.assertEqual(invoke('configure'), '')
        self.assertEqual(invoke('abort-upgrade', '0.2.0'), '')
        self.assertEqual(invoke('configure', '0.2.0'), 'package-upgrade\n')

    def test_package_removal_leaves_foreign_service_alone(self):
        folder = self.directory
        helper = folder / 'test-helper'
        helper.write_text('#!/bin/sh\necho "$1"\n')
        helper.chmod(0o755)
        unit = folder / 'unit'
        script = (
            (ROOT / 'packaging/prerm')
            .read_text()
            .replace('/usr/lib/gsconnect-helper/gsconnect-hotspot', str(helper))
            .replace('/etc/systemd/system/gsconnect-hotspot.service', str(unit))
            .replace('/etc/gsconnect-helper.conf', str(folder / 'settings'))
        )

        def run(action):
            return subprocess.run(
                ['/bin/sh', '-c', script, 'prerm', action], capture_output=True, text=True, check=True
            ).stdout

        self.assertEqual(run('remove'), '')
        unit.write_text('ExecStart=/usr/local/sbin/gsconnect-hotspot watch\n')
        self.assertEqual(run('remove'), '')
        unit.write_text(f'ExecStart={helper} watch\n')
        self.assertEqual(run('upgrade'), '')
        self.assertEqual(run('remove'), 'remove\n')
