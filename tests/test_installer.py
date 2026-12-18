# SPDX-License-Identifier: GPL-3.0-only
"""Run the real shell control flow with local stand-ins for every external tool."""

import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class BootstrapTests(unittest.TestCase):
    def bootstrap(self, missing='', answer='', apt_status=0):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            script = (ROOT / 'install.sh').read_text().replace('/usr/bin/', './')
            for tool, command in {
                'dpkg-query': f'case " {missing} " in *" $3 "*) exit 1 ;; *) echo installed ;; esac',
                'id': 'echo 1000',
                'sudo': 'echo sudo && exec "$@"',
                'apt-get': f'echo "apt $*" && exit {apt_status}',
                'python3': 'echo "python $*"',
            }.items():
                path = folder / tool
                path.write_text('#!/bin/sh\n' + command + '\n')
                path.chmod(0o755)
            (folder / 'install.sh').write_text(script)
            return subprocess.run(
                ['/bin/sh', 'install.sh'], cwd=folder, input=answer, text=True, capture_output=True
            )

    def test_complete_system_skips_apt(self):
        result = self.bootstrap()
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), 'python -EsB src/helper_cli.py configure')

    def test_only_missing_packages_requested(self):
        result = self.bootstrap('python3-gi nftables', 'yes\n')
        self.assertEqual(result.returncode, 0)
        self.assertIn('apt --no-remove install python3-gi nftables\n', result.stdout)
        self.assertIn('configure', result.stdout)

    def test_decline_or_eof_does_not_elevate(self):
        for reply in ('n\n', '\n', ''):
            result = self.bootstrap('ufw', reply)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn('sudo', result.stdout)
            self.assertNotIn('configure', result.stdout)

    def test_apt_failure_stops_before_configuration(self):
        result = self.bootstrap('iptables', 'y\n', 100)
        self.assertEqual(result.returncode, 100)
        self.assertNotIn('configure', result.stdout)
