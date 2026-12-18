# SPDX-License-Identifier: GPL-3.0-only
import fcntl
import io
import subprocess
import tempfile
import unittest
from contextlib import ExitStack, redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from fixtures import HOTSPOT, STATE, KernelModel

import hotspot_access as app
import hotspot_events as events
import hotspot_firewall as runtime


def parsed(spec):
    app.load_ufw()
    return app.ufw.frontend.parse_command(['ufw', *spec]).data['rule']


class ControllerTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.patches = ExitStack()
        self.addCleanup(self.patches.close)
        for name, value in {
            'MANAGER': self.directory / 'bin/gsconnect-helper',
            'HELPER': self.directory / 'sbin/gsconnect-hotspot',
            'LIB': self.directory / 'lib',
            'RUNTIME_DIR': self.directory / 'run',
            'DISPATCHER': self.directory / 'nm/90-gsconnect-hotspot',
            'OLD_UNIT': self.directory / 'units/gsconnect-hotspot-cleanup.service',
            'SYSTEMD': self.directory / 'units',
        }.items():
            self.patches.enter_context(patch.object(app, name, value))

    def test_service_has_crash_cleanup_and_no_polling_or_nm_dependency(self):
        text = app.service_text()
        for forbidden in (
            'RequiredBy=',
            'Before=NetworkManager',
            'PartOf=NetworkManager',
            'Requires=NetworkManager',
            '[Timer]',
            'WatchdogSec=',
        ):
            self.assertNotIn(forbidden, text)
        self.assertIn('Type=notify', text)
        self.assertIn(f'ExecStart={app.HELPER} watch', text)
        self.assertIn(f'ExecStopPost={app.HELPER} close', text)
        self.assertIn('StartLimitBurst=3', text)
        self.assertIn('StartLimitIntervalSec=60s', text)
        self.assertIn('WantedBy=multi-user.target', text)
        self.assertIn('TimeoutStopSec=30s', text)

    def test_upgrade_removes_old_timer_and_workers(self):
        app.SYSTEMD.mkdir()
        for name in (app.TIMER, app.REFRESH, app.CLOSE):
            (app.SYSTEMD / name).write_text(app.MARKER)
        with patch.object(app, 'run') as command:
            app.stop_feature_units()
        for name in (app.TIMER, app.REFRESH, app.CLOSE):
            self.assertFalse((app.SYSTEMD / name).exists())
        command.assert_any_call(['/usr/bin/systemctl', 'disable', '--now', app.TIMER])
        self.assertFalse(any('NetworkManager.service' in call.args[0] for call in command.call_args_list))

    def test_old_dependency_is_disabled_without_stopping_networkmanager(self):
        app.OLD_UNIT.parent.mkdir(parents=True)
        app.OLD_UNIT.write_text('Description=Clear stale GSConnect hotspot firewall rules before networking')
        with patch.object(app, 'run') as command:
            app.detach_old_startup_dependency()
        self.assertFalse(app.OLD_UNIT.exists())
        self.assertEqual(
            command.call_args_list[0].args[0], ['/usr/bin/systemctl', 'disable', app.OLD_UNIT.name]
        )
        self.assertFalse(
            any('stop' in call.args[0] or 'restart' in call.args[0] for call in command.call_args_list)
        )

    def test_foreign_system_file_is_never_removed(self):
        app.DISPATCHER.parent.mkdir(parents=True)
        app.DISPATCHER.write_text('# belongs to someone else\n')
        with self.assertRaisesRegex(RuntimeError, 'unrelated file'):
            app.detach_old_startup_dependency()
        self.assertTrue(app.DISPATCHER.exists())

    def test_busy_uninstall_reports_failure_instead_of_silent_success(self):
        app.RUNTIME_DIR.mkdir()
        with (app.RUNTIME_DIR / 'admin.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with (
                patch.object(app.os, 'geteuid', return_value=0),
                patch.object(app.sys, 'argv', ['helper', 'remove']),
                patch.object(app, 'remove') as remove,
            ):
                with self.assertRaisesRegex(RuntimeError, 'busy; retry remove'):
                    app.main()
                remove.assert_not_called()

    def test_busy_cleanup_reports_failure_instead_of_claiming_success(self):
        app.RUNTIME_DIR.mkdir()
        with (app.RUNTIME_DIR / 'lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with (
                patch.object(app.os, 'geteuid', return_value=0),
                patch.object(app.sys, 'argv', ['helper', 'close']),
                patch.object(app, 'CLEANUP_LOCK_WAIT_SECONDS', 0),
                patch.object(app.runtime, 'Firewall') as firewall,
            ):
                with self.assertRaisesRegex(RuntimeError, 'Another firewall update'):
                    app.main()
                firewall.assert_not_called()

    def cleanup_action(self, path, firewall):
        if path == 'watcher':
            controller = events.EventController(
                Mock(), firewall, app.mutation_lock, Mock(), Mock(), Mock(), Mock(), app.cleanup_lock
            )
            controller.stop()
        else:
            with (
                patch.object(app.sys, 'argv', ['helper', 'close']),
                patch.object(app.runtime, 'Firewall', return_value=firewall),
            ):
                app.main()

    def test_status_overlapping_either_shutdown_path_cannot_prevent_closure(self):
        for path in ('watcher', 'post-exit'):
            with self.subTest(path=path):
                kernel = KernelModel()
                firewall = runtime.Firewall(kernel.run, interface=HOTSPOT.interface)
                firewall.refresh(STATE, lambda: STATE)
                self.assertEqual(kernel.lease, STATE)

                # Keep the status operation active while shutdown runs. Both
                # cleanup paths acquire real flock locks and close model rules.
                def read_status():
                    self.assertIsNotNone(firewall.guard())
                    self.cleanup_action(path, firewall)
                    firewall.snapshot()

                with (
                    patch.object(app.os, 'geteuid', return_value=0),
                    patch.object(app.sys, 'argv', ['helper', 'status']),
                    patch.object(app, 'status', side_effect=read_status),
                ):
                    app.main()
                self.assertIsNone(kernel.lease)
                self.assertNotIn(runtime.jump_rule(), kernel.rules)

    def test_both_cleanup_paths_wait_for_temporary_writer_contention(self):
        app.RUNTIME_DIR.mkdir()
        for path in ('watcher', 'post-exit'):
            with self.subTest(path=path):
                kernel = KernelModel()
                firewall = runtime.Firewall(kernel.run, interface=HOTSPOT.interface)
                firewall.refresh(STATE, lambda: STATE)
                with (app.RUNTIME_DIR / 'lock').open('a') as competing_writer:
                    fcntl.flock(competing_writer, fcntl.LOCK_EX | fcntl.LOCK_NB)

                    # Release the actual competing lock at the first retry;
                    # no timing-sensitive threads or real sleep are needed.
                    def release_writer(seconds):
                        self.assertGreater(seconds, 0)
                        self.assertLessEqual(seconds, 0.05)
                        fcntl.flock(competing_writer, fcntl.LOCK_UN)

                    with (
                        patch.object(app.os, 'geteuid', return_value=0),
                        patch.object(app.time, 'sleep', side_effect=release_writer) as retry,
                    ):
                        self.cleanup_action(path, firewall)
                    retry.assert_called_once()
                self.assertIsNone(kernel.lease)
                self.assertNotIn(runtime.jump_rule(), kernel.rules)

    def test_event_update_lock_remains_nonblocking(self):
        with app.mutation_lock():
            with patch.object(app.time, 'sleep') as retry:
                with self.assertRaisesRegex(RuntimeError, 'Another firewall update'):
                    with app.mutation_lock():
                        self.fail('Contended event update acquired the lock')
                retry.assert_not_called()

    def test_cleanup_stops_waiting_at_its_deadline(self):
        with app.mutation_lock():
            with (
                patch.object(app.time, 'monotonic', side_effect=[100, 100, 105]),
                patch.object(app.time, 'sleep') as retry,
            ):
                with self.assertRaisesRegex(RuntimeError, 'Another firewall update'):
                    with app.cleanup_lock():
                        self.fail('Cleanup acquired a lock still held by another writer')
                retry.assert_called_once_with(0.05)

    def test_listener_cannot_run_without_systemd_crash_cleanup(self):
        with (
            patch.object(app.os, 'geteuid', return_value=0),
            patch.object(app.sys, 'argv', ['helper', 'watch']),
            patch.dict(app.os.environ, {}, clear=True),
            patch.object(app.runtime, 'Firewall') as firewall,
        ):
            with self.assertRaisesRegex(RuntimeError, 'direct execution has no systemd crash cleanup'):
                app.main()
            firewall.assert_not_called()

    def test_kernel_check_rejects_manual_execution_on_parent_network(self):
        with patch.object(app.os, 'readlink', return_value='net:[123]'), patch.object(app, 'run') as command:
            with self.assertRaisesRegex(RuntimeError, 'fresh isolated'):
                app.kernel_check('net:[123]', HOTSPOT.interface)
            command.assert_not_called()

    def test_kernel_check_rejects_forged_parent_namespace_argument(self):
        with patch.object(app.os, 'readlink', return_value='net:[123]'), patch.object(app, 'run') as command:
            with self.assertRaisesRegex(RuntimeError, 'fresh isolated'):
                app.kernel_check('net:[0]', HOTSPOT.interface)
            command.assert_not_called()

    def test_kernel_preflight_must_pass_before_host_firewall_or_files_change(self):
        firewall = Mock()
        with (
            patch.object(app, 'run', return_value='Status: active'),
            patch.object(
                app, 'nm', side_effect=[f'{HOTSPOT.profile_uuid}:wlan0', '192.168.50.2/24', '192.168.50.1']
            ),
            patch.object(app, 'audit_existing_policy'),
            patch.object(app, 'check_install_directories'),
            patch.object(subprocess, 'run', side_effect=subprocess.CalledProcessError(1, 'unshare')),
            patch.object(app, 'write_root_file') as write,
            patch.object(app.runtime, 'Firewall', return_value=firewall),
            patch.object(app, 'detach_old_startup_dependency') as detach,
            redirect_stdout(io.StringIO()),
        ):
            with self.assertRaises(subprocess.CalledProcessError):
                app.install(HOTSPOT)
        write.assert_not_called()
        detach.assert_not_called()
        firewall.ensure_guard.assert_not_called()

    def test_unrelated_application_profile_does_not_block_installation(self):
        entry = parsed(['allow', '22/tcp'])
        entry.dapp = 'OpenSSH'
        self.assertFalse(app.overlaps_feature(entry, HOTSPOT.interface))

    def test_foreign_allow_on_feature_ports_is_preserved_and_reported(self):
        entry = parsed(['allow', '1716/tcp', 'comment', 'other-owner'])
        with patch.object(app, 'inventory', return_value=[entry]):
            with self.assertRaisesRegex(RuntimeError, 'unrelated rule'):
                app.audit_existing_policy(HOTSPOT.interface)

    def test_even_unmarked_or_legacy_rules_are_preserved(self):
        for proto in ('tcp', 'udp'):
            for v6 in (True, False):
                for comment in ([], ['comment', 'gsconnect-private-phone-hotspot']):
                    entry = parsed(['allow', f'1716:1764/{proto}', *comment])
                    entry.set_v6(v6)
                    with (
                        patch.object(app, 'inventory', return_value=[entry]),
                        patch.object(app, 'run') as run,
                    ):
                        with self.assertRaisesRegex(RuntimeError, 'preserved'):
                            app.audit_existing_policy(HOTSPOT.interface)
                        run.assert_not_called()

    def test_uninstall_preserves_foreign_config(self):
        app.LIB.mkdir()
        config = app.LIB / app.SETTINGS
        config.write_text('another program')
        with patch.object(app, 'check_install_directories'), patch.object(app, 'run') as run:
            with self.assertRaisesRegex(RuntimeError, 'unrelated file'):
                app.remove()
            run.assert_not_called()
        self.assertEqual(config.read_text(), 'another program')

    def test_check_has_no_host_installation_side_effects(self):
        argv = [
            'helper',
            'check',
            '--interface',
            HOTSPOT.interface,
            '--profile',
            HOTSPOT.profile_uuid,
            '--peer',
            'gateway',
        ]
        with (
            patch.object(app.sys, 'argv', argv),
            patch.object(app.os, 'geteuid', return_value=0),
            patch.object(
                app, 'nm', side_effect=[f'{HOTSPOT.profile_uuid}:wlan0', '192.168.50.2/24', '192.168.50.1']
            ),
            patch.object(app, 'run', return_value='Status: active') as run,
            patch.object(app, 'check_install_directories'),
            patch.object(app, 'inventory', return_value=[]),
            patch.object(subprocess, 'run') as child,
            patch.object(app.runtime, 'Firewall') as firewall,
            redirect_stdout(io.StringIO()),
        ):
            app.main()
        run.assert_called_once_with(['/usr/sbin/ufw', 'status'])
        child.assert_called_once()
        self.assertEqual(
            child.call_args.args[0][:4], ['/usr/bin/unshare', '--net', '/usr/bin/python3', '-EsB']
        )
        self.assertEqual(set(child.call_args.kwargs['env']), {'PATH', 'LC_ALL'})
        self.assertEqual(child.call_args.args[0][-1], HOTSPOT.interface)
        firewall.assert_not_called()
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_cli_install_watch_and_remove_in_temporary_tree(self):
        argv = [
            'helper',
            'install',
            '--interface',
            'enp3s0',
            '--profile',
            HOTSPOT.profile_uuid,
            '--peer',
            '192.168.50.27',
        ]
        config = app.hotspot_config.NetworkProfile('enp3s0', HOTSPOT.profile_uuid, '192.168.50.27')
        with (
            patch.object(app.sys, 'argv', argv),
            patch.object(app.os, 'geteuid', return_value=0),
            patch.object(app, 'preflight') as check,
            patch.object(app, 'verify_install') as verify,
            patch.object(app, 'check_install_directories'),
            patch.object(app, 'check_secure_directory'),
            patch.object(app.os, 'fchown'),
            patch.object(app, 'run') as run,
            patch.object(app.runtime, 'Firewall') as firewall,
            patch.dict(app.os.environ, NOTIFY_SOCKET='test', INVOCATION_ID='test'),
            patch.object(events, 'watch') as watch,
            redirect_stdout(io.StringIO()),
        ):
            app.main()
            check.assert_called_once_with(config)
            verify.assert_called_once_with()
            firewall.assert_called_once_with(interface='enp3s0')
            run.assert_called_with(['/usr/bin/systemctl', 'enable', '--now', app.SERVICE])
            for name in app.MODULES:
                self.assertEqual(
                    (app.LIB / name).read_bytes(), Path(app.__file__).with_name(name).read_bytes()
                )
            self.assertEqual((app.LIB / app.SETTINGS).stat().st_mode & 0o777, 0o600)
            self.assertEqual((app.SYSTEMD / app.SERVICE).read_text(), app.service_text())
            self.assertIn(str(app.LIB / 'hotspot_access.py'), app.HELPER.read_text())
            self.assertIn(str(app.LIB / 'helper_cli.py'), app.MANAGER.read_text())
            result = subprocess.run([app.MANAGER, '--help'], capture_output=True, text=True, check=True)
            self.assertIn('configure', result.stdout)
            argv[:] = ['helper', 'watch']
            app.main()
            watch.assert_called_once_with(config, app.mutation_lock, cleanup_transaction=app.cleanup_lock)
            argv[:] = ['helper', 'remove']
            app.main()
            self.assertEqual(list(app.LIB.iterdir()), [])
            self.assertFalse(app.HELPER.exists())
            self.assertFalse(app.MANAGER.exists())
            self.assertFalse((app.SYSTEMD / app.SERVICE).exists())

    def test_lan_check_uses_active_ethernet_profile_without_a_gateway(self):
        profile = app.hotspot_config.NetworkProfile('enp3s0', HOTSPOT.profile_uuid, '192.168.50.27')
        with (
            patch.object(app, 'run', return_value='Status: active'),
            patch.object(
                app, 'nm', side_effect=[f'other:wlan0\n{profile.profile_uuid}:enp3s0', '192.168.50.2/24']
            ),
            patch.object(app, 'inventory', return_value=[]),
            patch.object(app, 'check_install_directories'),
            patch.object(subprocess, 'run') as child,
            redirect_stdout(io.StringIO()),
        ):
            app.preflight(profile)
        child.assert_called_once()
        self.assertEqual(child.call_args.args[0][-1], 'enp3s0')

    def test_install_rejects_wrong_profile_device_or_subnet(self):
        for replies in (
            ['other:wlan0'],
            [f'{HOTSPOT.profile_uuid}:eth0'],
            [f'{HOTSPOT.profile_uuid}:wlan0', '192.168.50.2/24', '10.0.0.1'],
        ):
            with (
                patch.object(app, 'run', return_value='Status: active'),
                patch.object(app, 'nm', side_effect=replies),
                patch.object(app, 'write_root_file') as write,
            ):
                with self.assertRaisesRegex(RuntimeError, 'profile|subnet'):
                    app.install(HOTSPOT)
                write.assert_not_called()

    def test_crash_cleanup_does_not_depend_on_gi_or_ufw(self):
        firewall = Mock()
        with (
            patch.object(app.os, 'geteuid', return_value=0),
            patch.object(app.sys, 'argv', ['helper', 'close']),
            patch.object(app, 'load_ufw', side_effect=AssertionError('UFW unavailable')),
            patch.dict(app.sys.modules, {'hotspot_events': None, 'gi': None}),
            patch.object(app.runtime, 'Firewall', return_value=firewall),
        ):
            app.main()
        firewall.close.assert_called_once()

    def test_command_execution_is_bounded_and_does_not_use_shell(self):
        result = Mock(returncode=0, stdout='ok', stderr='')
        with patch.object(runtime.subprocess, 'run', return_value=result) as command:
            self.assertEqual(runtime.execute(['/usr/sbin/nft', '-f', '-'], 'data'), 'ok')
        self.assertEqual(command.call_args.kwargs['timeout'], 2)
        self.assertFalse(command.call_args.kwargs.get('shell', False))

    def test_installer_checks_library_ownership(self):
        app.LIB.mkdir()
        module = app.LIB / 'hotspot_firewall.py'
        module.write_text('# a different program owns this\n')
        with (
            patch.object(app, 'run', return_value='Status: active'),
            patch.object(
                app, 'nm', side_effect=[f'{HOTSPOT.profile_uuid}:wlan0', '192.168.50.2/24', '192.168.50.1']
            ),
            patch.object(app, 'check_install_directories'),
            patch.object(app, 'write_root_file') as write,
        ):
            with self.assertRaisesRegex(RuntimeError, 'unrelated file'):
                app.install(HOTSPOT)
        write.assert_not_called()

    def test_installation_directory_must_be_root_owned_and_nonwritable(self):
        import stat
        from types import SimpleNamespace

        for owner, mode in ((1000, 0o755), (0, 0o777), (0, 0o775)):
            path = Mock()
            path.stat.return_value = SimpleNamespace(st_uid=owner, st_mode=stat.S_IFDIR | mode)
            with self.assertRaisesRegex(RuntimeError, 'Unsafe installation directory'):
                app.check_secure_directory(path)
        path.stat.return_value = SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o755)
        app.check_secure_directory(path)

    def test_service_stop_cleanup_can_acquire_mutation_lock_during_uninstall(self):
        app.SYSTEMD.mkdir()
        (app.SYSTEMD / app.SERVICE).write_text(app.service_text())
        app.LIB.mkdir()
        app.settings_path().write_text(app.MARKER + '\n' + HOTSPOT.serialize())
        stopped = []

        def systemctl(arguments, payload=None):
            if arguments == ['/usr/bin/systemctl', 'disable', '--now', app.SERVICE]:
                with app.mutation_lock():
                    stopped.append(True)
            return ''

        with (
            redirect_stdout(io.StringIO()),
            patch.object(app, 'run', side_effect=systemctl),
            patch.object(app.runtime, 'Firewall'),
            patch.object(app, 'check_install_directories'),
        ):
            app.remove()
        self.assertEqual(stopped, [True])
        self.assertFalse((app.SYSTEMD / app.SERVICE).exists())

    def test_package_configuration_leaves_package_code_to_dpkg(self):
        settings = self.directory / 'etc/gsconnect-helper.conf'
        app.LIB.mkdir()
        code = app.LIB / 'hotspot_access.py'
        code.write_text('dpkg owns this file')
        with (
            patch.object(app, 'PACKAGED', True),
            patch.object(app, 'PACKAGE_SETTINGS', settings),
            patch.object(app, 'preflight'),
            patch.object(app, 'verify_install'),
            patch.object(app, 'check_install_directories'),
            patch.object(app.os, 'fchown'),
            patch.object(app, 'run'),
            patch.object(app.runtime, 'Firewall'),
            redirect_stdout(io.StringIO()),
        ):
            app.install(HOTSPOT)
            self.assertEqual(app.hotspot_config.NetworkProfile.read(settings), HOTSPOT)
            self.assertFalse(app.MANAGER.exists())
            app.remove()
        self.assertFalse(settings.exists())
        self.assertEqual(code.read_text(), 'dpkg owns this file')

    def test_upgrade_only_restarts_active_package_owned_service(self):
        app.SYSTEMD.mkdir()
        unit = app.SYSTEMD / app.SERVICE
        settings = self.directory / 'package.conf'
        with (
            patch.object(app, 'PACKAGED', True),
            patch.object(app, 'PACKAGE_SETTINGS', settings),
            patch.object(app.os, 'geteuid', return_value=0),
            patch.object(app, 'run') as command,
            patch.object(app, 'service_state', return_value='active') as state,
        ):
            unit.write_text(app.service_text())
            app.main(['package-upgrade'])
            command.assert_not_called()
            settings.write_text(app.MARKER + '\n' + HOTSPOT.serialize())
            unit.write_text(app.service_text().replace('ExecStart=', 'ExecStart=/other'))
            with self.assertRaisesRegex(RuntimeError, 'different installation'):
                app.main(['package-upgrade'])
            command.assert_not_called()
            unit.write_text(app.service_text())
            state.return_value = 'inactive'
            app.main(['package-upgrade'])
            command.assert_not_called()
            state.return_value = 'active'
            app.main(['package-upgrade'])
            command.assert_called_once_with(['/usr/bin/systemctl', 'try-restart', app.SERVICE])

    def test_other_installation_cannot_be_removed(self):
        app.SYSTEMD.mkdir()
        (app.SYSTEMD / app.SERVICE).write_text(app.MARKER + '\nExecStart=/other/installer watch\n')
        with patch.object(app, 'check_install_directories'), patch.object(app, 'run') as run:
            with self.assertRaisesRegex(RuntimeError, 'different installation'):
                app.remove()
            run.assert_not_called()

    def test_pause_and_resume_only_control_the_owned_service(self):
        app.SYSTEMD.mkdir()
        unit = app.SYSTEMD / app.SERVICE
        with (
            patch.object(app.os, 'geteuid', return_value=0),
            patch.object(app, 'run') as command,
            patch.object(app.runtime, 'Firewall') as firewall,
            redirect_stdout(io.StringIO()),
        ):
            for action, operation in (('pause', 'stop'), ('resume', 'start')):
                with patch.object(app.sys, 'argv', ['helper', action]):
                    unit.write_text('another program')
                    with self.assertRaisesRegex(RuntimeError, 'unrelated file'):
                        app.main()
                    command.assert_not_called()
                    unit.write_text(app.service_text())
                    app.main()
                    command.assert_called_once_with(['/usr/bin/systemctl', operation, app.SERVICE])
                    command.reset_mock()
            firewall.return_value.close.assert_called_once()
            firewall.return_value.verify_closed.assert_called_once()

    def test_failed_activation_disables_service_and_verifies_cleanup(self):
        with (
            patch.object(app, 'run') as command,
            patch.object(app, 'verify_install', side_effect=RuntimeError('activation failed')),
            patch.object(app.runtime, 'Firewall') as firewall,
        ):
            with self.assertRaisesRegex(RuntimeError, 'activation failed'):
                app.start_and_verify()
            command.assert_called_with(['/usr/bin/systemctl', 'disable', '--now', app.SERVICE])
            firewall.return_value.close.assert_called_once()
            firewall.return_value.verify_closed.assert_called_once()

    def test_stop_failure_still_attempts_cleanup_and_reports_failure(self):
        with (
            patch.object(app, 'run', side_effect=RuntimeError('stop failed')),
            patch.object(app.runtime, 'Firewall') as firewall,
        ):
            with self.assertRaisesRegex(RuntimeError, 'stop failed'):
                app.stop_and_close()
            firewall.return_value.close.assert_called_once()
            firewall.return_value.verify_closed.assert_called_once()

    def test_pause_does_not_claim_success_if_closure_is_unverified(self):
        app.SYSTEMD.mkdir()
        (app.SYSTEMD / app.SERVICE).write_text(app.service_text())
        with (
            patch.object(app.os, 'geteuid', return_value=0),
            patch.object(app, 'run'),
            patch.object(app.runtime, 'Firewall') as firewall,
        ):
            firewall.return_value.verify_closed.side_effect = RuntimeError('residual access')
            with self.assertRaisesRegex(RuntimeError, 'residual access'):
                app.main(['pause'])

    def test_same_launcher_and_marker_do_not_imply_ownership(self):
        app.SYSTEMD.mkdir()
        unit = app.SYSTEMD / app.SERVICE
        unit.write_text(app.service_text().replace('Manage GSConnect access', 'Other controller'))
        with patch.object(app, 'check_install_directories'), patch.object(app, 'run') as run:
            for operation in (app.check_installation, app.remove):
                with self.assertRaisesRegex(RuntimeError, 'different installation'):
                    operation()
            run.assert_not_called()
        unit.write_text(app.service_text())
        for operation in (app.check_installation, app.remove):
            with (
                patch.object(app, 'check_install_directories'),
                self.assertRaisesRegex(RuntimeError, 'without its settings'),
            ):
                operation()
        self.assertTrue(unit.exists())

    def test_systemd_start_and_cleanup_jobs_get_a_bounded_longer_timeout(self):
        with patch.object(runtime, 'execute', return_value='') as command:
            app.run(['/usr/bin/systemctl', 'enable', '--now', app.SERVICE])
        self.assertEqual(command.call_args.kwargs['timeout'], 90)


if __name__ == '__main__':
    unittest.main()
