# Owned by gsconnect-phone-hotspot-v2
# SPDX-License-Identifier: GPL-3.0-only
"""Non-interactive commands. Never elevate, prompt, or return raw system output."""

import io
import json
import os
import subprocess
from configparser import Error as ConfigError
from contextlib import redirect_stdout
from importlib.util import find_spec

import hotspot_access as app
from hotspot_config import NetworkProfile

SUCCESS, FAILED, USAGE, PRIVILEGE, BLOCKED = range(5)


def result(code, status=SUCCESS, **fields):
    return {'schema_version': 1, 'ok': status == SUCCESS, 'exit_code': status, 'code': code, **fields}


def emit(report, as_json):
    if as_json:
        print(json.dumps(report, sort_keys=True))
    else:
        print(report['code'])
        for key, value in report.items():
            if key not in ('schema_version', 'ok', 'exit_code', 'code') and value is not None:
                if isinstance(value, list):
                    value = ', '.join(value) or 'none'
                print(f'{key.replace("_", " ").capitalize()}: {value}')
    return report['exit_code']


def status():
    if not app.settings_path().exists():
        if (app.SYSTEMD / app.SERVICE).exists():
            return result('SERVICE_WITHOUT_SETTINGS', BLOCKED, configured=False)
        return result('NOT_CONFIGURED', configured=False)
    if os.geteuid():
        return result('ROOT_REQUIRED', PRIVILEGE, configured=True)
    return result('STATUS', configured=True, service=app.service_state(), access=app.access_state())


def missing_dependencies():
    binaries = (
        '/usr/bin/nmcli',
        '/usr/bin/systemctl',
        '/usr/bin/unshare',
        '/usr/sbin/ufw',
        '/usr/sbin/ip',
        app.runtime.NFT,
        app.runtime.IPTABLES,
        app.runtime.SAVE,
        app.runtime.RESTORE,
    )
    missing = [os.path.basename(path) for path in binaries if not os.access(path, os.X_OK)]
    missing.extend(name for name in ('gi', 'ufw') if find_spec(name) is None)
    return sorted(set(missing))


def doctor():
    missing = missing_dependencies()
    configured = app.settings_path().exists()
    report = dict(
        configured=configured,
        missing=missing,
        service='unknown',
        firewall='unknown',
        network='unknown',
        peer='unknown',
        access='unverified',
    )
    issues = []
    suggestions = []

    def issue(code, suggestion):
        issues.append(code)
        suggestions.append(suggestion)

    if missing:
        issue('MISSING_DEPENDENCY', 'install_dependencies')
    if not configured:
        if (app.SYSTEMD / app.SERVICE).exists():
            issue('SERVICE_WITHOUT_SETTINGS', 'inspect_installation')
        else:
            issue('NOT_CONFIGURED', 'configure')
    if os.geteuid():
        issue('ROOT_REQUIRED', 'rerun_as_root')
    else:
        try:
            active = app.run(['/usr/sbin/ufw', 'status']).startswith('Status: active')
            report['firewall'] = 'active' if active else 'inactive'
            if not active:
                issue('UFW_INACTIVE', 'review_firewall')
        except (OSError, RuntimeError, subprocess.TimeoutExpired):
            issue('UFW_UNAVAILABLE', 'review_firewall')
        if configured:
            try:
                app.check_service_owner()
                profile = NetworkProfile.read(app.settings_path())
                app.check_network(profile)
                report.update(network='connected', peer='on_link')
            except app.SetupError as error:
                if error.code == 'PROFILE_INACTIVE':
                    report['network'] = 'disconnected'
                    issue(error.code, 'connect_profile')
                elif error.code == 'PEER_OFF_LINK':
                    report.update(network='connected', peer='off_link')
                    issue(error.code, 'reconfigure')
                else:
                    issue(error.code, 'inspect_installation')
            except (ValueError, ConfigError, TypeError, KeyError):
                issue('INVALID_CONFIGURATION', 'reconfigure')
            except (OSError, RuntimeError, subprocess.TimeoutExpired):
                issue('NETWORK_CHECK_FAILED', 'inspect_network')
            try:
                report['service'] = app.service_state()
                if report['service'] != 'active':
                    issue('SERVICE_INACTIVE', 'resume' if report['service'] == 'inactive' else 'inspect_logs')
            except (OSError, RuntimeError, subprocess.TimeoutExpired):
                issue('SERVICE_UNAVAILABLE', 'inspect_logs')
            try:
                report['access'] = app.access_state()
            except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
                pass
            if report['access'] == 'unverified':
                issue('ACCESS_UNVERIFIED', 'inspect_logs')
            elif report['access'] == 'unexpected' or (
                report['access'] == 'allowed'
                and (report['service'] != 'active' or report['peer'] != 'on_link')
            ):
                issues.insert(0, 'UNEXPECTED_ACCESS')
                suggestions.insert(0, 'pause_and_inspect')
            elif (
                report['access'] == 'closed' and report['service'] == 'active' and report['peer'] == 'on_link'
            ):
                issue('ACCESS_CLOSED', 'inspect_logs')
    exit_code = PRIVILEGE if issues == ['ROOT_REQUIRED'] else BLOCKED if issues else SUCCESS
    return result(
        'ISSUES_FOUND' if issues else 'HEALTHY',
        exit_code,
        healthy=not issues,
        issues=issues,
        suggested_action=suggestions[0] if issues else None,
        **report,
    )


def preview(profile):
    app.check_service_owner()
    app.check_network(profile)
    current = None if os.geteuid() and app.settings_path().exists() else app.configuration_current(profile)
    steps = (
        []
        if current
        else ['write_configuration', 'install_service', 'update_runtime_firewall', 'enable_and_start_service']
    )
    if not current and not app.PACKAGED:
        steps.insert(0, 'copy_source_and_launchers')
    return result(
        'PREVIEW',
        replaces_service=(app.SYSTEMD / app.SERVICE).exists() and current is not True,
        dry_run=True,
        changed=False,
        would_change=None if current is None else not current,
        planned_actions=steps,
        peer_mode='gateway' if profile.peer == 'gateway' else 'fixed',
        deferred_checks=['ufw_policy', 'installation_paths', 'isolated_packet_test'],
    )


def dispatch(args):
    if args.action == 'doctor':
        return doctor()
    if args.action == 'status':
        return status()
    if args.action == 'configure':
        if not (args.interface and args.profile and args.peer):
            return result('NETWORK_ARGUMENTS_REQUIRED', USAGE)
        try:
            profile = NetworkProfile(args.interface, args.profile, args.peer)
        except ValueError:
            return result('INVALID_NETWORK_SETTINGS', USAGE)
        if args.dry_run:
            return preview(profile)
        if os.geteuid():
            return result('ROOT_REQUIRED', PRIVILEGE)
        changed = app.main(
            [
                'install',
                '--interface',
                profile.interface,
                '--profile',
                profile.profile_uuid,
                '--peer',
                profile.peer,
            ]
        )
        return result('CONFIGURED' if changed else 'UNCHANGED', changed=changed)
    if args.action in ('pause', 'resume', 'remove'):
        if args.dry_run:
            app.check_service_owner()
            if not app.settings_path().exists() and not (app.SYSTEMD / app.SERVICE).exists():
                return result('NOT_CONFIGURED', BLOCKED, changed=False)
            steps = {
                'pause': ['stop_service', 'close_access'],
                'resume': ['start_service'],
                'remove': ['stop_service', 'remove_runtime_firewall', 'remove_service_and_settings'],
            }
            if not app.PACKAGED:
                steps['remove'].append('remove_source_and_launchers')
            return result('PREVIEW', dry_run=True, changed=False, planned_actions=steps[args.action])
        if args.action == 'remove' and not args.yes:
            return result('CONFIRMATION_REQUIRED', USAGE)
        if os.geteuid():
            return result('ROOT_REQUIRED', PRIVILEGE)
        if not app.settings_path().exists() and not (app.SYSTEMD / app.SERVICE).exists():
            return result('NOT_CONFIGURED', BLOCKED)
        app.main([args.action])
        return result({'pause': 'PAUSED', 'resume': 'RESUMED', 'remove': 'REMOVED'}[args.action])
    return result('INVALID_ARGUMENTS', USAGE)


def execute(args):
    try:
        with redirect_stdout(io.StringIO()):
            report = dispatch(args)
    except app.SetupError as error:
        report = result(error.code, BLOCKED)
    except subprocess.CalledProcessError:
        report = result('PREFLIGHT_FAILED', BLOCKED)
    except PermissionError:
        report = result('ROOT_REQUIRED', PRIVILEGE)
    except (ImportError, FileNotFoundError):
        report = result('MISSING_DEPENDENCY', BLOCKED)
    except subprocess.TimeoutExpired:
        report = result('TIMEOUT', FAILED)
    except Exception:
        # Library and command failures can contain connection IDs, names or IPs.
        report = result('OPERATION_FAILED', FAILED)
    return emit(report, args.json)
