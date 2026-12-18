# Owned by gsconnect-phone-hotspot-v2
# SPDX-License-Identifier: GPL-3.0-only
"""Non-interactive commands. Never elevate, prompt, or return raw system output."""

import io
import json
import os
import subprocess
from contextlib import redirect_stdout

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
        return result('NOT_CONFIGURED', configured=False)
    if os.geteuid():
        return result('ROOT_REQUIRED', PRIVILEGE, configured=True)
    return result('STATUS', configured=True, service=app.service_state(), access=app.access_state())


def dispatch(args):
    if args.action == 'status':
        return status()
    if args.action == 'configure':
        if not (args.interface and args.profile and args.peer):
            return result('NETWORK_ARGUMENTS_REQUIRED', USAGE)
        try:
            profile = NetworkProfile(args.interface, args.profile, args.peer)
        except ValueError:
            return result('INVALID_NETWORK_SETTINGS', USAGE)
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
