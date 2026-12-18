# Owned by gsconnect-phone-hotspot-v2
# SPDX-License-Identifier: GPL-3.0-only
"""User-facing prompts. Only the final, validated operation needs root access."""

import argparse
import os
import subprocess
import sys
from pathlib import Path
from uuid import UUID

import helper_automation as automation
import hotspot_access as app
from hotspot_config import NetworkProfile, host_address, validate_interface


def admin(*args):
    command = ['/usr/bin/python3', '-EsB', str(Path(app.__file__).resolve()), *args]
    if os.geteuid():
        command.insert(0, '/usr/bin/sudo')
    subprocess.run(command, check=True)


def choose_connection():
    output = app.nm('--terse', '--fields', 'UUID,DEVICE,TYPE,NAME', 'connection', 'show', '--active')
    connections = []
    for line in output.splitlines():
        # NAME is last because it can contain colons. Never use it as a command argument.
        try:
            uuid, device, kind, name = line.split(':', 3)
            validate_interface(device)
            UUID(uuid)
        except ValueError:
            continue
        if kind not in ('802-11-wireless', 'wifi', '802-3-ethernet', 'ethernet', 'bridge', 'bond', 'vlan'):
            continue
        addresses = app.nm('--get-values', 'IP4.ADDRESS', 'device', 'show', device).splitlines()
        if not addresses:
            continue
        label = ''.join(c for c in name.replace(r'\:', ':') if c.isprintable())
        connections.append((uuid, device, addresses, label))
    if not connections:
        raise RuntimeError('Connect to a Wi-Fi or wired network with IPv4, then rerun setup.')
    if len(connections) == 1:
        choice = 0
    else:
        print('Select the network you share with your phone.')
        for index, (_, device, _, label) in enumerate(connections, 1):
            print(f'{index}. {label} ({device})')
        while True:
            reply = input('Network number: ').strip()
            if reply in {str(i) for i in range(1, len(connections) + 1)}:
                choice = int(reply) - 1
                break
            print('Choose a number from the list.')
    uuid, device, addresses, label = connections[choice]
    print(f'Selected network: {label} ({device})')
    return uuid, device, addresses


def choose_peer(uuid, device, addresses):
    print('1. My phone provides the hotspot')
    print('2. Both devices share a network')
    while True:
        mode = input('How are you connected? [1/2] ').strip()
        if mode in ('1', '2'):
            break
        print('Enter 1 or 2.')
    if mode == '1':
        gateway = app.nm('--get-values', 'IP4.GATEWAY', 'device', 'show', device)
        profile = NetworkProfile(device, uuid, 'gateway')
        if not profile.resolve(addresses, gateway):
            raise RuntimeError('No private phone gateway found. Check the hotspot or choose shared network.')
        print(f'Using the phone gateway at {gateway}.')
        return profile

    print('Find the phone’s IPv4 address in its Wi-Fi details. Reserve this address on your router.')
    while True:
        value = input('Phone IPv4 address: ').strip()
        try:
            host_address(value)
        except ValueError:
            print('Enter one IPv4 address.')
            continue
        profile = NetworkProfile(device, uuid, value)
        if profile.resolve(addresses, None):
            return profile
        print('Enter the address of another device on this subnet.')


def configure():
    print('GSConnect Network Helper')
    uuid, device, addresses = choose_connection()
    profile = choose_peer(uuid, device, addresses)
    if (app.SYSTEMD / app.SERVICE).exists():
        app.check_service_owner()
        print('This will replace the current network configuration.')
    peer = 'the phone hotspot gateway' if profile.peer == 'gateway' else profile.peer
    print(f'Allow {peer} on this network and start the helper at boot.')
    print(f'Other networks on {device} will block TCP 1716–1764 and UDP 1716.')
    if input('Apply this configuration? [y/N] ').strip().lower() not in ('y', 'yes'):
        print('Cancelled.')
        return
    admin('install', '--interface', device, '--profile', profile.profile_uuid, '--peer', profile.peer)
    print('Pair the devices in KDE Connect and try Remote Input.')


class CommandParser(argparse.ArgumentParser):
    def error(self, message):
        if self.json_errors:
            raise ValueError(message)
        super().error(message)

    json_errors = False


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    parser = CommandParser(
        allow_abbrev=False, prog='gsconnect-helper', description='Configure GSConnect network access.'
    )
    parser.add_argument('--json', action='store_true', help='print one JSON report without prompts')
    actions = parser.add_subparsers(dest='action', required=True)
    setup = actions.add_parser('configure', help='install or change the trusted network and phone')
    setup.add_argument('--interface', help='network interface for unattended setup')
    setup.add_argument('--profile', help='NetworkManager UUID for unattended setup')
    setup.add_argument('--peer', help='phone IPv4 address or gateway for a phone hotspot')
    actions.add_parser('doctor', help='check dependencies, network and firewall without changing them')
    actions.add_parser('status', help='show service and firewall state')
    actions.add_parser('pause', help='close access until resumed or rebooted')
    actions.add_parser('resume', help='start the configured service')
    actions.add_parser('logs', help='show recent service messages')
    removal = actions.add_parser('remove', help='remove the service, settings and firewall rules')
    removal.add_argument('--yes', action='store_true', help='confirm unattended removal')
    for name, command in actions.choices.items():
        command.json_errors = '--json' in argv
        if name in ('configure', 'pause', 'resume', 'remove'):
            command.add_argument('--dry-run', action='store_true', help='preview without making changes')
        if name == 'logs':
            continue
        command.add_argument('--non-interactive', action='store_true', help='never prompt or invoke sudo')
        command.allow_abbrev = False
        command.add_argument(
            '--json',
            action='store_true',
            default=argparse.SUPPRESS,
            help='print one JSON report without prompts',
        )
    parser.json_errors = '--json' in argv
    try:
        args = parser.parse_args(argv)
    except ValueError:
        return automation.emit(automation.result('INVALID_ARGUMENTS', automation.USAGE), True)
    explicit = any(getattr(args, field, None) is not None for field in ('interface', 'profile', 'peer'))
    unattended = args.json or getattr(args, 'non_interactive', False) or getattr(args, 'yes', False)
    unattended = unattended or args.action == 'doctor' or getattr(args, 'dry_run', False)
    if explicit and not unattended:
        parser.error('Use --non-interactive with explicit network settings.')
    if unattended:
        return automation.execute(args)
    action = args.action
    if action == 'configure':
        configure()
    elif action == 'logs':
        subprocess.run(['/usr/bin/journalctl', '--no-pager', '-u', app.SERVICE, '-b', '-n', '50'], check=True)
    else:
        if action == 'remove':
            reply = input('Remove the service and its firewall rules? [y/N] ')
            if reply.strip().lower() not in ('y', 'yes'):
                print('Cancelled.')
                return
        admin(action)


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (EOFError, KeyboardInterrupt):
        sys.exit('Cancelled.')
    except subprocess.CalledProcessError as error:
        sys.exit(error.returncode)
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
        sys.exit(f'GSConnect setup failed: {error}')
