# Owned by gsconnect-phone-hotspot-v2
# SPDX-License-Identifier: GPL-3.0-only
"""User-facing prompts. Only the final, validated operation needs root access."""

import argparse
import os
import subprocess
import sys
from pathlib import Path

import hotspot_access as app
from hotspot_config import NetworkProfile, host_address


def admin(*args):
    command = ['/usr/bin/python3', '-EsB', str(Path(app.__file__).resolve()), *args]
    if os.geteuid():
        command.insert(0, '/usr/bin/sudo')
    subprocess.run(command, check=True)


def choose_connection():
    output = app.nm('--terse', '--fields', 'UUID,DEVICE,TYPE', 'connection', 'show', '--active')
    connections = []
    for line in output.splitlines():
        uuid, device, kind = line.split(':', 2)
        if kind in ('802-11-wireless', 'wifi', '802-3-ethernet', 'ethernet') and device:
            connections.append((uuid, device))
    if len(connections) != 1:
        raise RuntimeError('Connect to one Wi-Fi or Ethernet network and retry.')
    return connections[0]


def choose_peer(uuid, device):
    addresses = app.nm('--get-values', 'IP4.ADDRESS', 'device', 'show', device).splitlines()
    if not addresses:
        raise RuntimeError('This connection needs an IPv4 address. Reconnect and try again.')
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
    uuid, device = choose_connection()
    print(f'Network adapter: {device}')
    profile = choose_peer(uuid, device)
    print(f'Allow {profile.peer} on this network and start the helper at boot.')
    print(f'Other networks on {device} will block TCP 1716–1764 and UDP 1716.')
    if input('Apply this configuration? [y/N] ').strip().lower() not in ('y', 'yes'):
        print('Cancelled.')
        return
    admin('install', '--interface', device, '--profile', profile.profile_uuid, '--peer', profile.peer)
    print('Pair the devices in KDE Connect and try Remote Input.')


def main():
    parser = argparse.ArgumentParser(
        prog='gsconnect-helper', description='Configure GSConnect network access.'
    )
    parser.add_argument('action', choices=['configure'])
    parser.parse_args()
    configure()


if __name__ == '__main__':
    try:
        main()
    except (EOFError, KeyboardInterrupt):
        sys.exit('Cancelled.')
    except subprocess.CalledProcessError as error:
        sys.exit(error.returncode)
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
        sys.exit(f'GSConnect setup failed: {error}')
