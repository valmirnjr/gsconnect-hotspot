#!/usr/bin/python3
# Owned by gsconnect-phone-hotspot-v2
# SPDX-License-Identifier: GPL-3.0-only
"""Event-driven GSConnect network access with runtime-only firewall rules.

Install: sudo /usr/bin/python3 hotspot_access.py install --interface DEVICE --profile UUID --peer ADDRESS
Remove:  sudo /usr/local/sbin/gsconnect-hotspot remove
"""

import argparse
import fcntl
import gettext
import os
import re
import socket
import stat
import struct
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

import hotspot_config
import hotspot_firewall as runtime

gettext.install('ufw')
ufw = None  # Installation-only dependency; crash cleanup does not need UFW/GI.

SETTINGS = 'hotspot.conf'
MODULES = (
    'hotspot_access.py',
    'hotspot_firewall.py',
    'hotspot_events.py',
    'hotspot_config.py',
    'helper_cli.py',
    'helper_automation.py',
)
PACKAGE_LIB = Path('/usr/lib/gsconnect-helper')
PACKAGED = Path(__file__).resolve().parent == PACKAGE_LIB
PACKAGE_SETTINGS = Path('/etc/gsconnect-helper.conf')
LIB = PACKAGE_LIB if PACKAGED else Path('/usr/local/lib/gsconnect-hotspot')
HELPER = LIB / 'gsconnect-hotspot' if PACKAGED else Path('/usr/local/sbin/gsconnect-hotspot')
MANAGER = Path('/usr/bin/gsconnect-helper' if PACKAGED else '/usr/local/bin/gsconnect-helper')
RUNTIME_DIR = Path('/run/gsconnect-hotspot')
DISPATCHER = Path('/etc/NetworkManager/dispatcher.d/90-gsconnect-hotspot')
OLD_UNIT = Path('/etc/systemd/system/gsconnect-hotspot-cleanup.service')
SYSTEMD = Path('/etc/systemd/system')
REFRESH = 'gsconnect-hotspot-refresh.service'
CLOSE = 'gsconnect-hotspot-close.service'
TIMER = 'gsconnect-hotspot.timer'
SERVICE = 'gsconnect-hotspot.service'
MARKER = '# Owned by ' + runtime.OWNER
CLEANUP_LOCK_WAIT_SECONDS = 5


class SetupError(RuntimeError):
    """Keep automation codes separate from human-readable system details."""

    def __init__(self, code, message):
        self.code = code
        super().__init__(message)


def run(arguments, payload=None):
    if arguments[0] == '/usr/bin/systemctl':
        # Cover startup and BOTH main-process and post-exit shutdown phases.
        return runtime.execute(arguments, payload, timeout=90)
    return runtime.execute(arguments, payload)


def nm(*arguments):
    return run(['/usr/bin/nmcli', '--wait', '1', *arguments])


@contextmanager
def ufw_lock():
    # Serialize the preflight inventory with UFW updates.
    with open('/run/ufw.lock', 'a') as lock:
        deadline = time.monotonic() + 2
        while True:
            try:
                fcntl.lockf(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise RuntimeError('UFW is busy; try installation again shortly')
                time.sleep(0.05)
        try:
            yield
        finally:
            fcntl.lockf(lock, fcntl.LOCK_UN)


def inventory():
    load_ufw()
    with ufw_lock():
        return ufw.frontend.UFWFrontend(False).backend.get_rules()


def load_ufw():
    global ufw
    if ufw is None:
        import ufw.frontend
    return ufw


@contextmanager
def mutation_lock(wait_seconds=0):
    RUNTIME_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (RUNTIME_DIR / 'lock').open('a') as lock:
        deadline = time.monotonic() + wait_seconds
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise RuntimeError('Another firewall update is running; retry shortly')
                time.sleep(min(0.05, remaining))
        yield


def cleanup_lock():
    # Retry only during shutdown/explicit closure, never as background polling.
    return mutation_lock(wait_seconds=CLEANUP_LOCK_WAIT_SECONDS)


def overlaps_feature(entry, interface):
    if (
        entry.forward
        or entry.direction != 'in'
        or entry.action not in ('allow', 'limit')
        or entry.interface_in not in ('', interface)
    ):
        return False
    if entry.protocol not in ('tcp', 'udp', 'any'):
        return False
    low, high = (1716, 1716) if entry.protocol == 'udp' else (1716, 1764)
    if entry.dport == 'any':
        return True
    try:
        for part in entry.dport.split(','):
            ends = list(map(int, part.split(':')))
            if ends[0] <= high and ends[-1] >= low:
                return True
        return False
    except ValueError:
        return True


def audit_existing_policy(interface):
    for entry in inventory():
        if overlaps_feature(entry, interface):
            raise SetupError(
                'POLICY_CONFLICT',
                'An unrelated rule already allows GSConnect ports on the selected interface. '
                'It was preserved; inspect sudo ufw status numbered before installation.',
            )


def write_root_file(path, content, mode):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
        temporary = Path(output.name)
        output.write(content)
        output.flush()
        os.fchmod(output.fileno(), mode)
        os.fchown(output.fileno(), 0, 0)
        os.fsync(output.fileno())
    temporary.replace(path)
    descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def check_secure_directory(path):
    info = path.stat()
    if info.st_uid != 0 or info.st_mode & 0o022 or not stat.S_ISDIR(info.st_mode):
        raise RuntimeError(
            f'Unsafe installation directory (must be root-owned and not group/world-writable): {path}'
        )


def settings_path():
    return PACKAGE_SETTINGS if PACKAGED else LIB / SETTINGS


def managed_files():
    # dpkg owns its executables. Only a source install copies or removes code.
    if PACKAGED:
        return [settings_path()]
    return [settings_path(), HELPER, MANAGER, *(LIB / name for name in MODULES)]


def check_service_owner():
    unit = SYSTEMD / SERVICE
    owned_file(unit)
    # Older, incompatible controllers share the marker and launcher path.
    # Only the exact managed unit identifies this service, even for emergency pause.
    if unit.exists() and unit.read_text() != service_text():
        raise SetupError(
            'OTHER_INSTALLATION',
            'A different installation owns this service. Remove it using its original installer first.',
        )


def check_installation(*, removing=False):
    check_service_owner()
    for path in managed_files():
        owned_file(path)
    unit = SYSTEMD / SERVICE
    existing = unit.exists() or any(path.exists() for path in managed_files())
    if not settings_path().exists() and (existing or removing):
        # Package removal must still clean up its exact unit after settings loss.
        if not (removing and PACKAGED and unit.exists()):
            raise SetupError(
                'SERVICE_WITHOUT_SETTINGS',
                'Cannot identify this installation without its settings. Inspect it before making changes.',
            )


def check_install_directories():
    for path in (LIB.parent, HELPER.parent, MANAGER.parent, SYSTEMD, DISPATCHER.parent):
        # Validate ancestors too, so an untrusted user cannot replace a parent.
        for ancestor in (path, *path.parents):
            check_secure_directory(ancestor)
    if LIB.exists() or LIB.is_symlink():
        if LIB.is_symlink():
            raise RuntimeError('The private helper library must not be a symlink')
        check_secure_directory(LIB)


def create_library_directory():
    if not LIB.exists():
        LIB.mkdir(mode=0o755)
        LIB.chmod(0o755)
    check_secure_directory(LIB)


def old_hook_paths():
    return [
        DISPATCHER,
        DISPATCHER.parent / 'pre-up.d' / DISPATCHER.name,
        DISPATCHER.parent / 'pre-down.d' / DISPATCHER.name,
    ]


def owned_file(path):
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise RuntimeError(f'Refusing to replace an unrelated file: {path}')
    if not path.exists():
        return
    text = path.read_text()
    old_hook = f'#!/bin/sh\nexec {HELPER} dispatcher "$1" "$2"\n'
    old_unit = 'Description=Clear stale GSConnect hotspot firewall rules before networking'
    if path in old_hook_paths() and text == old_hook:
        return
    if path == OLD_UNIT and old_unit in text.splitlines():
        return
    if MARKER not in text.splitlines()[:3]:
        raise RuntimeError(f'Refusing to replace an unrelated file: {path}')


def detach_old_startup_dependency():
    if OLD_UNIT.exists():
        owned_file(OLD_UNIT)
        # Do NOT stop the required service: that could stop NetworkManager.
        run(['/usr/bin/systemctl', 'disable', OLD_UNIT.name])
        OLD_UNIT.unlink()
    for path in old_hook_paths():
        if path.exists():
            owned_file(path)
            path.unlink()
    run(['/usr/bin/systemctl', 'daemon-reload'])


def service_text():
    return f"""{MARKER}
[Unit]
Description=Manage GSConnect access on a trusted network
After=NetworkManager.service ufw.service
StartLimitIntervalSec=60s
StartLimitBurst=3

[Service]
Type=notify
ExecStart={HELPER} watch
ExecStopPost={HELPER} close
Restart=on-failure
RestartSec=3s
TimeoutStartSec=15s
# Allow 5s of lock contention plus the bounded firewall cleanup commands.
TimeoutStopSec=30s
KillMode=control-group
RuntimeDirectory=gsconnect-hotspot
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
NoNewPrivileges=yes
ProtectSystem=full
ProtectHome=yes
PrivateTmp=yes
CapabilityBoundingSet=CAP_NET_ADMIN
RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6

[Install]
WantedBy=multi-user.target
"""


def stop_feature_units():
    # Stop before taking the mutation lock: ExecStopPost also needs that lock.
    if (SYSTEMD / SERVICE).exists():
        run(['/usr/bin/systemctl', 'disable', '--now', SERVICE])
    if (SYSTEMD / TIMER).exists():
        run(['/usr/bin/systemctl', 'disable', '--now', TIMER])
    for name in (REFRESH, CLOSE):
        if (SYSTEMD / name).exists():
            run(['/usr/bin/systemctl', 'stop', name])
    for name in (TIMER, REFRESH, CLOSE):
        (SYSTEMD / name).unlink(missing_ok=True)


def check_network(profile):
    active = nm('--terse', '--fields', 'UUID,DEVICE', 'connection', 'show', '--active')
    if f'{profile.profile_uuid}:{profile.interface}' not in active.splitlines():
        raise SetupError(
            'PROFILE_INACTIVE',
            'Connect to the selected NetworkManager profile on the specified interface first',
        )
    addresses = nm('--get-values', 'IP4.ADDRESS', 'device', 'show', profile.interface).splitlines()
    gateway = None
    if profile.peer == 'gateway':
        gateway = nm('--get-values', 'IP4.GATEWAY', 'device', 'show', profile.interface)
    state = profile.resolve(addresses, gateway)
    if not state:
        raise SetupError(
            'PEER_OFF_LINK', 'Select a different host on the same IPv4 subnet or a private phone gateway'
        )
    return state


def preflight(profile):
    import hotspot_events

    hotspot_events.load_gi()  # Verify the listener dependency before changing files.
    if not run(['/usr/sbin/ufw', 'status']).startswith('Status: active'):
        raise SetupError(
            'UFW_INACTIVE',
            'UFW is inactive. Review your firewall policy with sudo ufw status verbose before enabling it. '
            'Setup left UFW unchanged.',
        )
    check_network(profile)
    check_install_directories()
    check_installation()
    for path in [
        OLD_UNIT,
        *old_hook_paths(),
        *(SYSTEMD / name for name in (REFRESH, CLOSE, TIMER, SERVICE)),
    ]:
        owned_file(path)
    audit_existing_policy(profile.interface)
    print('Checking guarded access and closure in an isolated network namespace...', flush=True)
    parent_namespace = os.readlink('/proc/self/ns/net')
    # Only the isolated child may run the destructive kernel preflight.
    import subprocess

    subprocess.run(
        [
            '/usr/bin/unshare',
            '--net',
            '/usr/bin/python3',
            '-EsB',
            str(Path(__file__).resolve()),
            'kernel-check',
            parent_namespace,
            profile.interface,
        ],
        check=True,
        timeout=25,
        env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'},
        capture_output=True,
    )


def launcher_text(script):
    return f'#!/bin/sh\n{MARKER}\nexec /usr/bin/python3 -EsB {LIB}/{script} "$@"\n'


def configuration_current(profile):
    """Compare managed content as well as settings so source upgrades still apply."""
    try:
        settings = settings_path()
        if (
            settings.read_text() != f'{MARKER}\n{profile.serialize()}'
            or stat.S_IMODE(settings.stat().st_mode) != 0o600
        ):
            return False
        if (SYSTEMD / SERVICE).read_text() != service_text():
            return False
        if not PACKAGED:
            for name in MODULES:
                if (LIB / name).read_bytes() != Path(__file__).with_name(name).read_bytes():
                    return False
            for path, script in ((HELPER, 'hotspot_access.py'), (MANAGER, 'helper_cli.py')):
                if path.read_text() != launcher_text(script) or not os.access(path, os.X_OK):
                    return False
    except FileNotFoundError:
        return False
    enabled = run(['/usr/bin/systemctl', 'show', '--property=UnitFileState', '--value', SERVICE])
    return enabled == 'enabled' and service_state() == 'active' and access_state() == 'allowed'


def install(profile):
    preflight(profile)
    if configuration_current(profile):
        print('Already configured. Service active.')
        return False
    print('Kernel preflight passed. Configuring hotspot access.', flush=True)
    if not PACKAGED:
        create_library_directory()
    # The old required service is detached without stopping/restarting networking.
    detach_old_startup_dependency()
    stop_feature_units()
    with mutation_lock():
        firewall = runtime.Firewall(interface=profile.interface)
        firewall.ensure_guard(replace=True)
        firewall.close()
        if not PACKAGED:
            for name in MODULES:
                write_root_file(LIB / name, Path(__file__).with_name(name).read_bytes(), 0o644)
            for path, script in ((HELPER, 'hotspot_access.py'), (MANAGER, 'helper_cli.py')):
                write_root_file(path, launcher_text(script).encode(), 0o755)
        settings = f'{MARKER}\n{profile.serialize()}'
        write_root_file(settings_path(), settings.encode(), 0o600)
        write_root_file(SYSTEMD / SERVICE, service_text().encode(), 0o644)
        run(['/usr/bin/systemctl', 'daemon-reload'])
    start_and_verify()
    print('Service active. The firewall allows the configured phone address.')
    return True


def stop_and_close(*, disable=False):
    # Wait for systemd's stop job before taking the lock used by ExecStopPost.
    operation = ['disable', '--now'] if disable else ['stop']
    try:
        run(['/usr/bin/systemctl', *operation, SERVICE])
    finally:
        # An already inactive service may have skipped its cleanup hook.
        with cleanup_lock():
            firewall = runtime.Firewall()
            firewall.close()
            firewall.verify_closed()


def start_and_verify():
    try:
        run(['/usr/bin/systemctl', 'enable', '--now', SERVICE])
        verify_install()
    except (Exception, KeyboardInterrupt):
        # Do not leave a newly configured, unverified exception active at boot.
        stop_and_close(disable=True)
        raise


def service_state():
    return run(['/usr/bin/systemctl', 'show', '--property=ActiveState', '--value', SERVICE])


def access_state():
    firewall = runtime.Firewall()
    sets = firewall.guard()
    _, rules, jumps = firewall.snapshot()
    if not sets:
        return 'unverified'
    if not any(item.get('elem') for item in sets.values()) and not jumps:
        if not rules or rules == runtime.bridge_rules(None, None):
            return 'closed'
        return 'unverified'
    try:
        profile = hotspot_config.NetworkProfile.read(settings_path())
        state = check_network(profile)
    except SetupError:
        return 'unexpected'
    if runtime.authorization_matches(state, sets, rules, jumps):
        return 'allowed'
    return 'unexpected'


def verify_install():
    if service_state() != 'active' or access_state() != 'allowed':
        raise SetupError(
            'VERIFICATION_FAILED',
            'Files installed, but phone access could not be verified. Check the network and '
            'run gsconnect-helper logs.',
        )


def remove():
    # Check all destinations before stopping a service or removing any file.
    check_install_directories()
    check_installation(removing=True)
    for name in (TIMER, REFRESH, CLOSE, SERVICE):
        owned_file(SYSTEMD / name)
    detach_old_startup_dependency()
    stop_feature_units()
    with mutation_lock():
        runtime.Firewall().remove()
        (SYSTEMD / SERVICE).unlink(missing_ok=True)
        run(['/usr/bin/systemctl', 'daemon-reload'])
        for path in managed_files():
            path.unlink(missing_ok=True)
    print('Removed GSConnect network access. Existing UFW rules remain in place.')


def status():
    if not settings_path().exists():
        print('No configuration found. Run gsconnect-helper configure.')
        return
    profile = hotspot_config.NetworkProfile.read(settings_path())
    service = service_state()
    access = access_state()
    print('Service:', service)
    print('Firewall access:', access)
    print('Network adapter:', profile.interface)
    print('Phone address:', 'automatic (hotspot gateway)' if profile.peer == 'gateway' else profile.peer)
    if (
        access in ('unverified', 'unexpected')
        or service == 'failed'
        or (service != 'active' and access == 'allowed')
    ):
        print('Check gsconnect-helper logs. Access has no automatic timeout.')
    elif service == 'inactive':
        print('Run gsconnect-helper resume to start the service.')
    elif access == 'closed':
        print('Connect to the configured network or run gsconnect-helper configure to change it.')


def checksum(data):
    if len(data) % 2:
        data += b'\0'
    total = sum(struct.unpack('!' + 'H' * (len(data) // 2), data))
    total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def kernel_check(parent_namespace, interface):
    actual_parent = os.readlink(f'/proc/{os.getppid()}/ns/net')
    if (
        not re.fullmatch(r'net:\[\d+\]', parent_namespace)
        or parent_namespace != actual_parent
        or os.readlink('/proc/self/ns/net') == actual_parent
    ):
        raise RuntimeError('Kernel checks require a fresh isolated network namespace')
    # Never call UFW or systemctl here: network namespaces do not isolate host files.
    run(['/usr/sbin/ip', 'link', 'add', interface, 'type', 'veth', 'peer', 'name', 'gsc-test-peer'])
    run(['/usr/sbin/ip', 'link', 'set', interface, 'address', '02:00:00:00:00:01'])
    run(['/usr/sbin/ip', 'address', 'add', '10.55.0.80/24', 'dev', interface])
    for device in (interface, 'gsc-test-peer'):
        run(['/usr/sbin/ip', 'link', 'set', device, 'up'])
    run([runtime.IPTABLES, '-N', 'ufw-user-input'])
    run(
        [
            runtime.IPTABLES,
            '-A',
            'INPUT',
            '-m',
            'conntrack',
            '--ctstate',
            'ESTABLISHED,RELATED',
            '-j',
            'ACCEPT',
        ]
    )
    run([runtime.IPTABLES, '-A', 'INPUT', '-j', 'ufw-user-input'])
    run([runtime.IPTABLES, '-P', 'INPUT', 'DROP'])
    firewall = runtime.Firewall(interface=interface)
    state = {'interface': interface, 'phone': '10.55.0.1', 'laptop': '10.55.0.80'}
    firewall.ensure_guard()
    firewall.set_bridge(state)
    payload = b'GSConnect isolated firewall check'
    udp = struct.pack('!HHHH', 40000, 1716, 8 + len(payload), 0) + payload
    header = struct.pack(
        '!BBHHHBBH4s4s',
        0x45,
        0,
        20 + len(udp),
        1,
        0,
        64,
        17,
        0,
        socket.inet_aton(state['phone']),
        socket.inet_aton(state['laptop']),
    )
    header = header[:10] + struct.pack('!H', checksum(header)) + header[12:]
    ethernet = bytes.fromhex('0200000000010200000000020800')
    with (
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver,
        socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800)) as sender,
    ):
        receiver.bind((state['laptop'], 1716))
        receiver.settimeout(0.25)
        sender.bind(('gsc-test-peer', 0))

        def probe(expected):
            sender.send(ethernet + header + udp)
            try:
                data, _ = receiver.recvfrom(4096)
                received = data == payload
            except TimeoutError:
                received = False
            if received != expected:
                raise RuntimeError(
                    'Isolated packet check failed: ' + ('expected access' if expected else 'expected drop')
                )

        probe(False)
        firewall.publish(state)
        _, rules, jumps = firewall.snapshot()
        if not runtime.authorization_matches(state, firewall.guard(), rules, jumps):
            raise RuntimeError('Isolated firewall authorization did not match the expected peer and rules')
        probe(True)
        # A reply makes the UDP flow established, emulating UFW's early accept.
        receiver.sendto(b'reply', (state['phone'], 40000))
        probe(True)
        firewall.publish(None)
        probe(False)
        firewall.publish(state)
        probe(True)
        firewall.close()
        probe(False)
    firewall.remove()
    print('Kernel preflight: guarded packets, native syntax, event closure and cleanup passed.', flush=True)


def parse_args(argv):
    parser = argparse.ArgumentParser(description='Manage GSConnect access on a selected network.')
    commands = parser.add_subparsers(dest='action', metavar='COMMAND')
    network = argparse.ArgumentParser(add_help=False)
    network.add_argument('--interface', required=True, help='network device from nmcli device status')
    network.add_argument('--profile', required=True, help='saved NetworkManager connection UUID')
    network.add_argument(
        '--peer',
        required=True,
        metavar='IP|gateway',
        help='phone IPv4 address, or "gateway" when the phone provides the hotspot',
    )
    commands.add_parser('check', parents=[network], help='check compatibility without installing')
    commands.add_parser('install', parents=[network], help='configure and enable the systemd service')
    commands.add_parser('status', help='show configured network and firewall state (default)')
    commands.add_parser('close', aliases=['clear'], help='close access until the next network event')
    commands.add_parser('remove', help='remove the service, helper and managed firewall rules')
    commands.add_parser('pause', help='stop the service until resumed or rebooted')
    commands.add_parser('resume', help='start the configured service')
    commands.add_parser('watch')
    commands.add_parser('package-upgrade')
    check = commands.add_parser('kernel-check')
    check.add_argument('parent_namespace')
    check.add_argument('interface', type=hotspot_config.validate_interface)
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    action = args.action or 'status'
    if action in ('check', 'install'):
        profile = hotspot_config.NetworkProfile(args.interface, args.profile, args.peer)
    if os.geteuid() != 0:
        raise RuntimeError('Run with sudo; root is required for firewall access')
    if action == 'check':
        preflight(profile)
        print('Checks passed. No service installed or host firewall rules changed.')
        return
    if action == 'package-upgrade':
        if not PACKAGED:
            raise RuntimeError('This operation belongs to the Debian package.')
        if not settings_path().exists():
            return
    if action == 'kernel-check':
        kernel_check(args.parent_namespace, args.interface)
        return
    if action == 'status':
        # A read-only, best-effort snapshot must never exclude crash cleanup.
        status()
        return
    if action in ('close', 'clear'):
        with cleanup_lock():
            runtime.Firewall().close()
        return
    RUNTIME_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock_name = 'watch.lock' if action == 'watch' else 'admin.lock'
    with (RUNTIME_DIR / lock_name).open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SetupError('BUSY', f'Hotspot update is busy; retry {action} shortly')
        if action == 'install':
            return install(profile)
        elif action == 'package-upgrade':
            # dpkg may have replaced code underneath an active listener.
            check_service_owner()
            if (SYSTEMD / SERVICE).exists() and service_state() == 'active':
                run(['/usr/bin/systemctl', 'try-restart', SERVICE])
        elif action == 'watch':
            if not os.environ.get('NOTIFY_SOCKET') or not os.environ.get('INVOCATION_ID'):
                raise RuntimeError(
                    f'Start the listener with sudo systemctl start {SERVICE}; '
                    'direct execution has no systemd crash cleanup'
                )
            import hotspot_events

            settings = hotspot_config.NetworkProfile.read(settings_path())
            hotspot_events.watch(settings, mutation_lock, cleanup_transaction=cleanup_lock)
        elif action in ('pause', 'resume'):
            unit = SYSTEMD / SERVICE
            check_service_owner()
            if not unit.exists():
                raise RuntimeError('Run gsconnect-helper configure first.')
            if action == 'pause':
                stop_and_close()
            else:
                run(['/usr/bin/systemctl', 'start', SERVICE])
            print('Service paused until resumed or rebooted.' if action == 'pause' else 'Service started.')
        elif action == 'remove':
            remove()
        else:
            raise RuntimeError('Use install, close, status, or remove; systemd manages watch')


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        sys.exit(f'GSConnect network setup: {error}')
