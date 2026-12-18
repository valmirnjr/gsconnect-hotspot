# Owned by gsconnect-phone-hotspot-v2
# SPDX-License-Identifier: GPL-3.0-only
"""Runtime-only GSConnect firewall bridge for an event-driven monitor.

No UFW configuration file is modified here. All objects disappear on reboot.
Authorization is nonexpiring; service-exit cleanup is responsible for closure.
"""

import json
import shlex
import subprocess

from hotspot_config import host_address, validate_interface

OWNER = 'gsconnect-phone-hotspot-v2'
TABLE = 'gsconnect_phone_hotspot_v2'
CHAIN = 'GSC_PHONE_HOTSPOT_V2'
LEGACY_LEASE_SECONDS = 15
TCP_PORTS = '1716:1764'
UDP_PORT = '1716'
NFT = '/usr/sbin/nft'
IPTABLES = '/usr/sbin/iptables'
SAVE = '/usr/sbin/iptables-save'
RESTORE = '/usr/sbin/iptables-restore'


def execute(arguments, payload=None, timeout=2):
    result = subprocess.run(
        arguments,
        input=payload,
        text=True,
        capture_output=True,
        timeout=timeout,
        env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'},
    )
    if result.returncode:
        raise RuntimeError(f'{arguments[0]} failed: {result.stderr.strip() or result.stdout.strip()}')
    return result.stdout.strip()


def validate(state, interface):
    if set(state) != {'interface', 'phone', 'laptop'} or state['interface'] != validate_interface(interface):
        raise ValueError('Unexpected network interface or address fields')
    for key in ('phone', 'laptop'):
        host_address(state[key])
    if state['phone'] == state['laptop']:
        raise ValueError('Phone and laptop addresses must differ')
    return state


def guard_text(device):
    validate_interface(device)
    sets = """
 set peers { type ifname . ipv4_addr . ipv4_addr; size 1; }
 set phones { type ifname . ipv4_addr; size 1; }
 set locals { type ifname . ipv4_addr; size 1; }
"""
    chains = []
    for direction, interface, remote, local in (
        ('input', 'iifname', 'saddr', 'daddr'),
        ('output', 'oifname', 'daddr', 'saddr'),
    ):
        condition = f'{interface} "{device}"'
        peer = f'{interface} . ip {remote} . ip {local} @peers'
        udp = f'{interface} . ip saddr @phones' if direction == 'input' else f'{interface} . ip saddr @locals'
        clauses = [f'{condition} tcp {port} 1716-1764 {peer} accept' for port in ('dport', 'sport')]
        clauses += [f'{condition} udp dport 1716 {udp} accept']
        clauses += [f'{condition} tcp {port} 1716-1764 drop' for port in ('dport', 'sport')]
        clauses += [f'{condition} udp dport 1716 drop']
        rules = '\n'.join(f'  {clause} comment "{OWNER}"' for clause in clauses)
        chains.append(
            f' chain {direction} {{\n  type filter hook {direction} priority -10; policy accept;\n{rules}\n }}'
        )
    return f'table inet {TABLE} {{\n comment "{OWNER}"\n{sets}\n' + '\n'.join(chains) + '\n}\n'


def lease_text(state, device):
    lines = [f'flush set inet {TABLE} {name}' for name in ('peers', 'phones', 'locals')]
    if state is not None:
        validate(state, device)
        interface = json.dumps(state['interface'])
        for name, values in (
            ('peers', f'{interface} . {state["phone"]} . {state["laptop"]}'),
            ('phones', f'{interface} . {state["phone"]}'),
            ('locals', f'{interface} . {state["laptop"]}'),
        ):
            lines.append(f'add element inet {TABLE} {name} {{ {values} }}')
    # nft applies the flush and additions as a single kernel transaction.
    return '\n'.join(lines) + '\n'


def bridge_rules(state, device):
    rules = []
    if state is not None:
        validate(state, device)
        for protocol, port in (('tcp', TCP_PORTS), ('udp', UDP_PORT)):
            rule = ['-A', CHAIN, '-s', state['phone'] + '/32']
            if protocol == 'tcp':
                rule += ['-d', state['laptop'] + '/32']
            rule += [
                '-i',
                state['interface'],
                '-p',
                protocol,
                '-m',
                protocol,
                '--dport',
                port,
                '-m',
                'comment',
                '--comment',
                OWNER,
                '-j',
                'ACCEPT',
            ]
            rules.append(rule)
    rules.append(['-A', CHAIN, '-m', 'comment', '--comment', OWNER, '-j', 'RETURN'])
    return rules


def jump_rule():
    return ['-A', 'ufw-user-input', '-m', 'comment', '--comment', OWNER, '-j', CHAIN]


def parse_filter(text):
    chains, rules = set(), []
    for line in text.splitlines():
        if line.startswith(':'):
            chains.add(line.split()[0][1:])
        elif line.startswith('-A '):
            rules.append(shlex.split(line))
    if 'INPUT' not in chains:
        raise RuntimeError('Could not read the IPv4 filter table')
    owned = [rule for rule in rules if rule[1] == CHAIN]
    references = [
        rule
        for rule in rules
        if any(
            flag in ('-j', '-g', '--jump', '--goto') and target == CHAIN
            for flag, target in zip(rule, rule[1:])
        )
    ]
    if CHAIN in chains:
        marker = bridge_rules(None, None)[0]
        if not owned or owned[-1] != marker:
            raise RuntimeError('Refusing to replace a chain without our ownership marker')
        for rule in owned:
            if '--comment' not in rule or rule[rule.index('--comment') + 1] != OWNER:
                raise RuntimeError('Refusing to replace a chain containing foreign rules')
    if any(rule != jump_rule() for rule in references):
        raise RuntimeError('A foreign rule references the reserved hotspot chain')
    return chains, owned, references


def authorization_matches(state, sets, rules, jumps):
    device, phone, laptop = state['interface'], state['phone'], state['laptop']
    expected = {
        'peers': [device, phone, laptop],
        'phones': [device, phone],
        'locals': [device, laptop],
    }
    if jumps != [jump_rule()] or rules != bridge_rules(state, device):
        return False
    if not sets or sets.keys() != expected.keys():
        return False
    for name, values in expected.items():
        definition = sets[name]
        elements = definition.get('elem', [])
        if definition.get('flags') or not isinstance(elements, list) or len(elements) != 1:
            return False
        value = elements[0]
        if isinstance(value, dict) and isinstance(value.get('elem'), dict):
            value = value['elem'].get('val')
        if value != {'concat': values}:
            return False
    return True


class Firewall:
    def __init__(self, runner=execute, *, interface=None):
        # Status and cleanup work even if the installed settings file is missing.
        self.interface = interface
        self.run = runner

    def nft(self, text):
        self.run([NFT, '-f', '-'], text)

    def guard(self):
        listing = json.loads(self.run([NFT, '-j', 'list', 'tables']))
        if not isinstance(listing.get('nftables'), list):
            raise RuntimeError('Unrecognized nftables inventory')
        present = any(
            entry.get('table', {}).get('family') == 'inet' and entry.get('table', {}).get('name') == TABLE
            for entry in listing['nftables']
        )
        if not present:
            return None
        contents = json.loads(self.run([NFT, '-j', 'list', 'table', 'inet', TABLE]))['nftables']
        headers = [entry['table'] for entry in contents if 'table' in entry]
        if len(headers) != 1 or headers[0].get('comment') != OWNER:
            raise RuntimeError('The reserved nftables table belongs to another owner')
        sets = {entry['set']['name']: entry['set'] for entry in contents if 'set' in entry}
        if set(sets) != {'peers', 'phones', 'locals'}:
            raise RuntimeError('Unexpected hotspot lease sets')
        modes = set()
        for name, definition in sets.items():
            expected = ['ifname', 'ipv4_addr', 'ipv4_addr'] if name == 'peers' else ['ifname', 'ipv4_addr']
            actual = definition.get('type')
            if isinstance(actual, str):
                actual = [part.strip() for part in actual.split('.')]
            flags = definition.get('flags', [])
            timed = flags == ['timeout'] and definition.get('timeout') == LEGACY_LEASE_SECONDS * 1000
            plain = not flags and not definition.get('timeout', 0)
            if actual != expected or not (timed or plain) or definition.get('size') != 1:
                raise RuntimeError('Unexpected hotspot authorization set or key type')
            modes.add('legacy' if timed else 'events')
        if len(modes) != 1:
            raise RuntimeError('Inconsistent hotspot authorization set modes')
        chains = {entry['chain']['name']: entry['chain'] for entry in contents if 'chain' in entry}
        if set(chains) != {'input', 'output'}:
            raise RuntimeError('Unexpected hotspot guard chains')
        for name, chain in chains.items():
            if (
                chain.get('hook') != name
                or chain.get('type') != 'filter'
                or chain.get('prio') != -10
                or chain.get('policy') != 'accept'
            ):
                raise RuntimeError('Unexpected hotspot guard hook')
        rules = [entry['rule'] for entry in contents if 'rule' in entry]
        if len(rules) != 12 or any(rule.get('comment') != OWNER for rule in rules):
            raise RuntimeError('Unexpected hotspot guard rules')
        return sets

    def snapshot(self):
        return parse_filter(self.run([SAVE, '-t', 'filter']))

    def ensure_guard(self, *, replace=False):
        validate_interface(self.interface)
        sets = self.guard()
        if sets is None:
            # Any old owned ACCEPT bridge must be closed before recreating a guard.
            self.close_bridge()
            self.nft(guard_text(self.interface))
            if self.guard() is None:
                raise RuntimeError('Kernel guard creation was not confirmed')
        elif replace or any('timeout' in definition.get('flags', []) for definition in sets.values()):
            # Reinstall may target a new interface. Replace the old guard atomically.
            self.close()
            self.nft(f'delete table inet {TABLE}\n' + guard_text(self.interface))
            updated = self.guard()
            if updated is None or any(definition.get('flags') for definition in updated.values()):
                raise RuntimeError('Event-driven guard upgrade was not confirmed')

    def publish(self, state):
        sets = self.guard()
        if sets is None:
            raise RuntimeError('No kernel guard; refusing to publish access')
        if state is not None and any(definition.get('flags') for definition in sets.values()):
            raise RuntimeError('Legacy timeout sets must be upgraded before authorizing access')
        self.nft(lease_text(state, self.interface))

    def set_bridge(self, state):
        chains, current, references = self.snapshot()
        expected = bridge_rules(state, self.interface)
        if current != expected:
            # --noflush still flushes a DECLARED user chain. Declare only ours.
            text = '*filter\n:' + CHAIN + ' - [0:0]\n'
            text += '\n'.join(shlex.join(rule) for rule in expected) + '\nCOMMIT\n'
            self.run([RESTORE, '-w', '1', '--noflush'], text)
        if state is not None:
            if 'ufw-user-input' not in chains:
                raise RuntimeError('UFW input chain is absent; no hotspot exception added')
            if not references:
                self.run([IPTABLES, '-w', '1', *jump_rule()])

    def close_bridge(self):
        chains, current, references = self.snapshot()
        # Remove only our precise commented jump, never a foreign rule or chain.
        for reference in references:
            self.run([IPTABLES, '-w', '1', '-D', *reference[1:]])
        if CHAIN in chains and current != bridge_rules(None, None):
            self.set_bridge(None)

    def close(self):
        errors = []
        try:
            if self.guard() is not None:
                self.publish(None)
        except Exception as error:
            errors.append(str(error))
        try:
            self.close_bridge()
        except Exception as error:
            errors.append(str(error))
        if errors:
            raise RuntimeError('; '.join(errors))

    def verify_closed(self):
        sets = self.guard()
        _, rules, jumps = self.snapshot()
        if (
            jumps
            or (rules and rules != bridge_rules(None, None))
            or any(item.get('elem') for item in (sets or {}).values())
        ):
            raise RuntimeError('Unable to verify closure of GSConnect access')

    def refresh(self, desired, recheck):
        self.ensure_guard()
        try:
            if desired is None:
                self.close()
                return
            validate(desired, self.interface)
            if recheck() != desired:
                self.close()
                return
            _, current, _ = self.snapshot()
            if current != bridge_rules(desired, self.interface):
                self.publish(None)
            self.set_bridge(desired)
            if recheck() != desired:
                self.close()
                return
            # Authorize LAST, after the guarded bridge is ready.
            self.publish(desired)
            if recheck() != desired:
                self.close()
        except Exception:
            self.close()
            raise

    def remove(self):
        self.close()
        chains, _, _ = self.snapshot()
        if CHAIN in chains:
            self.run([IPTABLES, '-w', '1', '-F', CHAIN])
            self.run([IPTABLES, '-w', '1', '-X', CHAIN])
        if self.guard() is not None:
            self.nft(f'delete table inet {TABLE}\n')
