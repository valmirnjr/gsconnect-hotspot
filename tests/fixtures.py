# SPDX-License-Identifier: GPL-3.0-only
import json
import shlex

import hotspot_firewall as fw
from hotspot_config import NetworkProfile

HOTSPOT = NetworkProfile('wlan0', '12345678-1234-4234-8234-123456789abc', 'gateway')

DEVICE = HOTSPOT.interface
STATE = {'interface': DEVICE, 'phone': '192.168.50.1', 'laptop': '192.168.50.2'}


def guard_inventory(timed=False):
    items = [{'table': {'family': 'inet', 'name': fw.TABLE, 'comment': fw.OWNER}}]
    for name in ('peers', 'phones', 'locals'):
        kind = ['ifname', 'ipv4_addr', 'ipv4_addr'] if name == 'peers' else ['ifname', 'ipv4_addr']
        items.append(
            {
                'set': {
                    'name': name,
                    'type': kind,
                    'flags': ['timeout'] if timed else [],
                    'size': 1,
                    **({'timeout': 15000} if timed else {}),
                }
            }
        )
    for name in ('input', 'output'):
        items.append(
            {'chain': {'name': name, 'type': 'filter', 'hook': name, 'prio': -10, 'policy': 'accept'}}
        )
        items.extend({'rule': {'chain': name, 'comment': fw.OWNER}} for _ in range(6))
    return {'nftables': items}


class KernelModel:
    """Model the documented atomic transactions; real kernel check runs at install."""

    def __init__(self):
        self.table = None
        self.chains = {'INPUT', 'ufw-user-input', 'foreign-chain'}
        self.rules = [['-A', 'ufw-user-input', '-p', 'tcp', '--dport', '443', '-j', 'ACCEPT']]
        self.lease = None
        self.expires = 0
        self.now = 0
        self.calls = []
        self.after = lambda args, payload: None

    def run(self, args, payload=None):
        self.calls.append((args, payload))
        if args[0] == fw.NFT:
            if args[1:] == ['-j', 'list', 'tables']:
                value = {'nftables': [] if self.table is None else [self.table['nftables'][0]]}
                result = json.dumps(value)
            elif args[1:] == ['-j', 'list', 'table', 'inet', fw.TABLE]:
                result = json.dumps(self.table)
            elif args[1:] == ['-f', '-']:
                if payload.startswith('table inet ') or payload.startswith(
                    f'delete table inet {fw.TABLE}\ntable inet '
                ):
                    self.table = guard_inventory()
                    self.lease = None
                elif payload.startswith('flush set '):
                    self.lease = None
                    if 'add element' in payload:
                        line = next(line for line in payload.splitlines() if ' peers {' in line)
                        values = line.split('{', 1)[1].split('}')[0].split()
                        self.lease = {
                            'interface': values[0].strip('"'),
                            'phone': values[2],
                            'laptop': values[4],
                        }
                        self.expires = None
                elif payload == f'delete table inet {fw.TABLE}\n':
                    self.table = None
                else:
                    raise AssertionError(payload)
                result = ''
            else:
                raise AssertionError(args)
        elif args[0] == fw.SAVE:
            lines = ['*filter', *(f':{chain} - [0:0]' for chain in sorted(self.chains))]
            lines += [shlex.join(rule) for rule in self.rules]
            result = '\n'.join(lines + ['COMMIT'])
        elif args[0] == fw.RESTORE:
            declarations = [line.split()[0][1:] for line in payload.splitlines() if line.startswith(':')]
            if declarations != [fw.CHAIN]:
                raise AssertionError('Foreign chain declared in restore')
            self.chains.add(fw.CHAIN)
            self.rules = [rule for rule in self.rules if rule[1] != fw.CHAIN]
            self.rules += [shlex.split(line) for line in payload.splitlines() if line.startswith('-A ')]
            result = ''
        elif args[0] == fw.IPTABLES:
            operation = args[3:]
            if operation[0] == '-A':
                self.rules.append(operation)
            elif operation[0] == '-D':
                self.rules.remove(['-A', *operation[1:]])
            elif operation[0] == '-F':
                self.rules = [rule for rule in self.rules if rule[1] != operation[1]]
            elif operation[0] == '-X':
                self.chains.remove(operation[1])
            else:
                raise AssertionError(args)
            result = ''
        else:
            raise AssertionError(args)
        self.after(args, payload)
        return result

    def guard_permits(self, direction, protocol, source, destination, sport, dport, interface=DEVICE):
        if interface != DEVICE:
            return True
        controlled = (
            protocol == 'tcp'
            and (1716 <= sport <= 1764 or 1716 <= dport <= 1764)
            or protocol == 'udp'
            and dport == 1716
        )
        if not controlled:
            return True
        if not self.lease:
            return False
        peer, local = (source, destination) if direction == 'input' else (destination, source)
        if protocol == 'udp':
            return source == (self.lease['phone'] if direction == 'input' else self.lease['laptop'])
        return peer == self.lease['phone'] and local == self.lease['laptop']
