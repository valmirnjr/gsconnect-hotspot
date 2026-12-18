# Owned by gsconnect-phone-hotspot-v2
# SPDX-License-Identifier: GPL-3.0-only
"""Select a device on one saved NetworkManager connection."""

import re
from configparser import ConfigParser
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from uuid import UUID

PRIVATE = tuple(map(IPv4Network, ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')))


def validate_interface(name):
    # Names appear in both nft syntax and iptables patterns. Reject wildcards,
    # quoting, option prefixes and names that exceed Linux's 15-byte limit.
    if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}', name):
        raise ValueError('Expected a network interface name such as wlan0 or enp3s0')
    return name


def host_address(value):
    address = IPv4Address(value)
    if address.is_multicast or address.is_loopback or address.is_reserved or address.packed[0] == 0:
        raise ValueError('Expected a unicast IPv4 host address')
    return address


@dataclass(frozen=True)
class NetworkProfile:
    interface: str
    profile_uuid: str
    peer: str

    def __post_init__(self):
        validate_interface(self.interface)
        try:
            canonical = str(UUID(self.profile_uuid))
        except ValueError:
            raise ValueError('Expected a NetworkManager profile UUID') from None
        object.__setattr__(self, 'profile_uuid', canonical)
        if self.peer != 'gateway':
            host_address(self.peer)

    def resolve(self, addresses, gateway):
        """Resolve a single on-link peer, or stay closed until the network matches."""
        automatic = self.peer == 'gateway'
        target = gateway if automatic else self.peer
        if not target:
            return None
        try:
            phone = host_address(target)
            interfaces = [IPv4Interface(address) for address in addresses]
        except ValueError:
            return None
        if any(phone == local.ip for local in interfaces):
            return None
        for local in interfaces:
            subnet = local.network
            if not subnet.prefixlen or phone not in subnet:
                continue
            if subnet.prefixlen < 31 and phone in (subnet.network_address, subnet.broadcast_address):
                continue
            # Keep the original private-address restriction for automatic gateway trust.
            if automatic and not all(any(ip in net for net in PRIVATE) for ip in (phone, local.ip)):
                continue
            return {'interface': self.interface, 'phone': str(phone), 'laptop': str(local.ip)}
        return None

    def serialize(self):
        return f'[network]\ninterface = {self.interface}\nprofile_uuid = {self.profile_uuid}\npeer = {self.peer}\n'

    @classmethod
    def read(cls, path):
        parser = ConfigParser(interpolation=None)
        with path.open() as settings:
            parser.read_file(settings)
        # Only installations created by the original hotspot helper imply a gateway.
        if parser.sections() == ['hotspot']:
            return cls(**parser['hotspot'], peer='gateway')
        if not parser.has_option('network', 'peer'):
            raise ValueError('Missing network peer. Specify the phone address or gateway mode')
        return cls(**parser['network'])
