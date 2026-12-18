# SPDX-License-Identifier: GPL-3.0-only
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from fixtures import HOTSPOT

from hotspot_config import NetworkProfile


class ConfigTests(unittest.TestCase):
    def test_settings_round_trip(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / 'hotspot.conf'
            path.write_text(HOTSPOT.serialize())
            self.assertEqual(NetworkProfile.read(path), HOTSPOT)

    def test_uuid_is_normalized(self):
        config = NetworkProfile('wifi0', HOTSPOT.profile_uuid.upper(), 'gateway')
        self.assertEqual(config.profile_uuid, HOTSPOT.profile_uuid)

    def test_invalid_uuid(self):
        for value in ('', 'My hotspot', 'invalid', HOTSPOT.profile_uuid + '\n'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                NetworkProfile('wlan0', value, 'gateway')

    def test_reject_unsafe_device_names(self):
        for name in ('', '-i', 'wlan+', 'wl*', 'a' * 16, 'eth 0', 'wifi"', 'a\n', 'x;', '../dev'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                NetworkProfile(name, HOTSPOT.profile_uuid, 'gateway')

    def test_previous_hotspot_settings_keep_gateway_mode(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / 'hotspot.conf'
            path.write_text(f'[hotspot]\ninterface = wlan0\nprofile_uuid = {HOTSPOT.profile_uuid}\n')
            self.assertEqual(NetworkProfile.read(path), HOTSPOT)

    def test_omitted_network_peer_never_defaults_to_router(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / 'hotspot.conf'
            path.write_text(f'[network]\ninterface = wlan0\nprofile_uuid = {HOTSPOT.profile_uuid}\n')
            with self.assertRaisesRegex(ValueError, 'Missing network peer'):
                NetworkProfile.read(path)

    def test_invalid_peers(self):
        for peer in (
            '',
            '0.0.0.0',
            '0.1.1.1',
            '127.0.0.1',
            '224.0.0.1',
            '255.255.255.255',
            '10.0.0.1/24',
            '::1',
            'hostname',
            '10.0.0.1\n',
        ):
            with self.subTest(peer=peer), self.assertRaises(ValueError):
                NetworkProfile('eth0', HOTSPOT.profile_uuid, peer)

    def test_explicit_peer_must_be_a_distinct_host_on_the_link(self):
        addresses = ['192.168.0.5/24', '192.168.0.4/24']
        for peer in ('192.168.0.0', '192.168.0.255', '192.168.1.1', '192.168.0.4'):
            with self.subTest(peer=peer):
                profile = NetworkProfile('eth0', HOTSPOT.profile_uuid, peer)
                self.assertIsNone(profile.resolve(addresses, '192.168.0.1'))

    def test_explicit_on_link_address_outside_private_ranges(self):
        profile = NetworkProfile('eth0', HOTSPOT.profile_uuid, '192.0.2.30')
        state = profile.resolve(['192.168.0.5/24', '192.0.2.2/24'], None)
        self.assertEqual(state, {'interface': 'eth0', 'laptop': '192.0.2.2', 'phone': '192.0.2.30'})

    def test_gateway_mode_needs_private_on_link_gateway(self):
        for gateway in ('', None, '192.0.2.1', '10.0.0.1'):
            self.assertIsNone(HOTSPOT.resolve(['192.0.2.2/24'], gateway))
