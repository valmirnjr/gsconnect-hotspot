# SPDX-License-Identifier: GPL-3.0-only
import unittest
from copy import deepcopy

from fixtures import DEVICE, STATE, KernelModel, guard_inventory

import hotspot_firewall as fw


class FirewallTests(unittest.TestCase):
    def setUp(self):
        self.kernel = KernelModel()
        self.firewall = fw.Firewall(self.kernel.run, interface=DEVICE)
        self.active = deepcopy(STATE)

    def refresh(self):
        self.firewall.refresh(self.active, lambda: deepcopy(self.active))

    def test_pause_verification_rejects_residual_jump_and_rules(self):
        self.refresh()
        with self.assertRaisesRegex(RuntimeError, 'verify closure'):
            self.firewall.verify_closed()
        self.firewall.close()
        self.firewall.verify_closed()
        self.kernel.rules.append(fw.jump_rule())
        with self.assertRaisesRegex(RuntimeError, 'verify closure'):
            self.firewall.verify_closed()

    def test_guard_precedes_runtime_accept_and_lease_is_published_last(self):
        self.refresh()
        payloads = [payload for _, payload in self.kernel.calls if payload]
        guard = next(i for i, value in enumerate(payloads) if value.startswith('table inet '))
        bridge = next(i for i, value in enumerate(payloads) if value.startswith('*filter'))
        lease = next(i for i, value in enumerate(payloads) if 'add element' in value)
        self.assertLess(guard, bridge)
        self.assertLess(bridge, lease)

    def test_crash_authorization_requires_explicit_cleanup_as_chosen(self):
        self.refresh()
        self.kernel.now += 10000
        self.assertTrue(
            self.kernel.guard_permits('input', 'tcp', STATE['phone'], STATE['laptop'], 44000, 1716)
        )
        self.firewall.close()
        self.assertFalse(
            self.kernel.guard_permits('input', 'tcp', STATE['phone'], STATE['laptop'], 44000, 1716)
        )

    def test_closure_covers_outgoing_connections_with_ephemeral_laptop_port(self):
        for direction, source, destination, sport, dport in (
            ('input', STATE['phone'], STATE['laptop'], 1717, 45000),
            ('output', STATE['laptop'], STATE['phone'], 45000, 1717),
        ):
            self.refresh()
            self.assertTrue(self.kernel.guard_permits(direction, 'tcp', source, destination, sport, dport))
            self.firewall.close()
            self.assertFalse(self.kernel.guard_permits(direction, 'tcp', source, destination, sport, dport))

    def test_unrelated_internet_ports_and_other_interfaces_are_untouched(self):
        self.firewall.ensure_guard()
        for protocol, port in (('tcp', 443), ('tcp', 22), ('udp', 53)):
            self.assertTrue(
                self.kernel.guard_permits('output', protocol, STATE['laptop'], '1.1.1.1', 45000, port)
            )
        self.assertTrue(
            self.kernel.guard_permits('input', 'tcp', '10.0.0.1', '10.0.0.2', 44000, 1716, 'eth0')
        )

    def test_other_phone_and_untrusted_wifi_are_denied(self):
        self.refresh()
        self.assertFalse(
            self.kernel.guard_permits('input', 'tcp', '192.168.50.3', STATE['laptop'], 44000, 1716)
        )
        self.active = None
        self.refresh()
        self.assertIsNone(self.kernel.lease)
        self.assertNotIn(fw.jump_rule(), self.kernel.rules)

    def test_udp_broadcast_discovery_in_both_directions(self):
        self.refresh()
        self.assertTrue(
            self.kernel.guard_permits('input', 'udp', STATE['phone'], '255.255.255.255', 44000, 1716)
        )
        self.assertTrue(
            self.kernel.guard_permits('output', 'udp', STATE['laptop'], '255.255.255.255', 1716, 1716)
        )
        self.firewall.close()
        self.assertFalse(
            self.kernel.guard_permits('input', 'udp', STATE['phone'], '255.255.255.255', 44000, 1716)
        )
        self.assertFalse(
            self.kernel.guard_permits('output', 'udp', STATE['laptop'], '255.255.255.255', 1716, 1716)
        )

    def test_event_update_is_atomic_and_has_no_expiry_or_renewal(self):
        text = fw.lease_text(STATE, DEVICE)
        self.assertEqual(text.count('flush set'), 3)
        self.assertEqual(text.count('add element'), 3)
        self.assertNotIn('timeout', text)
        self.assertNotIn('timeout', fw.guard_text(DEVICE))

    def test_legacy_timed_guard_is_replaced_while_bridge_is_closed(self):
        self.refresh()
        self.kernel.table = guard_inventory(timed=True)
        self.kernel.calls.clear()
        self.refresh()
        self.assertFalse(any(item.get('set', {}).get('flags') for item in self.kernel.table['nftables']))
        replacements = [
            i
            for i, (_, value) in enumerate(self.kernel.calls)
            if value and value.startswith(f'delete table inet {fw.TABLE}\ntable inet ')
        ]
        self.assertEqual(len(replacements), 1)
        closed = next(
            i for i, (args, _) in enumerate(self.kernel.calls) if args[0] == fw.IPTABLES and '-D' in args
        )
        self.assertLess(closed, replacements[0])

    def test_reinstall_replaces_old_interface_while_closed(self):
        self.refresh()
        updated = fw.Firewall(self.kernel.run, interface='wifi1')
        updated.ensure_guard(replace=True)
        self.assertIsNone(self.kernel.lease)
        self.assertNotIn(fw.jump_rule(), self.kernel.rules)
        guard = next(
            payload for _, payload in reversed(self.kernel.calls) if payload and 'table inet' in payload
        )
        self.assertIn('iifname "wifi1"', guard)
        self.assertNotIn(DEVICE, guard)

    def test_network_switch_during_bridge_install_rolls_back(self):
        def switch(args, payload):
            if args[0] == fw.RESTORE:
                self.active = None

        self.kernel.after = switch
        self.refresh()
        self.assertIsNone(self.kernel.lease)
        self.assertNotIn(fw.jump_rule(), self.kernel.rules)

    def test_network_switch_during_lease_publication_rolls_back(self):
        def switch(args, payload):
            if payload and 'add element' in payload:
                self.active = None

        self.kernel.after = switch
        self.refresh()
        self.assertIsNone(self.kernel.lease)
        self.assertNotIn(fw.jump_rule(), self.kernel.rules)

    def test_close_preserves_empty_guard_and_foreign_firewall_rules(self):
        foreign = deepcopy(self.kernel.rules)
        self.refresh()
        self.firewall.close()
        self.assertIsNotNone(self.kernel.table)
        self.assertEqual(self.kernel.rules, foreign + fw.bridge_rules(None, None))
        self.assertIsNone(self.kernel.lease)

    def test_full_remove_deletes_only_owned_objects(self):
        foreign = deepcopy(self.kernel.rules)
        self.refresh()
        self.firewall.remove()
        self.assertEqual(self.kernel.rules, foreign)
        self.assertIsNone(self.kernel.table)
        self.assertNotIn(fw.CHAIN, self.kernel.chains)
        self.assertIn('foreign-chain', self.kernel.chains)

    def test_missing_guard_is_recreated_only_after_acceptance_is_removed(self):
        self.refresh()
        self.kernel.table = None
        self.kernel.calls.clear()
        self.refresh()
        calls = self.kernel.calls
        remove = next(i for i, (args, _) in enumerate(calls) if args[0] == fw.IPTABLES and '-D' in args)
        create = next(
            i for i, (_, payload) in enumerate(calls) if payload and payload.startswith('table inet ')
        )
        self.assertLess(remove, create)

    def test_foreign_nft_table_is_not_overwritten(self):
        self.kernel.table = guard_inventory()
        self.kernel.table['nftables'][0]['table']['comment'] = 'foreign-owner'
        before = deepcopy(self.kernel.table)
        with self.assertRaisesRegex(RuntimeError, 'another owner'):
            self.refresh()
        self.assertEqual(self.kernel.table, before)
        self.assertNotIn(fw.CHAIN, self.kernel.chains)

    def test_foreign_chain_is_not_flushed(self):
        self.kernel.chains.add(fw.CHAIN)
        rule = ['-A', fw.CHAIN, '-p', 'tcp', '--dport', '443', '-j', 'ACCEPT']
        self.kernel.rules.append(rule)
        with self.assertRaisesRegex(RuntimeError, 'ownership marker'):
            self.refresh()
        self.assertIn(rule, self.kernel.rules)
        self.assertFalse(any(args[0] == fw.RESTORE for args, _ in self.kernel.calls))

    def test_foreign_goto_prevents_mutation(self):
        self.refresh()
        self.kernel.rules.append(['-A', 'foreign-chain', '-g', fw.CHAIN])
        original = deepcopy(self.kernel.rules)
        with self.assertRaisesRegex(RuntimeError, 'foreign rule references'):
            self.firewall.close_bridge()
        self.assertEqual(self.kernel.rules, original)

    def test_foreign_jump_is_not_removed(self):
        self.firewall.ensure_guard()
        self.kernel.chains.add(fw.CHAIN)
        self.kernel.rules += fw.bridge_rules(None, None)
        foreign = ['-A', 'foreign-chain', '-j', fw.CHAIN]
        self.kernel.rules.append(foreign)
        with self.assertRaisesRegex(RuntimeError, 'foreign rule references'):
            self.firewall.close()
        self.assertIn(foreign, self.kernel.rules)

    def test_marker_is_after_acceptance_and_only_owned_chain_is_declared(self):
        self.refresh()
        self.assertEqual(fw.bridge_rules(STATE, DEVICE)[-1][-1], 'RETURN')
        for args, text in self.kernel.calls:
            if args[0] == fw.RESTORE:
                self.assertEqual(
                    [line for line in text.splitlines() if line.startswith(':')], [f':{fw.CHAIN} - [0:0]']
                )
        self.assertEqual(self.kernel.rules[0][-1], 'ACCEPT')  # original HTTPS rule retained

    def test_guard_text_covers_both_hooks_ports_and_established_sessions(self):
        text = fw.guard_text(DEVICE)
        for direction, interface in (('input', 'iifname'), ('output', 'oifname')):
            self.assertIn(f'hook {direction} priority -10', text)
            for port in ('sport', 'dport'):
                self.assertIn(f'{interface} "{DEVICE}" tcp {port} 1716-1764 drop', text)
        self.assertNotIn('ct state established accept', text)
        self.assertNotIn('flush ruleset', text)
        self.assertNotIn('dport 443', text)

    def test_guard_failure_never_creates_acceptance(self):
        def fail(args, payload):
            if payload and payload.startswith('table inet '):
                raise RuntimeError('nft creation failed')

        self.kernel.after = fail
        with self.assertRaisesRegex(RuntimeError, 'creation failed'):
            self.refresh()
        self.assertNotIn(fw.jump_rule(), self.kernel.rules)

    def test_bridge_failure_closes_lease_and_acceptance(self):
        failed = [False]

        def fail(args, payload):
            if args[0] == fw.RESTORE and not failed[0]:
                failed[0] = True
                raise RuntimeError('restore failed')

        self.kernel.after = fail
        with self.assertRaisesRegex(RuntimeError, 'restore failed'):
            self.refresh()
        self.assertIsNone(self.kernel.lease)
        self.assertNotIn(fw.jump_rule(), self.kernel.rules)

    def test_bad_key_and_interface_are_rejected(self):
        for bad in (
            {**STATE, 'interface': 'eth0'},
            {**STATE, 'phone': '224.0.0.1'},
            {**STATE, 'phone': STATE['laptop']},
        ):
            with self.assertRaises(ValueError):
                fw.validate(bad, DEVICE)


if __name__ == '__main__':
    unittest.main()
