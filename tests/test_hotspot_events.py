# SPDX-License-Identifier: GPL-3.0-only
import unittest
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import Mock, patch

from fixtures import HOTSPOT, STATE, KernelModel

import hotspot_events as events
import hotspot_firewall as runtime


class Signals:
    def __init__(self):
        self.handlers = {}
        self.next_handler = 1

    def connect(self, name, callback):
        number = self.next_handler
        self.next_handler += 1
        self.handlers[number] = (name, callback)
        return number

    def handler_is_connected(self, number):
        return number in self.handlers

    def handler_disconnect(self, number):
        del self.handlers[number]

    def emit(self, name, *args):
        for event, callback in list(self.handlers.values()):
            if event == name:
                callback(self, *args)


class EventLoop:
    def __init__(self):
        self.pending_callbacks = {}
        self.next_id = 1
        self.context_events = []

    def schedule(self, callback):
        number = self.next_id
        self.next_id += 1
        self.pending_callbacks[number] = callback
        return number

    def cancel(self, number):
        self.pending_callbacks.pop(number, None)

    def drain(self):
        count = 0
        while self.pending_callbacks:
            number = next(iter(self.pending_callbacks))
            callback = self.pending_callbacks.pop(number)
            callback()
            count += 1
            if count > 10:
                raise AssertionError('An idle loop was accidentally rescheduled forever')

    def pending(self):
        return bool(self.context_events)

    def iteration(self, blocking):
        self.context_events.pop(0)()


class EventTests(unittest.TestCase):
    def setUp(self):
        self.loop = EventLoop()
        self.kernel = KernelModel()
        self.firewall = runtime.Firewall(self.kernel.run, interface=HOTSPOT.interface)
        self.failed = Mock()
        self.ready = Mock()
        self.locked = False
        self.client = Signals()
        self.client.running = True
        self.client.get_nm_running = lambda: self.client.running
        self.bus = Signals()
        self.client.get_dbus_connection = lambda: self.bus
        self.device = Signals()
        self.device.state = 100
        self.device.get_state = lambda: self.device.state
        self.device.get_iface = lambda: HOTSPOT.interface
        self.active = Signals()
        self.active.state = 2
        self.active.uuid = HOTSPOT.profile_uuid
        self.active.get_state = lambda: self.active.state
        self.active.get_uuid = lambda: self.active.uuid
        self.config = Signals()
        self.config.gateway = STATE['phone']
        self.config.address = STATE['laptop']
        self.config.get_gateway = lambda: self.config.gateway
        self.address = SimpleNamespace(get_address=lambda: self.config.address, get_prefix=lambda: 24)
        self.config.get_addresses = lambda: [self.address]
        self.device.get_active_connection = lambda: self.active
        self.device.get_ip4_config = lambda: self.config
        self.client.get_device_by_iface = lambda interface: self.device
        self.GLib = SimpleNamespace(MainContext=SimpleNamespace(default=lambda: self.loop))
        self.NM = SimpleNamespace(
            DeviceState=SimpleNamespace(ACTIVATED=100), ActiveConnectionState=SimpleNamespace(ACTIVATED=2)
        )
        self.controller = None

        def changed(*unused):
            if self.controller:
                self.controller.changed()

        self.source = events.NMSource(self.client, self.GLib, self.NM, HOTSPOT, changed, self.failed)
        self.controller = events.EventController(
            self.source,
            self.firewall,
            self.transaction,
            self.loop.schedule,
            self.loop.cancel,
            self.failed,
            self.ready,
        )

    @contextmanager
    def transaction(self):
        if self.locked:
            raise AssertionError('Recursive firewall transaction')
        self.locked = True
        try:
            yield
        finally:
            self.locked = False

    def activate(self):
        self.controller.changed()
        self.loop.drain()
        self.assertEqual(self.kernel.lease, STATE)

    def test_initial_snapshot_uses_libnm_cache(self):
        self.assertEqual(self.source.snapshot(), STATE)
        self.activate()
        self.ready.assert_called_once()

    def test_shared_wifi_allows_phone_but_never_router(self):
        self.source.profile = replace(HOTSPOT, peer='192.168.50.27')
        self.controller.changed()
        self.loop.drain()
        self.assertEqual(self.kernel.lease, {**STATE, 'phone': '192.168.50.27'})
        self.assertFalse(
            self.kernel.guard_permits('input', 'tcp', self.config.gateway, STATE['laptop'], 45000, 1716)
        )
        self.config.gateway = None
        self.config.address = '192.168.50.5'
        self.config.emit('notify::addresses')
        self.loop.drain()
        self.assertEqual(
            self.kernel.lease,
            {'interface': HOTSPOT.interface, 'laptop': self.config.address, 'phone': '192.168.50.27'},
        )
        self.active.uuid = 'another-network'
        self.active.emit('notify::uuid')
        self.loop.drain()
        self.assertIsNone(self.kernel.lease)
        self.failed.assert_not_called()

    def test_fixed_peer_does_not_fall_back_to_gateway_on_subnet_change(self):
        self.source.profile = replace(HOTSPOT, peer='192.168.50.27')
        self.controller.changed()
        self.loop.drain()
        self.assertIsNotNone(self.kernel.lease)
        self.config.gateway = '192.168.60.1'
        self.config.address = '192.168.60.5'
        self.config.emit('notify::addresses')
        self.loop.drain()
        self.assertIsNone(self.kernel.lease)
        self.assertNotIn(runtime.jump_rule(), self.kernel.rules)
        self.failed.assert_not_called()

    def test_stable_network_does_no_recurring_work(self):
        self.activate()
        commands = len(self.kernel.calls)
        for _ in range(100):
            self.loop.drain()
        self.assertEqual(len(self.kernel.calls), commands)
        self.assertEqual(self.loop.pending_callbacks, {})

    def test_disconnect_event_closes_access(self):
        self.activate()
        self.device.state = 30
        self.device.emit('notify::state')
        self.loop.drain()
        self.assertIsNone(self.kernel.lease)
        self.assertNotIn(runtime.jump_rule(), self.kernel.rules)

    def test_untrusted_profile_event_closes_access_even_with_same_ips(self):
        self.activate()
        self.active.uuid = 'hotel-profile'
        self.active.emit('notify::uuid')
        self.loop.drain()
        self.assertIsNone(self.kernel.lease)

    def test_address_and_gateway_events_update_access(self):
        self.activate()
        self.config.gateway = '192.168.60.1'
        self.config.address = '192.168.60.2'
        self.config.emit('notify::gateway')
        self.config.emit('notify::addresses')
        self.assertEqual(len(self.loop.pending_callbacks), 1)
        self.loop.drain()
        self.assertEqual(self.kernel.lease['phone'], self.config.gateway)
        self.assertEqual(self.kernel.lease['laptop'], self.config.address)

    def test_nm_stop_closes_and_nm_return_reopens_from_fresh_cache(self):
        self.activate()
        self.client.running = False
        self.client.emit('notify::nm-running')
        self.loop.drain()
        self.assertIsNone(self.kernel.lease)
        self.client.running = True
        self.client.emit('notify::nm-running')
        self.loop.drain()
        self.assertEqual(self.kernel.lease, STATE)

    def test_initial_nm_absence_is_closed_and_idle(self):
        self.client.running = False
        self.controller.changed()
        self.loop.drain()
        self.assertIsNone(self.kernel.lease)
        commands = len(self.kernel.calls)
        self.loop.drain()
        self.assertEqual(len(self.kernel.calls), commands)

    def test_other_devices_and_wifi_signal_strength_do_not_trigger_updates(self):
        self.activate()
        other = Signals()
        other.get_iface = lambda: 'docker0'
        self.client.emit('device-added', other)
        self.device.emit('notify::strength')
        self.assertEqual(self.loop.pending_callbacks, {})

    def test_reentrant_signal_during_kernel_update_does_not_use_stale_cache(self):
        def switch(args, payload):
            if payload and 'add element' in payload:

                def notify():
                    self.device.state = 30
                    self.device.emit('notify::state')

                self.loop.context_events.append(notify)

        self.kernel.after = switch
        self.controller.changed()
        self.loop.drain()
        self.assertIsNone(self.kernel.lease)
        self.failed.assert_not_called()

    def test_cached_read_delivers_pending_disconnect_before_authorizing(self):
        self.loop.context_events.append(lambda: setattr(self.device, 'state', 30))
        self.assertIsNone(self.source.snapshot())

    def test_excessive_event_backlog_keeps_access_closed(self):
        self.loop.context_events = [lambda: None] * 101
        self.assertIsNone(self.source.snapshot())

    def test_ip_config_replacement_rebinds_signals(self):
        old = self.config
        replacement = Signals()
        replacement.get_gateway = lambda: STATE['phone']
        replacement.get_addresses = lambda: [self.address]
        self.config = replacement
        self.device.emit('notify::ip4-config')
        self.controller.changed()
        self.loop.drain()
        self.assertFalse(old.handlers)
        self.assertTrue(replacement.handlers)

    def test_bus_loss_requests_service_failure(self):
        self.bus.emit('closed', True, None)
        self.failed.assert_called_once()
        self.assertIn('bus disconnected', str(self.failed.call_args.args[0]))

    def test_signal_callback_exception_is_reported_not_swallowed(self):
        broken = Signals()
        broken.get_iface = Mock(side_effect=RuntimeError('callback failure'))
        self.client.emit('device-added', broken)
        self.failed.assert_called_once()
        self.assertIn('callback failure', str(self.failed.call_args.args[0]))

    def test_idle_update_failure_requests_service_exit_for_cleanup(self):
        with patch.object(self.firewall, 'close', side_effect=RuntimeError('nft failure')):
            self.controller.changed()
            self.loop.drain()
        self.assertTrue(self.controller.stopping)
        self.failed.assert_called_once()

    def test_idle_scheduling_failure_is_fatal(self):
        self.controller.schedule = Mock(side_effect=RuntimeError('schedule failed'))
        self.controller.changed()
        self.assertTrue(self.controller.stopping)
        self.failed.assert_called_once()

    def test_readiness_failure_requests_exit(self):
        self.controller.ready = Mock(side_effect=RuntimeError('notify failed'))
        self.controller.changed()
        self.loop.drain()
        self.assertTrue(self.controller.stopping)
        self.failed.assert_called_once()

    def test_stop_cancels_pending_work_and_closes_access(self):
        self.activate()
        self.controller.changed()
        self.controller.stop()
        self.assertFalse(self.loop.pending_callbacks)
        self.assertIsNone(self.kernel.lease)

    def test_pending_callback_cannot_authorize_after_failure(self):
        self.controller.stopping = True
        self.controller.apply()
        self.assertEqual(self.kernel.calls, [])

    def test_close_disconnects_all_event_handlers(self):
        self.source.close()
        self.assertFalse(self.client.handlers)
        self.assertFalse(self.device.handlers)
        self.assertFalse(self.active.handlers)
        self.assertFalse(self.config.handlers)
        self.assertFalse(self.bus.handlers)


class NativeSignalTests(unittest.TestCase):
    def test_real_libnm_device_signal_teardown_avoids_network_disconnect(self):
        # Real libnm exposes NM.Device.disconnect(cancellable), which masks
        # GObject's disconnect(handler_id). Fake signal objects miss this.
        _, NM = events.load_gi()
        device = NM.DeviceWifi()
        handler = device.connect('notify::state', lambda *unused: None)
        subscriptions = [(device, handler)]
        self.assertTrue(device.handler_is_connected(handler))
        events.NMSource._disconnect(None, subscriptions)
        self.assertFalse(device.handler_is_connected(handler))
        self.assertEqual(subscriptions, [])


class WatchLifecycleTests(unittest.TestCase):
    def run_watch(self, failure=None):
        from contextlib import nullcontext

        loop = EventLoop()
        loop.running = True
        timers = {}
        handlers = {}
        sources = []
        kernel = KernelModel()
        firewall = runtime.Firewall(kernel.run, interface=HOTSPOT.interface)

        def quit_loop():
            loop.running = False

        def run_loop():
            for _ in range(20):
                if not loop.running:
                    return
                if not loop.pending_callbacks:
                    raise AssertionError('Listener never announced ready or exited')
                number = next(iter(loop.pending_callbacks))
                loop.pending_callbacks.pop(number)()
            raise AssertionError('Unexpected recurring callback loop')

        def cancel(number):
            timers.pop(number, None)
            loop.cancel(number)

        def deadline(seconds, callback):
            timers[1000] = callback
            return 1000

        def connect_signal(priority, number, callback):
            handlers[number] = callback
            return number

        main = SimpleNamespace(run=run_loop, quit=quit_loop)
        glib = SimpleNamespace(
            MainLoop=lambda: main,
            idle_add=loop.schedule,
            source_remove=cancel,
            timeout_add_seconds=deadline,
            unix_signal_add=connect_signal,
            PRIORITY_DEFAULT=0,
        )

        class Source:
            def __init__(self, client, GLib, NM, hotspot, changed, failed):
                self.failed = failed
                self.closed = False
                sources.append(self)

            def snapshot(self):
                return deepcopy(STATE)

            def close(self):
                self.closed = True

        def initialize(cancellable, callback, data):
            loop.schedule(lambda: callback(None, object(), data))

        def finish(result):
            if failure == 'initialize':
                raise RuntimeError('Initialization failure')
            return object()

        nm = SimpleNamespace(Client=SimpleNamespace(new_async=initialize, new_finish=finish))

        def ready():
            if failure == 'ready':
                raise RuntimeError('Readiness failure')
            if failure == 'bus':
                loop.schedule(lambda: sources[0].failed(RuntimeError('Event bus failure')))
            else:
                loop.schedule(handlers[events.signal.SIGTERM])

        with (
            patch.object(events, 'load_gi', return_value=(glib, nm)),
            patch.object(events, 'NMSource', Source),
            patch.object(events, 'notify_ready', side_effect=ready),
        ):
            cleanup_transaction = Mock(side_effect=nullcontext)
            if failure:
                with self.assertRaisesRegex(RuntimeError, 'failure'):
                    events.watch(HOTSPOT, nullcontext, firewall, cleanup_transaction)
            else:
                events.watch(HOTSPOT, nullcontext, firewall, cleanup_transaction)
        cleanup_transaction.assert_called_once()
        self.assertIsNone(kernel.lease)
        self.assertNotIn(runtime.jump_rule(), kernel.rules)
        self.assertTrue(all(source.closed for source in sources))
        if failure != 'initialize':
            self.assertFalse(timers)

    def test_normal_service_stop_closes_kernel_authorization(self):
        self.run_watch()

    def test_bus_loss_exits_nonzero_and_closes_authorization(self):
        self.run_watch('bus')

    def test_async_initialization_error_exits_nonzero(self):
        self.run_watch('initialize')

    def test_readiness_error_closes_already_applied_authorization(self):
        self.run_watch('ready')


if __name__ == '__main__':
    unittest.main()
