# Owned by gsconnect-phone-hotspot-v2
# SPDX-License-Identifier: GPL-3.0-only
"""NetworkManager event subscriptions; no polling or recurring timers."""

import os
import signal
import socket
import time

import hotspot_firewall as runtime


class EventController:
    """Coalesce relevant signals and fail visibly on callback exceptions."""

    def __init__(
        self, source, firewall, transaction, schedule, cancel, failed, ready, cleanup_transaction=None
    ):
        self.source = source
        self.firewall = firewall
        self.transaction = transaction
        self.cleanup_transaction = transaction if cleanup_transaction is None else cleanup_transaction
        self.schedule = schedule
        self.cancel = cancel
        self.failed = failed
        self.ready = ready
        self.pending = None
        self.updating = False
        self.dirty = False
        self.stopping = False
        self.announced = False

    def changed(self):
        try:
            if self.stopping:
                return
            self.dirty = True
            if self.pending is None and not self.updating:
                self.pending = self.schedule(self.apply)
        except Exception as error:
            self.stopping = True
            self.failed(error)

    def read(self):
        if self.stopping:
            return None
        state = self.source.snapshot()
        return None if self.stopping else state

    def apply(self):
        self.pending = None
        if self.stopping:
            return False
        self.updating = True
        self.dirty = False
        try:
            with self.transaction():
                # Every relevant event invalidates authorization before recompute.
                self.firewall.close()
                desired = self.read()
                self.firewall.refresh(desired, self.read)
            if not self.stopping and not self.announced:
                self.ready()
                self.announced = True
        except Exception as error:
            # GI swallows unhandled Python callback exceptions. Explicitly fail
            # the service so systemd runs the independent post-exit cleanup.
            self.stopping = True
            self.failed(error)
        finally:
            self.updating = False
        if self.dirty and not self.stopping:
            self.changed()
        return False  # remove this GLib idle source; never a periodic checker

    def stop(self):
        self.stopping = True
        if self.pending is not None:
            self.cancel(self.pending)
            self.pending = None
        if not self.updating:
            with self.cleanup_transaction():
                self.firewall.close()


def load_gi():
    import gi

    gi.require_version('NM', '1.0')
    from gi.repository import NM, GLib

    return GLib, NM


class NMSource:
    def __init__(self, client, GLib, NM, profile, changed, failed):
        self.client = client
        self.GLib = GLib
        self.NM = NM
        self.profile = profile
        self.changed = changed
        self.failed = failed
        self.static = []
        self.dynamic = []
        self.targets = None
        self.stopping = False
        self._connect(self.static, client, 'notify::nm-running', self.changed)
        for name in ('device-added', 'device-removed'):
            self._connect(self.static, client, name, self._device_event)
        connection = client.get_dbus_connection()
        self._connect(self.static, connection, 'closed', self._bus_closed)
        self._rewire()

    def _connect(self, group, obj, name, callback):
        def safe(*arguments):
            try:
                if not self.stopping:
                    callback(*arguments)
            except Exception as error:
                self.failed(error)

        group.append((obj, obj.connect(name, safe)))

    def _device_event(self, client, device, *unused):
        if device.get_iface() == self.profile.interface:
            self.changed()

    def _bus_closed(self, *unused):
        self.failed(RuntimeError('NetworkManager event bus disconnected'))

    def _disconnect(self, group):
        for obj, handler in group:
            if obj.handler_is_connected(handler):
                # NM.Device.disconnect() disconnects networking; use the
                # unambiguous GObject signal API when removing subscriptions.
                obj.handler_disconnect(handler)
        group.clear()

    def _rewire(self):
        device = (
            self.client.get_device_by_iface(self.profile.interface) if self.client.get_nm_running() else None
        )
        active = device.get_active_connection() if device else None
        config = device.get_ip4_config() if device else None
        targets = (device, active, config)
        if targets == self.targets:
            return targets
        self._disconnect(self.dynamic)
        self.targets = targets
        if device:
            for name in ('state', 'active-connection', 'ip4-config'):
                self._connect(self.dynamic, device, 'notify::' + name, self.changed)
        if active:
            for name in ('state', 'uuid'):
                self._connect(self.dynamic, active, 'notify::' + name, self.changed)
        if config:
            for name in ('gateway', 'addresses'):
                self._connect(self.dynamic, config, 'notify::' + name, self.changed)
        return targets

    def snapshot(self):
        # nft subprocesses are synchronous. Deliver signals already queued while
        # they ran before reading libnm's cache for a post-application check.
        context = self.GLib.MainContext.default()
        deadline = time.monotonic() + 0.05
        for _ in range(100):
            if not context.pending():
                break
            if time.monotonic() >= deadline:
                return None  # event backlog: keep authorization closed
            context.iteration(False)
        else:
            return None
        device, active, config = self._rewire()
        if (
            not device
            or not active
            or not config
            or device.get_state() != self.NM.DeviceState.ACTIVATED
            or active.get_state() != self.NM.ActiveConnectionState.ACTIVATED
            or active.get_uuid() != self.profile.profile_uuid
        ):
            return None
        addresses = [f'{item.get_address()}/{item.get_prefix()}' for item in config.get_addresses()]
        state = self.profile.resolve(addresses, config.get_gateway())
        return runtime.validate(state, self.profile.interface) if state else None

    def close(self):
        self.stopping = True
        self._disconnect(self.dynamic)
        self._disconnect(self.static)


def notify_ready():
    address = os.environ.get('NOTIFY_SOCKET')
    if not address:
        return
    if address.startswith('@'):
        address = '\0' + address[1:]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as connection:
        connection.sendto(b'READY=1\nSTATUS=Watching network connection events', address)


def watch(profile, transaction, firewall=None, cleanup_transaction=None):
    GLib, NM = load_gi()
    loop = GLib.MainLoop()
    firewall = runtime.Firewall(interface=profile.interface) if firewall is None else firewall
    cleanup_transaction = transaction if cleanup_transaction is None else cleanup_transaction
    holder = {'source': None, 'controller': None, 'error': None, 'initializing': True}

    def failed(error):
        if holder['error'] is None:
            holder['error'] = error
        controller = holder['controller']
        if controller:
            controller.stopping = True
        loop.quit()

    def changed(*unused):
        controller = holder['controller']
        if controller:
            controller.changed()

    def initialized(obj, result, unused=None):
        try:
            client = NM.Client.new_finish(result)
            source = NMSource(client, GLib, NM, profile, changed, failed)
            holder['source'] = source
            controller = EventController(
                source,
                firewall,
                transaction,
                GLib.idle_add,
                GLib.source_remove,
                failed,
                notify_ready,
                cleanup_transaction,
            )
            holder['controller'] = controller
            holder['initializing'] = False
            GLib.source_remove(initialization_deadline)
            controller.changed()
        except Exception as error:
            failed(error)

    def initial_timeout():
        if holder['initializing']:
            failed(RuntimeError('Network event listener initialization timed out'))
        return False

    def shutdown():
        controller = holder['controller']
        if controller:
            controller.stopping = True
        loop.quit()
        return False

    # This deadline is one-shot and removed once initialization completes.
    initialization_deadline = GLib.timeout_add_seconds(10, initial_timeout)
    GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, signal.SIGTERM, shutdown)
    GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, signal.SIGINT, shutdown)
    try:
        NM.Client.new_async(None, initialized, None)
        loop.run()
    finally:
        try:
            if holder['controller']:
                holder['controller'].stop()
            else:
                with cleanup_transaction():
                    firewall.close()
        finally:
            if holder['source']:
                holder['source'].close()
    if holder['error'] is not None:
        raise RuntimeError(f'Network event listener failed: {holder["error"]}')
