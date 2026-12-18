# Contributing to GSConnect Network Helper

Start with the [setup requirements](README.md#setup). The tests use the system
Python, UFW’s rule parser, and real libnm bindings. They run without root,
a connected phone, an active firewall, or a running systemd service.

```sh
PYTHONPATH=src /usr/bin/python3 -B -m unittest discover -s tests -v
```

For a single area, append a pattern such as `-p 'test_hotspot_events.py'`.
GitHub Actions runs the full suite on Ubuntu. If you have Ruff, run
`ruff check src tests` and `ruff format --check src tests`.

## Where to make changes

| File | Responsibility | A good starting point |
| --- | --- | --- |
| [hotspot_config.py](src/hotspot_config.py) | Select the interface, profile and on-link peer | `NetworkProfile.resolve` |
| [hotspot_access.py](src/hotspot_access.py) | CLI, UFW checks, isolated packet test, files and systemd lifecycle | `preflight`, `install`, `remove` |
| [hotspot_events.py](src/hotspot_events.py) | Bind signals, observe NetworkManager, coalesce events and manage shutdown | `NMSource.snapshot`, `EventController.apply` |
| [hotspot_firewall.py](src/hotspot_firewall.py) | Validate the address pair and manage owned nftables and iptables objects | `Firewall.refresh`, `close` |
| [fixtures.py](tests/fixtures.py) | Model firewall commands and packet decisions in memory | `KernelModel` |

A network event invalidates the current authorization. The controller reads
the active profile, device and addresses. The firewall creates a blocking guard,
prepares its UFW rules and rechecks the network before publishing authorization.
A final check closes access if the network changed during the update.

### Extending the project

- **New network signal** — subscribe in `NMSource`. Test both the state change
  and subscription teardown. Keep idle connections free of recurring work.
- **New setting** — add validation and a round-trip test. If you add a source
  module, include it in `MODULES` and keep the ownership marker in its header.
  Test an upgrade from the earlier settings format.
- **Firewall change** — update the overlap check, guard, bridge, model, and
  packet checks together. Test the closed state, stale connections, foreign
  rules and interrupted updates. Cleanup must work without GI, UFW imports,
  or a readable settings file.

## Before submitting

Include a test for the behavior you changed and describe the environment you
tested. Use fictional profile identifiers, device names and addresses in examples.
Keep personal network details and raw logs out of issues and pull requests.

For changes to privileged behavior, use a disposable Linux system with console
access. The unit tests simulate kernel commands. They cannot prove a real
firewall accepts the generated rules.

1. Follow the README through `check`. Verify UFW’s persistent rules are unchanged.
2. Install with a fixed phone address on a shared LAN. Confirm discovery and
   remote input, then check that the router has no exception. Repeat on a phone
   hotspot with `--peer gateway`.
3. Switch to another connection profile. Confirm the authorization sets are empty
   and the UFW jump is gone. Reconnect and repeat after an address change.
4. Stop the service and confirm closure. Start it again and confirm recovery.
5. Remove it. Compare UFW policy with the baseline and check that the helper’s
   table, chain, systemd unit and installed files are gone.

Contributions are licensed under [GPL-3.0-only](LICENSE).
