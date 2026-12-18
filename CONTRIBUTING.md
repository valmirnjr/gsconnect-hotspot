# Contributing to GSConnect Network Helper

## Advanced setup

For non-interactive use and JSON reports, see the [CLI reference](docs/cli-reference.md).
The lower-level commands below also support manual preflight checks.

For scripted installations, set `DEVICE` and `PROFILE` to the interface and
UUID shown by `nmcli -f NAME,UUID,DEVICE connection show --active`. Set `PEER`
to the phone’s IPv4 address or use `gateway` only for a phone hotspot.

```sh
sudo /usr/bin/python3 -EsB src/hotspot_access.py check --interface "$DEVICE" --profile "$PROFILE" --peer "$PEER"
sudo /usr/bin/python3 -EsB src/hotspot_access.py install --interface "$DEVICE" --profile "$PROFILE" --peer "$PEER"
```

`check` tests packets in an isolated network namespace. Installation repeats
the checks before changing host firewall rules. Source installations copy
code into `/usr/local/lib/gsconnect-hotspot`. Use `gsconnect-helper remove`
before switching installation methods.

## Building the Ubuntu package

Run `./packaging/build-deb.sh` with `dpkg-deb` installed. The resulting
architecture-independent package is in `dist/`. Installing it provides the
command and a terminal launcher. Configuration creates the systemd service
and root-only `/etc/gsconnect-helper.conf`. Removing the package runs cleanup
for that installation only. Never include generated settings in an archive.

## Running tests

Start with the [setup requirements](README.md#requirements). The tests use the system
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
| [helper_automation.py](src/helper_automation.py) | JSON, diagnostics, dry runs and exit codes | `dispatch` |
| [helper_cli.py](src/helper_cli.py) | Discover networks, guide setup and dispatch management commands | `configure` |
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

1. Run the advanced `check` command. Verify UFW’s persistent rules are unchanged.
2. Install with a fixed phone address on a shared LAN. Confirm discovery and
   remote input, then check that the router has no exception. Repeat on a phone
   hotspot with `--peer gateway`.
3. Switch to another connection profile. Confirm the authorization sets are empty
   and the UFW jump is gone. Reconnect and repeat after an address change.
4. Stop the service and confirm closure. Start it again and confirm recovery.
5. Remove it. Compare UFW policy with the baseline and check that the helper’s
   table, chain, systemd unit and installed files are gone.
6. Repeat with the other installation method. On a packaged install, also
   verify that APT removal cleans up an active service.

Contributions are licensed under [GPL-3.0-only](LICENSE).
