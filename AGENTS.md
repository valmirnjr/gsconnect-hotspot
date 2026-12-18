# Working on GSConnect Network Helper

This repository contains the Linux firewall helper. GSConnect and KDE Connect
handle pairing and input. Keep the public README generic. Use fictional profiles
and addresses in tests, and keep configuration files and raw logs out of Git.

## Routine checks

Run from the repository root using the system Python for GI, libnm and UFW.

```sh
PYTHONPATH=src /usr/bin/python3 -B -m unittest discover -s tests
ruff check src tests
ruff format --check src tests
./packaging/build-deb.sh
```

The tests use temporary paths and an in-memory firewall. They need no sudo.
For a manual installation test use the [disposable-system checklist](CONTRIBUTING.md#before-submitting).
Running the installer or package removal against a working desktop can change
its live service and firewall.

See the [architecture](docs/architecture.md), [CLI contract](docs/cli-reference.md)
and [diagnostic guide](docs/troubleshooting.md) for operational details.

## Changes that cross modules

- Start at `src/helper_cli.py` for user commands and `src/hotspot_access.py`
  for the privileged lifecycle. Keep automated output free of prompts, raw
  subprocess errors, addresses, network names and UUIDs.
- Add runtime modules to both `MODULES` and `packaging/build-deb.sh`. Keep
  the ownership marker in the first three lines. Package removal must leave
  source installations alone.
- Network changes must close old access before authorizing a new peer.
  Match both the interface and active profile. Only use gateway mode when
  explicitly selected for a phone hotspot. Never widen a single peer to a subnet.
- Keep ownership checks, the isolated kernel preflight and the systemd
  post-exit cleanup. Cleanup must still work without GI, UFW imports or settings.
  Do not flush unrelated firewall rules or enable UFW automatically.
- When changing a command, update its help, tests and reference together.
  See [Contributing](CONTRIBUTING.md) for the module map and package layout.
