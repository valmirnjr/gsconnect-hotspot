# CLI reference

Use `gsconnect-helper` after installation. To run the same commands from a
checkout, replace it with `/usr/bin/python3 -EsB src/helper_cli.py`. The source
installer also accepts configuration options directly after `./install.sh`.

## Inspect and preview

```sh
gsconnect-helper doctor --json
gsconnect-helper status --json
gsconnect-helper configure --dry-run --json \
  --interface "$DEVICE" --profile "$PROFILE" --peer "$PEER"
```

- `doctor` checks required tools and Python bindings, UFW status, the selected
  network, peer subnet, service and runtime firewall. It reports `healthy`,
  `issues` and `suggested_action`. A peer marked `on_link` has a compatible
  IPv4 address. Reachability and KDE Connect pairing remain untested.
- `status` reports whether settings exist. For a configured installation
  it returns the service state and `allowed`, `closed` or `unverified` access.
  The value `unexpected` indicates a mismatch between active rules and the selected peer.
  A successful status query can describe a paused or failed service.
- `--dry-run` previews `configure`, `pause`, `resume` or `remove`. It skips file
  writes, locks, package installation, service changes and kernel packet tests.
  Configuration previews validate the live profile and subnet. Check
  `deferred_checks` before applying. A null `would_change` means the current
  settings require privileges to compare. Review `replaces_service` carefully.

Obtain `DEVICE` and `PROFILE` from the same row of
`nmcli -f NAME,UUID,DEVICE connection show --active`. Use the interface as
`DEVICE` and its connection UUID as `PROFILE`. Set `PEER` to the phone’s
IPv4 address on a shared network. Only set it to `gateway` when the phone
provides the hotspot. Never infer this choice from a default route.

## Unattended changes

`--json` implies `--non-interactive`. Both modes skip prompts, automatic
dependency installation and sudo. Run privileged operations from an
authorized root context. Non-root diagnostics can return partial results.
The following command applies changes. Review the preview first.

```sh
gsconnect-helper configure --non-interactive --json \
  --interface "$DEVICE" --profile "$PROFILE" --peer "$PEER"
```

The helper repeats preflight checks under the administration lock. It skips
rewriting files and restarting an identical, enabled, active installation
with verified access. A successful response includes `changed` and the code
`CONFIGURED` or `UNCHANGED`. Applying configuration restarts a paused service.

| Command | Effect |
| --- | --- |
| `gsconnect-helper pause --json` | Stop the service and close access until resumed or rebooted. |
| `gsconnect-helper resume --json` | Start the configured service. |
| `gsconnect-helper remove --dry-run --json` | Preview removal. |
| `gsconnect-helper remove --yes --json` | Remove managed settings, service and rules. Source installs also remove the local executables. |

Use APT to uninstall the Debian package itself. `logs` is a human-only command
because journal entries can contain private information.

## Result format

With `--json`, commands return one JSON object on stdout, including on errors.
Help stays plain text. Each report has `schema_version` (currently `1`), `ok`,
`code` and `exit_code`. Read the result even when the process exits nonzero.
Tools invoking the helper may have their own error output.

| Exit | Meaning | Typical codes |
| --- | --- | --- |
| 0 | The requested operation completed | `STATUS`, `NOT_CONFIGURED` for status, `PREVIEW`, `HEALTHY`, `UNCHANGED` |
| 1 | Unexpected runtime failure | `TIMEOUT`, `OPERATION_FAILED` |
| 2 | Invalid or incomplete input | `INVALID_ARGUMENTS`, `NETWORK_ARGUMENTS_REQUIRED`, `INVALID_NETWORK_SETTINGS`, `CONFIRMATION_REQUIRED` |
| 3 | Further inspection or the requested operation requires root | `ROOT_REQUIRED` or `ISSUES_FOUND` with only `ROOT_REQUIRED` |
| 4 | A check failed or the requested action is blocked | `ISSUES_FOUND`, `PROFILE_INACTIVE`, `PEER_OFF_LINK`, `BUSY`, `POLICY_CONFLICT`, `VERIFICATION_FAILED` |

A failed apply can leave an installed service. Inspect status and the
[diagnostic guidance](troubleshooting.md) before retrying.
