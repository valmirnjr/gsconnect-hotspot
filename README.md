# GSConnect Network Helper

Use this when UFW blocks phone discovery or remote input. The helper allows
one phone on a trusted network and closes access when the computer leaves it.

## Requirements

- **Phone** — [KDE Connect for Android](https://kdeconnect.kde.org/download.html).
- **Computer** — Ubuntu Desktop with GNOME, [GSConnect](https://extensions.gnome.org/extension/1319/gsconnect/), NetworkManager, systemd and active UFW.
- Both devices must be able to reach each other on the same IPv4 subnet.

## Setup

Connect both devices, then choose one installation method.

- **Ubuntu package** — Open the `.deb` in your software installer. Once installed,
  launch **GSConnect Network Helper** from the apps menu or run `gsconnect-helper configure`.
- **Source download** — Extract the archive, open a terminal in the project folder
  and run `./install.sh`. It offers to install missing system packages.

Select the computer’s network if prompted. Choose how your phone connects.

| Connection | What to enter |
| --- | --- |
| Phone provides the hotspot | Choose the hotspot option. The helper detects the phone’s address. |
| Shared Wi-Fi or Ethernet | Enter the phone’s IPv4 address from its Wi-Fi settings. Reserve it on the router to prevent reassignment. |

Review the selection and confirm. Setup checks compatibility, enables the service
at boot and verifies firewall access. Pair the devices and try **Remote Input**
in KDE Connect.

> UFW must already be active. The helper blocks TCP 1716–1764 and UDP 1716 on
> other networks using the selected adapter. Access has no automatic timeout.

## Controls

Run `gsconnect-helper doctor` to diagnose setup problems. For automation, see
the [CLI reference](docs/cli-reference.md) for JSON reports and dry runs.

| Task | Command |
| --- | --- |
| Check access or read logs | `gsconnect-helper status` or `gsconnect-helper logs` |
| Change network or phone address | `gsconnect-helper configure` |
| Pause until resumed or rebooted | `gsconnect-helper pause` |
| Resume | `gsconnect-helper resume` |
| Uninstall the Ubuntu package | `sudo apt remove gsconnect-helper` |
| Uninstall a source installation | `gsconnect-helper remove` or `./uninstall.sh` |

Live testing is pending. [Advanced setup and development](CONTRIBUTING.md) · [Security](SECURITY.md) · [GPL-3.0-only](LICENSE)
