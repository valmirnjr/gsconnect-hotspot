# GSConnect Network Helper

Use this if UFW blocks phone discovery or remote input on a trusted local
network. The helper allows one phone on a selected NetworkManager connection
and closes access when you leave it.

## Requirements

- **Phone** — [KDE Connect for Android](https://kdeconnect.kde.org/download.html).
- **Computer** — Ubuntu Desktop with GNOME, [GSConnect](https://extensions.gnome.org/extension/1319/gsconnect/), NetworkManager, systemd and active UFW.
- **Network** — Both devices share an IPv4 subnet and can reach each other.
  The computer can use Wi-Fi or Ethernet.

Ubuntu Desktop is the target distribution. Live testing is pending.

## Setup

Connect both devices. From the repository root, run

```sh
sudo apt install python3 python3-gi gir1.2-nm-1.0 ufw nftables iptables iproute2 util-linux
sudo ufw status numbered
nmcli -f NAME,UUID,TYPE,DEVICE connection show --active
```

If UFW is inactive, stop here. Use the `DEVICE` and `UUID` from the active
connection that reaches the phone.

| Network | Set `PEER` to |
| --- | --- |
| Shared Wi-Fi or wired LAN | The phone’s IPv4 address from its Wi-Fi settings. Reserve that address on the router to prevent reassignment. |
| Phone provides the hotspot | `gateway` to follow the phone’s private gateway address automatically. |

Replace the placeholders with your values and run the compatibility check.

```sh
DEVICE='<DEVICE>'
PROFILE='<UUID>'
PEER='<phone IPv4 address or gateway>'
sudo /usr/bin/python3 -B src/hotspot_access.py check --interface "$DEVICE" --profile "$PROFILE" --peer "$PEER"
```

**Installing blocks TCP 1716–1764 and UDP 1716 on other networks using that
adapter.** If the check passes, install in the same terminal.

```sh
sudo /usr/bin/python3 -B src/hotspot_access.py install --interface "$DEVICE" --profile "$PROFILE" --peer "$PEER"
sudo /usr/local/sbin/gsconnect-hotspot status
```

Expect three `True` flags on the selected network and three `False` flags after
disconnecting. Pair the devices and try **Remote Input** in KDE Connect.

The service starts at boot and tracks the computer’s address. Repeat setup
if the profile, adapter or configured phone address changes.

## Controls

Access has no timeout. If the service fails, check the logs.

```sh
journalctl -u gsconnect-hotspot.service -b -n 50
```

To uninstall, run `sudo /usr/local/sbin/gsconnect-hotspot remove`.

[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [GPL-3.0-only](LICENSE)
