# How network access changes

The interactive CLI discovers active IPv4 connections with NetworkManager.
The automation path takes explicit settings and returns structured reports.
Both paths use the same privileged installation logic and profile validation.

1. **Configuration** validates the interface, saved profile UUID and one peer.
   The installer checks ownership and UFW overlaps, then uses a separate network
   namespace for the packet test. The preview skips privileged checks.
2. **Service startup** loads root-only settings. The listener subscribes to
   libnm signals, evaluates the current network and signals readiness to systemd.
3. **Network changes** invalidate previous access. The selected profile must be
   active on the selected interface with a distinct, on-link phone address.
   Only explicit gateway mode follows a changing private IPv4 gateway.
4. **Firewall update** prepares a guarded iptables exception under UFW, checks
   the network again, publishes nftables sets atomically, then rechecks the
   network. Mismatches close access. The guard blocks TCP 1716–1764 and UDP
   destination 1716 on other networks using that adapter.
5. **Shutdown** clears authorization. A systemd post-exit action retries
   cleanup independently. No expiry timer backs up a failed cleanup.

The administration lock serializes installation and service management.
Event updates use a separate short-lived firewall lock. Status and diagnostics
are best-effort snapshots, so they cannot block crash cleanup.

See the [module map](../CONTRIBUTING.md#where-to-make-changes) and
[trust assumptions](../SECURITY.md#trust-assumptions).
