# Troubleshooting

Start with `gsconnect-helper doctor`. Use `--json` for automation. Diagnose
the reported condition before applying changes.

| Finding | Next check |
| --- | --- |
| `NOT_CONFIGURED` | Run setup if this machine should use the helper. |
| `SERVICE_WITHOUT_SETTINGS` or `OTHER_INSTALLATION` | Identify the existing service and its installation method before replacing anything. Older versions may embed settings in the program. |
| `ROOT_REQUIRED` | An authorized administrator can repeat the check. Limited results leave privileged fields unknown. |
| `MISSING_DEPENDENCY` | Inspect `missing` when present. Use the interactive installer or your package manager to resolve dependencies. |
| `UFW_INACTIVE` or `POLICY_CONFLICT` | Review `sudo ufw status numbered` and the existing firewall policy. Preserve unrelated rules. |
| `PROFILE_INACTIVE` | Check the active interface and profile. Access should close away from the chosen network. |
| `PEER_OFF_LINK` | Verify the phone’s current address and subnet. Use gateway mode only for a phone hotspot. |
| `SERVICE_INACTIVE` | If intentionally paused, leave it paused. Otherwise inspect the logs before resuming. |
| `UNEXPECTED_ACCESS` | Disconnect from the network, pause the service and verify closure. Authorization has no timer. |
| `ACCESS_CLOSED`, `ACCESS_UNVERIFIED` or `VERIFICATION_FAILED` | Check service status and local logs. A failed activation attempts to disable the service and close access. Verify cleanup before retrying. |
| `PREFLIGHT_FAILED` | Inspect namespace support and firewall tools on the host. Keep the isolated packet check enabled. |

If the checks pass but remote input fails, verify pairing, remote input permissions
and whether the network allows communication between clients. Keep raw logs,
addresses and connection identifiers local.
