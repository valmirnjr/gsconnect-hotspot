# Security reports

Please report suspected vulnerabilities privately to the repository owner.
If GitHub shows **Security → Report a vulnerability**, use that form.
If private reporting is unavailable, request a private contact channel in
an issue and keep the details out of the public discussion.

Include the affected commit, distribution, relevant package versions,
expected behavior and what you observed. Replace connection names, UUIDs,
addresses, hostnames and usernames with examples. Never include Wi-Fi
passwords, pairing keys or complete network profiles.

## Trust assumptions

The helper runs with administrative privileges. Use a trusted checkout and
a dedicated NetworkManager profile for a trusted network. A wired profile can
be reused across different physical networks. Avoid generic profiles that
activate wherever you plug in.

The firewall grants access by IP address. On shared networks, reserve the phone’s
address and update the configuration if it changes. Another device assigned the
same address would receive the exception, even if the phone has disconnected.
Use `--peer gateway` only when your phone provides the hotspot. GSConnect and
the phone app handle pairing and remote input permissions.

If access appears to remain open, disconnect from the network and run
`gsconnect-helper pause`. This stops the listener, clears managed access and
checks the result. Inspect the [logs](README.md#controls) if cleanup fails.
A failed cleanup requires investigation. The authorization has no automatic
timeout.
