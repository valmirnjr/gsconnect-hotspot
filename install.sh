#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
cd "$(dirname "$0")"

# Keep the bootstrap independent of Python and its system bindings.
if [ "$#" -eq 0 ]; then
    missing=
    for package in python3 python3-gi gir1.2-nm-1.0 network-manager ufw nftables iptables iproute2 util-linux systemd; do
        state=$(/usr/bin/dpkg-query -W -f='${db:Status-Status}' "$package" 2>/dev/null || true)
        if [ "$state" != installed ]; then
            missing="$missing $package"
        fi
    done
    if [ -n "$missing" ]; then
        printf 'Missing Ubuntu packages:%s\nInstall them with APT? [y/N] ' "$missing"
        read -r answer || exit 1
        case "$answer" in
            y|Y|yes|YES|Yes) ;;
            *) echo "Setup cancelled."; exit 1 ;;
        esac
        # Names come exclusively from the fixed list above.
        set -- $missing
        if [ "$(/usr/bin/id -u)" -eq 0 ]; then
            /usr/bin/apt-get --no-remove install "$@"
        else
            /usr/bin/sudo /usr/bin/apt-get --no-remove install "$@"
        fi
        set --
    fi
fi
exec /usr/bin/python3 -EsB src/helper_cli.py configure "$@"
