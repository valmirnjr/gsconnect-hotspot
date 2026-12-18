#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
if [ -x /usr/local/bin/gsconnect-helper ]; then
    exec /usr/local/bin/gsconnect-helper remove
fi
echo 'No source installation found. For the Debian package, run sudo apt remove gsconnect-helper.' >&2
exit 1
