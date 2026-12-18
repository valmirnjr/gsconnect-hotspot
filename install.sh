#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
cd "$(dirname "$0")"
exec /usr/bin/python3 -EsB src/helper_cli.py configure "$@"
