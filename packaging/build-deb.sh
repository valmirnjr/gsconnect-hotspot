#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
umask 022
cd "$(dirname "$0")/.."
out=${1:-dist}
mkdir -p "$out"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
lib="$stage/usr/lib/gsconnect-helper"
doc="$stage/usr/share/doc/gsconnect-helper"
install -d -m 755 "$stage/DEBIAN" "$lib" "$doc" "$stage/usr/bin" "$stage/usr/share/applications"
install -m 644 packaging/control "$stage/DEBIAN/control"
install -m 755 packaging/prerm packaging/postinst "$stage/DEBIAN/"
install -m 644 packaging/gsconnect-helper.desktop "$stage/usr/share/applications/"
install -m 755 packaging/setup "$lib/"
install -m 644 src/helper_cli.py src/helper_automation.py src/hotspot_access.py src/hotspot_config.py src/hotspot_events.py src/hotspot_firewall.py "$lib/"
install -m 644 README.md SECURITY.md CONTRIBUTING.md "$doc/"
install -d -m 755 "$doc/docs"
install -m 644 docs/*.md "$doc/docs/"
install -m 644 LICENSE "$doc/copyright"
cat > "$stage/usr/bin/gsconnect-helper" <<'EOF'
#!/bin/sh
exec /usr/bin/python3 -EsB /usr/lib/gsconnect-helper/helper_cli.py "$@"
EOF
cat > "$lib/gsconnect-hotspot" <<'EOF'
#!/bin/sh
exec /usr/bin/python3 -EsB /usr/lib/gsconnect-helper/hotspot_access.py "$@"
EOF
chmod 755 "$stage" "$stage/usr/bin/gsconnect-helper" "$lib/gsconnect-hotspot"
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || echo 0)}
find "$stage" -exec touch -d "@$SOURCE_DATE_EPOCH" {} +
dpkg-deb --root-owner-group --build "$stage" "$out/"
