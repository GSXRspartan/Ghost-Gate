#!/usr/bin/env bash
# Installs /tmp/ggbp1-routing.js.new as the Lab asset of the isolated GGBP-1 staging bridge
# (ghost-gate-labs-ggbp1.service). Run on the VPS after uploading the file:
#
#   scp -i ~/.ssh/ghostgate_vps web/lab/ggbp1-routing.js ubuntu@40.160.90.9:/tmp/ggbp1-routing.js.new
#   scp -i ~/.ssh/ghostgate_vps scripts/deploy-labs-ggbp1-asset.sh ubuntu@40.160.90.9:/tmp/
#   ssh -i ~/.ssh/ghostgate_vps ubuntu@40.160.90.9 bash /tmp/deploy-labs-ggbp1-asset.sh <sha256 of the local file>
#
# Staging only. The bridge resolves its `web/` asset directory against the unit's
# WorkingDirectory and reads Lab assets from disk per request, so no service is restarted.
# Any target outside /opt/ghost-gate-labs (production lives in /opt/ghost-gate) is refused.
set -euo pipefail

UNIT=ghost-gate-labs-ggbp1.service
NEW=/tmp/ggbp1-routing.js.new
EXPECTED="${1:?usage: deploy-labs-ggbp1-asset.sh <sha256 of the local web/lab/ggbp1-routing.js>}"

[ -f "$NEW" ] || { echo "missing upload $NEW"; exit 1; }
ACTUAL="$(sha256sum "$NEW" | cut -d' ' -f1)"
[ "$ACTUAL" = "$EXPECTED" ] || { echo "upload hash mismatch: $ACTUAL"; exit 1; }

WD="$(systemctl show -p WorkingDirectory --value "$UNIT")"
case "$WD" in
    /opt/ghost-gate-labs|/opt/ghost-gate-labs/*) ;;
    *) echo "refusing: $UNIT WorkingDirectory is '$WD', not under /opt/ghost-gate-labs"; exit 1 ;;
esac
TARGET="$WD/web/lab/ggbp1-routing.js"
[ -f "$TARGET" ] || { echo "refusing: $TARGET does not exist"; exit 1; }

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
sudo cp -p "$TARGET" "$TARGET.bak-$STAMP"
sudo install -m "$(stat -c %a "$TARGET")" -o "$(stat -c %U "$TARGET")" -g "$(stat -c %G "$TARGET")" "$NEW" "$TARGET"
rm -f "$NEW"

echo "installed $TARGET"
echo "backup    $TARGET.bak-$STAMP"
echo "sha256    $(sha256sum "$TARGET" | cut -d' ' -f1)"
systemctl is-active ghost-gate-labs-ggbp1 ghost-gate-bridge ghost-gate-telegram ghost-gate-admin cloudflared
