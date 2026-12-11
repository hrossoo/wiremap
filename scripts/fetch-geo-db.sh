#!/usr/bin/env bash
# Downloads the free DB-IP Lite databases Wiremap uses to name the country and network
# operator behind an internet address.
#
# This is optional. Without it Wiremap works exactly the same and simply shows no country
# or network owner. Lookups are always local: no address from your captures is ever sent
# anywhere, which is the reason for downloading a database rather than calling a service.
#
# DB-IP Lite is licensed CC BY 4.0. Wiremap shows the required attribution wherever the
# data appears.
set -euo pipefail

case "$(uname -s)" in
  Darwin) DIR="$HOME/Library/Application Support/Wiremap/geo" ;;
  *)      DIR="${XDG_DATA_HOME:-$HOME/.local/share}/wiremap/geo" ;;
esac
mkdir -p "$DIR"

MONTH="$(date -u +%Y-%m)"
BASE="https://download.db-ip.com/free"

echo "Downloading DB-IP Lite databases for ${MONTH} into:"
echo "  $DIR"
echo

for KIND in city asn; do
  FILE="dbip-${KIND}-lite-${MONTH}.mmdb.gz"
  OUT="$DIR/dbip-${KIND}-lite-${MONTH}.mmdb"
  if [ -f "$OUT" ]; then
    echo "  ${KIND}: already present, skipping"
    continue
  fi
  echo "  ${KIND}: fetching ${FILE}"
  if curl -fSL --retry 3 -o "$OUT.gz" "${BASE}/${FILE}"; then
    gunzip -f "$OUT.gz"
    echo "  ${KIND}: done"
  else
    rm -f "$OUT.gz"
    echo "  ${KIND}: not available for ${MONTH}." >&2
    echo "    DB-IP publishes a new file each month and removes old ones." >&2
    echo "    Check https://db-ip.com/db/download/ip-to-${KIND}-lite for the current one," >&2
    echo "    then put the .mmdb in the directory above." >&2
  fi
done

echo
echo "Restart Wiremap to pick them up."
