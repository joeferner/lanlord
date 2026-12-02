#!/usr/bin/env bash
# Refreshes data/oui.tsv, the MAC vendor list compiled into netscan, from the
# IEEE Registration Authority. Run before a release and commit the result.
set -euo pipefail
cd "$(dirname "$0")/.."

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

base=https://standards-oui.ieee.org
for file in oui/oui.csv oui28/mam.csv oui36/oui36.csv; do
  echo "downloading $base/$file" >&2
  curl --fail --silent --show-error --location --retry 3 -A "netscan-oui-update" \
    -o "$tmp/$(basename "$file")" "$base/$file"
done

cargo run --quiet --example oui_compact -- "$tmp/oui.csv" "$tmp/mam.csv" "$tmp/oui36.csv" > "$tmp/oui.tsv"
mv "$tmp/oui.tsv" data/oui.tsv
echo "updated data/oui.tsv ($(grep -vc '^#' data/oui.tsv) prefixes)" >&2
