#!/bin/sh
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
dest=${1:-"$HOME/kurusetra"}
if [ -e "$dest" ] || [ -L "$dest" ]; then
  printf 'Destination already exists: %s\nNo files overwritten. Choose another destination.\n' "$dest" >&2
  exit 1
fi
command -v python3 >/dev/null
python3 -c 'import sys; assert sys.version_info >= (3,10), "Python 3.10+ required"'
umask 077
parent=$(dirname -- "$dest")
mkdir -p -- "$parent"
tmp=$(mktemp -d "$parent/.kurusetra-install.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
cp -- "$src/kw" "$src/install.sh" "$src/README.md" "$tmp/"
cp -R -- "$src/kurusetra" "$src/docs" "$src/examples" "$src/tests" "$tmp/"
chmod 755 "$tmp/kw" "$tmp/install.sh"
find "$tmp" -type d -name __pycache__ -prune -exec rm -rf -- {} +
# mv -T -n never replaces an existing directory (GNU coreutils on Fedora/Ubuntu).
mv -T -n -- "$tmp" "$dest"
if [ -d "$tmp" ]; then
  echo "Destination appeared during install; no files overwritten." >&2
  exit 1
fi
trap - EXIT HUP INT TERM
printf 'Installed: %s\n' "$dest"
"$dest/kw" --version
