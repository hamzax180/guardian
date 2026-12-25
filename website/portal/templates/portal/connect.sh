#!/usr/bin/env bash
# Installs Guardian and connects this server to {{ site }}
# Usage: curl -fsSL {{ site }}/connect.sh | sudo bash -s -- CODE [--allow-actions] [--light]
# --light is for a small server: it leaves out the parts that need a lot of memory
set -uo pipefail
SITE='{{ site }}'

main() {
  local code=${1:-}
  [ "$(id -u)" = 0 ] || { echo "Run this with sudo."; exit 1; }
  [[ "$code" =~ ^[A-Za-z0-9_-]{20,80}$ ]] || { echo "The code is missing. Copy the whole line from the website."; exit 2; }
  shift
  local light=() actions=()
  for option in "$@"; do
    case "$option" in --light) light=(--light) ;; --allow-actions) actions=(--allow-actions) ;; *) echo "Unknown option: $option"; exit 2 ;; esac
  done
  command -v curl >/dev/null && command -v tar >/dev/null || { echo "This needs curl and tar."; exit 1; }
  folder=$(mktemp -d) || exit 1  # not local: it is still needed when the script ends
  trap 'rm -rf "$folder"' EXIT
  echo "Downloading Guardian from $SITE"
  curl -fsSL --retry 3 -m 120 "$SITE/download/guardian.tar.gz" -o "$folder/guardian.tar.gz" || { echo "The download did not work. Nothing was changed."; exit 1; }
  tar -xzf "$folder/guardian.tar.gz" -C "$folder" --no-same-owner || { echo "The download is damaged. Nothing was changed."; exit 1; }
  # one missing sensor is no reason to stop; without the agent itself there is nothing to connect
  bash "$folder/guardian-agent/install.sh" --yes "${light[@]}" </dev/null
  command -v guardian >/dev/null || { echo "Guardian could not be installed, so the server is not connected."; exit 1; }
  guardian connect "$code" --site "$SITE" "${actions[@]}"
}
# only starts when the whole file has arrived
main "$@"
