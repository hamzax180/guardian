#!/usr/bin/env bash
# Installs Guardian and its sensors on Ubuntu 22.04+ or Debian 12+. Safe to run again.
# With pipefail, "| grep -q" can fail on a match, because it stops reading early. Use "| grep ... >/dev/null".
set -uo pipefail

usage() {
  cat <<'TXT'
sudo ./install.sh [options]

  --allow-ip IP        never block this address (your own is found automatically over SSH)
  --yes                do not ask before starting
  --waf-detect-only    the web firewall reports attacks but does not stop them
  --light              small server: skip Suricata, Falco and ClamAV
  --no-waf --no-crowdsec --no-suricata --no-falco --no-clamav --no-trivy --no-lynis
TXT
}

declare -A WANT=([waf]=1 [crowdsec]=1 [suricata]=1 [falco]=1 [clamav]=1 [trivy]=1 [lynis]=1)
ALLOW=() YES=0 WAF_MODE=On
while [ $# -gt 0 ]; do
  case "$1" in
    --allow-ip) [ $# -ge 2 ] || { usage; exit 2; }; ALLOW+=("$2"); shift ;;
    --yes) YES=1 ;;
    --waf-detect-only) WAF_MODE=DetectionOnly ;;
    --light) WANT[suricata]=0 WANT[falco]=0 WANT[clamav]=0 ;;
    --no-waf|--no-crowdsec|--no-suricata|--no-falco|--no-clamav|--no-trivy|--no-lynis) WANT[${1#--no-}]=0 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1"; usage; exit 2 ;;
  esac
  shift
done

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
LOG=/var/log/guardian-install.log
NOTES=()
say()  { printf '\n\033[1m%s\033[0m\n' "$*"; }
note() { printf '   \033[33m%s\033[0m\n' "$*"; NOTES+=("$*"); }
die()  { printf '\n\033[31m%s\033[0m\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "Run this with sudo."
. /etc/os-release
case "$ID" in ubuntu) OLDEST=22.04 ;; debian) OLDEST=12 ;; *) die "This installer supports Ubuntu and Debian, not $PRETTY_NAME." ;; esac
dpkg --compare-versions "${VERSION_ID:-9999}" ge "$OLDEST" || die "This needs Ubuntu 22.04 or Debian 12, or newer. This server runs $PRETTY_NAME."
[ -d /run/systemd/system ] || die "This needs a server that runs systemd."

RAM=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)
too_small() { [ "${WANT[$1]}" = 1 ] && [ "$RAM" -lt "$2" ] && { WANT[$1]=0; note "Skipping $1: it needs about $2 MB of memory and this server has $RAM MB."; }; }
too_small suricata 1800; too_small clamav 2800; too_small falco 900
DISK=$(df -Pm /var | awk 'NR==2 {print $4}')
if [ "${WANT[trivy]}" = 1 ] && [ "$DISK" -lt 8000 ]; then WANT[trivy]=0; note "Skipping trivy: its database needs about 8 GB of free disk and this server has $DISK MB."; fi
[ "$DISK" -ge 2000 ] || die "At least 2 GB of free disk is needed on /var; this server has $DISK MB."

# Your address. sudo hides it and the newest systems no longer keep a login record, so look at the shell that sudo was typed in.
own_address() {
  local p=$$ ip
  while [ "${p:-0}" -gt 1 ]; do
    ip=$(tr '\0' '\n' 2>/dev/null <"/proc/$p/environ" | sed -n 's/^SSH_CLIENT=\([0-9a-fA-F.:]*\).*/\1/p')
    [ -n "$ip" ] && { echo "$ip"; return; }
    p=$(awk '/^PPid:/ {print $2}' "/proc/$p/status" 2>/dev/null)
  done
  who -m 2>/dev/null | sed -n 's/.*(\([0-9a-fA-F.:]*\)).*/\1/p'
}
ME=$(own_address)
[ -n "$ME" ] && ALLOW+=("$ME")

say "Guardian will be installed on $(hostname) ($PRETTY_NAME, $RAM MB memory)"
echo "   Sensors:"; for s in waf crowdsec suricata falco clamav trivy lynis; do [ "${WANT[$s]}" = 1 ] && echo "     - $s"; done
echo "   Never blocked: ${ALLOW[*]:-nobody}"
[ ${#ALLOW[@]} -gt 0 ] || [ -f /etc/guardian/guardian.toml ] || note "Your own address was not found. Add --allow-ip YOUR_IP so you cannot lock yourself out."
echo "   Full log: $LOG"
if [ $YES = 0 ]; then read -rp "   Continue? [y/N] " a </dev/tty; [[ "$a" =~ ^[Yy] ]] || exit 1; fi

: >"$LOG"; chmod 600 "$LOG"
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
run() { echo "+ $*" >>"$LOG"; "$@" >>"$LOG" 2>&1; }
# --no-remove: never let a dependency uninstall something you already run
apt_in() { run apt-get install -y --no-remove -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=300 "$@"; }

# add_repo NAME KEY_URL FINGERPRINT "SUITE LINE" - refuses a key that is not the expected one
add_repo() {
  local ring=/usr/share/keyrings/guardian-$1.gpg tmp; tmp=$(mktemp -d)
  run curl -fsSL --proto '=https' --retry 3 -m 60 "$2" -o "$tmp/key" || { rm -rf "$tmp"; return 1; }
  if ! GNUPGHOME=$tmp gpg --show-keys --with-colons "$tmp/key" 2>/dev/null | grep "^fpr:*$3:" >/dev/null; then
    rm -rf "$tmp"; note "The signing key for $1 is not the expected one, so it was not trusted."; return 1
  fi
  GNUPGHOME=$tmp gpg --batch --yes --dearmor -o "$ring" "$tmp/key" 2>>"$LOG"; chmod 644 "$ring"; rm -rf "$tmp"
  echo "deb [signed-by=$ring] $4" >"/etc/apt/sources.list.d/guardian-$1.list"
  run apt-get update -o Dir::Etc::sourcelist="sources.list.d/guardian-$1.list" -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0
}

install_agent() {
  apt_in python3-venv python3-yaml nftables iproute2 curl gnupg ca-certificates logrotate || return 1
  mkdir -p /opt/guardian /etc/guardian; chmod 755 /opt/guardian; chmod 750 /etc/guardian
  rm -rf /opt/guardian/app.new; mkdir /opt/guardian/app.new
  cp -r "$HERE/guardian" /opt/guardian/app.new/ && find /opt/guardian/app.new -name __pycache__ -prune -exec rm -rf {} +
  cp -r "$HERE/README.md" "$HERE/uninstall.sh" "$HERE/deploy/caddy-waf" "$HERE/deploy/docker-waf" /opt/guardian/
  [ -x /opt/guardian/venv/bin/python ] || run python3 -m venv /opt/guardian/venv || return 1
  run /opt/guardian/venv/bin/pip install -q --disable-pip-version-check -r "$HERE/requirements.txt" || return 1
  # not needed to run, and the copy Python bundles is old enough to have known holes
  run /opt/guardian/venv/bin/pip uninstall -q -y setuptools || true
  rm -rf /opt/guardian/app; mv /opt/guardian/app.new /opt/guardian/app
  chown -R root:root /opt/guardian; chmod -R go-w /opt/guardian
  if [ ! -f /etc/guardian/guardian.toml ]; then
    local list=""; for ip in "${ALLOW[@]}"; do list+="\"$ip\", "; done
    sed "s|@NEVER_BLOCK@|${list%, }|" "$HERE/deploy/guardian.toml" >/etc/guardian/guardian.toml
  else
    note "Kept your existing /etc/guardian/guardian.toml."
  fi
  [ -f /etc/guardian/secrets.env ] || install -m 600 /dev/null /etc/guardian/secrets.env
  cat >/usr/local/bin/guardian <<'SH'
#!/bin/sh
cd /opt/guardian/app && PYTHONDONTWRITEBYTECODE=1 exec /opt/guardian/venv/bin/python -m guardian "$@"
SH
  chmod 755 /usr/local/bin/guardian
  install -d -m 750 -o root -g adm /var/log/guardian-waf /var/log/falco
  cat >/etc/logrotate.d/guardian <<'ROT'
/var/log/guardian-waf/*.json /var/log/guardian-waf/*/*.json /var/log/guardian-app/*.json /var/log/falco/falco.json {
    daily
    maxsize 100M
    rotate 7
    missingok
    notifempty
    compress
    copytruncate
}
ROT
  install -m 644 "$HERE/deploy/guardian.service" /etc/systemd/system/guardian.service
}

waf_rules() { # shared ModSecurity settings: $1 source file, $2 audit log, $3 output
  sed -e "s/^SecRuleEngine .*/SecRuleEngine $WAF_MODE/" -e 's/^SecResponseBodyAccess .*/SecResponseBodyAccess Off/' \
      -e 's/^SecAuditLogParts .*/SecAuditLogParts ABHZ/' -e "s#^SecAuditLog .*#SecAuditLog $2#" \
      -e 's/^SecAuditLogType .*/SecAuditLogType Serial/' "$1" >"$3"
  echo "SecAuditLogFormat JSON" >>"$3"
}

waf_nginx() {
  # look in every settings file except Guardian's own, which is there when this is an update
  if nginx -T 2>/dev/null | awk '/^# configuration file / {own = /guardian-waf\.conf:/} !own && /^[ \t]*modsecurity[ \t]+on/ {found = 1} END {exit !found}'; then note "nginx already uses ModSecurity; left as it is."; return 0; fi
  nginx -t 2>>"$LOG" || { note "Your nginx settings already have an error, so the web firewall was not added. See: nginx -t"; return 1; }
  apt_in libnginx-mod-http-modsecurity modsecurity-crs || return 1
  mkdir -p /etc/guardian/waf
  waf_rules /etc/nginx/modsecurity.conf /var/log/guardian-waf/nginx.json /etc/guardian/waf/base.conf
  sed -i -e 's#^SecUnicodeMapFile unicode.mapping#SecUnicodeMapFile /etc/nginx/unicode.mapping#' \
         -e 's/^SecRequestBodyLimitAction .*/SecRequestBodyLimitAction ProcessPartial/' /etc/guardian/waf/base.conf
  # On nginx the firewall needs about 12 times a request's size in memory, so its 13 MB limit stays.
  # A bigger file upload looks cut off to it, which must not refuse the upload.
  cat >>/etc/guardian/waf/base.conf <<'CONF'
SecRule REQUEST_HEADERS:Content-Length "@rx ^[0-9]{8,}$" "id:13107,phase:1,pass,nolog,t:none,chain"
SecRule REQUEST_HEADERS:Content-Type "@beginsWith multipart/form-data" "t:none,t:lowercase,ctl:ruleRemoveById=200002,ctl:ruleRemoveById=200003,ctl:ruleRemoveById=200004"
CONF
  if nginx -T 2>/dev/null | grep -iE '^\s*client_max_body_size\s+(0|1[4-9]m|[2-9][0-9]m|[0-9]{3,}m|[0-9]+g|[0-9]{5,}k|[0-9]{8,})\s*;' >/dev/null; then
    note "Your nginx accepts uploads over 13 MB. The web firewall lets those through without checking the form fields sent with them. If you do not need such uploads, set client_max_body_size to 13m."
  fi
  cat >/etc/guardian/waf/nginx.conf <<'CONF'
Include /etc/guardian/waf/base.conf
Include /etc/modsecurity/crs/crs-setup.conf
Include /etc/modsecurity/crs/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf
Include /usr/share/modsecurity-crs/rules/*.conf
Include /etc/modsecurity/crs/RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf
CONF
  printf 'modsecurity on;\nmodsecurity_rules_file /etc/guardian/waf/nginx.conf;\n' >/etc/nginx/conf.d/guardian-waf.conf
  if ! nginx -t 2>>"$LOG"; then
    rm -f /etc/nginx/conf.d/guardian-waf.conf
    nginx -t 2>>"$LOG" || run apt-get remove -y libnginx-mod-http-modsecurity
    note "nginx rejected the web firewall settings, so they were undone. Details are in $LOG."; return 1
  fi
  if systemctl is-active -q nginx; then run systemctl restart nginx; fi
}

waf_apache() {
  if [ -f /etc/modsecurity/modsecurity.conf ]; then note "Apache already has ModSecurity settings; left as they are."; return 0; fi
  apache2ctl configtest 2>>"$LOG" || { note "Your Apache settings already have an error, so the web firewall was not added."; return 1; }
  apt_in libapache2-mod-security2 modsecurity-crs || return 1
  mkdir -p /etc/guardian/waf
  waf_rules /etc/modsecurity/modsecurity.conf-recommended /var/log/guardian-waf/apache.json /etc/modsecurity/guardian.conf
  # Apache keeps big requests on disk, so 64 MB is safe. Rule 200004 is dropped because it refuses ordinary
  # photos and videos that happen to contain a line starting with two dashes.
  sed -i 's/^SecRequestBodyLimit .*/SecRequestBodyLimit 67108864/' /etc/modsecurity/guardian.conf
  echo "SecRuleRemoveById 200004" >>/etc/modsecurity/guardian.conf
  run a2enmod security2
  if ! apache2ctl configtest 2>>"$LOG"; then
    rm -f /etc/modsecurity/guardian.conf; run a2dismod security2
    note "Apache rejected the web firewall settings, so they were undone. Details are in $LOG."; return 1
  fi
  if systemctl is-active -q apache2; then run systemctl restart apache2; fi
}

install_waf() {
  local found=0 ok=0
  if command -v nginx >/dev/null;      then found=1; waf_nginx  || ok=1; fi
  if command -v apache2ctl >/dev/null; then found=1; waf_apache || ok=1; fi
  local box; box=$(docker ps --format '{{.Names}} {{.Ports}}' 2>/dev/null | grep -E ':(80|443)->' | awk '{print $1; exit}')
  if [ -n "$box" ]; then note "Your website runs in the container $box. Guardian reads its log and blocks attackers, but attacks inside forms are only stopped with the web firewall. See 'If your website runs in Docker' in /opt/guardian/README.md."
  elif [ $found = 0 ]; then note "No nginx or Apache on this server, so there is no web firewall yet."; fi
  return $ok
}

install_crowdsec() {
  if ! command -v crowdsec >/dev/null && ss -Hlnt 'sport = :8080' | grep . >/dev/null; then
    note "Skipped CrowdSec: it needs port 8080 and another program is using it. Guardian still blocks brute force itself."; return 0
  fi
  add_repo crowdsec https://packagecloud.io/crowdsec/crowdsec/gpgkey 6A89E3C2303A901A889971D3376ED5326E93CD0C \
    "https://packagecloud.io/crowdsec/crowdsec/any/ any main" || return 1
  # Ubuntu also ships a much older crowdsec
  printf 'Package: crowdsec*\nPin: release o=packagecloud.io/crowdsec/crowdsec\nPin-Priority: 1001\n' >/etc/apt/preferences.d/guardian-crowdsec
  apt_in crowdsec crowdsec-firewall-bouncer-nftables || return 1
  if [ ${#ALLOW[@]} -gt 0 ]; then
    { echo "name: guardian/owner"; echo "description: addresses that belong to the owner"; echo "whitelist:"; echo "  reason: owner"; echo "  cidr:"
      for ip in "${ALLOW[@]}"; do python3 -c 'import ipaddress,sys; print(f"    - \"{ipaddress.ip_network(sys.argv[1], strict=False)}\"")' "$ip"; done
    } >/etc/crowdsec/parsers/s02-enrich/guardian-owner.yaml
  fi
  run systemctl enable --now crowdsec crowdsec-firewall-bouncer; run systemctl restart crowdsec
}

install_suricata() {
  local dev own
  dev=$(ip route show default | awk '{print $5; exit}'); [ -n "$dev" ] || { note "No network interface with a default route was found."; return 1; }
  own=$(ip -o addr show scope global | awk '{print $4}' | cut -d/ -f1)
  apt_in suricata suricata-update || return 1
  echo "   Loading about 50,000 rules. This can take several minutes on an older system."
  # shellcheck disable=SC2086
  run /usr/bin/python3 "$HERE/deploy/suricata_config.py" "$dev" $own || return 1
  run suricata-update --suricata-conf /etc/suricata/guardian.yaml --no-test || return 1
  run suricata -T -c /etc/suricata/guardian.yaml || return 1
  mkdir -p /etc/systemd/system/suricata.service.d
  cat >/etc/systemd/system/suricata.service.d/guardian.conf <<'CONF'
[Service]
Type=forking
PIDFile=/run/suricata.pid
# version 6 on Ubuntu 22.04 needs about 3 minutes to load the rules
TimeoutStartSec=15min
ExecStart=
ExecStart=/usr/bin/suricata -D --af-packet -c /etc/suricata/guardian.yaml --pidfile /run/suricata.pid
Restart=on-failure
RestartSec=10
CONF
  install -m 644 "$HERE"/deploy/guardian-rules.{service,timer} /etc/systemd/system/
  run systemctl daemon-reload; run systemctl enable suricata guardian-rules.timer
  run systemctl start guardian-rules.timer; run systemctl restart suricata
}

install_falco() {
  mkdir -p /etc/falco/config.d /etc/falco/rules.d
  cat >/etc/falco/config.d/guardian.yaml <<'CONF'
json_output: true
file_output:
  enabled: true
  keep_alive: false
  filename: /var/log/falco/falco.json
# its status page would otherwise be open to everyone on port 8765
webserver:
  enabled: false
CONF
  add_repo falco https://falco.org/repo/falcosecurity-packages.asc 478B2FBBC75F4237B731DA4365106822B35B1B1F \
    "https://download.falco.org/packages/deb stable main" || return 1
  FALCO_FRONTEND=noninteractive FALCO_DRIVER_CHOICE=modern_ebpf apt_in falco || return 1
  # Guardian's own daily scans read the same files an intruder would
  cat >/etc/falco/rules.d/guardian.yaml <<'CONF'
- macro: user_known_read_sensitive_files_activities
  condition: (thread.cgroups contains "guardian.service")
CONF
  run falco --dry-run || { rm -f /etc/falco/rules.d/guardian.yaml; note "Falco did not accept Guardian's exception, so daily scans may raise Falco alerts."; }
  run systemctl enable falco-modern-bpf.service; run systemctl restart falco-modern-bpf.service
  sleep 3; systemctl is-active -q falco-modern-bpf.service && return 0
  run systemctl disable --now falco-modern-bpf.service
  note "Falco cannot run on this server's kernel ($(uname -r)), so it was turned off."; return 1
}

install_clamav() { apt_in clamav clamav-freshclam || return 1; run systemctl enable --now clamav-freshclam; }

install_trivy() {
  # 0.69.4 to 0.69.6 were malicious (advisory GHSA-69fq-xp46-6x23)
  printf 'Package: trivy\nPin: version 0.69.4*\nPin-Priority: -1\n\nPackage: trivy\nPin: version 0.69.5*\nPin-Priority: -1\n\nPackage: trivy\nPin: version 0.69.6*\nPin-Priority: -1\n' >/etc/apt/preferences.d/guardian-trivy
  add_repo trivy https://get.trivy.dev/deb/public.key 825AD9036F7C850E6A6FED4935B8ACA44FD9CA9F \
    "https://get.trivy.dev/deb generic main" || return 1
  apt_in trivy
}

install_lynis() { apt_in lynis; }

say "Installing the agent"
# finish packages that were cut off, for example when the connection dropped during an earlier try; apt refuses to work until then
run dpkg --force-confold --configure -a || true
run apt-get update || die "apt-get update failed. See $LOG."
command -v python3 >/dev/null || apt_in python3
python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>>"$LOG" || die "Python 3.10 or newer is needed. See $LOG."
for ip in "${ALLOW[@]}"; do
  python3 -c 'import ipaddress,sys; ipaddress.ip_network(sys.argv[1], strict=False)' "$ip" 2>/dev/null || die "Not an IP address: $ip"
done
install_agent || die "The agent could not be installed. See $LOG."
FAILED=()
for s in waf crowdsec suricata falco clamav trivy lynis; do
  [ "${WANT[$s]}" = 1 ] || continue
  say "Installing $s"
  # Debian 12 dropped it; its backports still have a copy, but an old one that gets no security fixes
  if [ $s = suricata ] && ! LC_ALL=C apt-cache policy suricata | grep 'Candidate: [0-9]' >/dev/null; then
    note "Skipping suricata: $PRETTY_NAME does not offer it any more. Everything else works. Debian 13 has it."; continue
  fi
  if "install_$s"; then echo "   done"; else FAILED+=("$s"); note "$s was not installed. The rest carries on without it."; fi
done

say "Starting Guardian"
run systemctl daemon-reload; run systemctl enable guardian
run systemctl restart guardian || { journalctl -u guardian -n 20 --no-pager; die "Guardian did not start."; }
sleep 3
guardian doctor || true
if [ ${#NOTES[@]} -gt 0 ]; then say "Please read"; printf '   - %s\n' "${NOTES[@]}"; fi
say "Installed. Next: sudo guardian setup    (connects Telegram and the AI)"
echo "Then: sudo guardian dashboard     (how to open the private web page)"
[ ${#FAILED[@]} -eq 0 ]
