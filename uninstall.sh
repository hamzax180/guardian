#!/usr/bin/env bash
# Removes Guardian, every block it made, and its web firewall settings. Leaves the other sensors installed.
set -u
[ "$(id -u)" = 0 ] || { echo "Run this with sudo."; exit 1; }
[ ! -x /usr/local/bin/guardian ] || guardian disconnect  # the website forgets this server
# one by one: a unit that was never installed must not keep the others running
for unit in guardian guardian-rules.timer; do systemctl disable --now "$unit" 2>/dev/null; done
if [ -x /usr/local/bin/guardian ]; then guardian remove-firewall; guardian remove-decoys; fi
if [ -f /etc/nginx/conf.d/guardian-waf.conf ]; then rm -f /etc/nginx/conf.d/guardian-waf.conf; nginx -t && systemctl reload nginx; fi
if [ -f /etc/modsecurity/guardian.conf ]; then rm -f /etc/modsecurity/guardian.conf; apache2ctl configtest && systemctl reload apache2; fi
rm -f /etc/systemd/system/guardian.service /etc/systemd/system/guardian-rules.{service,timer} /etc/logrotate.d/guardian /usr/local/bin/guardian
systemctl daemon-reload
rm -rf /opt/guardian
echo "Guardian is removed. Kept: /etc/guardian (settings), /var/lib/guardian (history and quarantined files)."
echo "To remove the sensors too: sudo apt remove crowdsec crowdsec-firewall-bouncer-nftables suricata falco clamav trivy lynis"
