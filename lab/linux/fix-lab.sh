#!/usr/bin/env bash
# Pass two of the demo: apply some of VERA's generated fixes, so the next scan can verify them.
# R21 is deliberately "marked remediated" in VERA without being fixed, to show Verification failed.
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "Run as root."; exit 1; }
chmod o-w /srv/shared                      # R01
chmod 750 /home/sarah                      # R23
rm -f /dev/shm/.k                          # R19 (one of two)
setcap -r /usr/local/bin/py3               # R16
setfacl -x u:sarah /srv/hr                 # R06 (sarah now gets in through group hr)
echo "-w /srv/finance/payroll -p wa -k vera-payroll" >> /etc/audit/rules.d/vera-lab.rules
command -v auditctl >/dev/null && auditctl -w /srv/finance/payroll -p wa -k vera-payroll >/dev/null 2>&1   # R13
echo "fixes applied"
gpasswd -d oldtemp finance >/dev/null 2>&1 || true   # access review decided Remove for oldtemp on payroll
