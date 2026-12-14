#!/usr/bin/env bash
# Removes everything seed-lab.sh created. Disposable VMs only.
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "Run as root."; exit 1; }
chattr -i /etc/vera-test.conf 2>/dev/null; rm -f /etc/vera-test.conf
rm -rf /srv/shared /srv/board /srv/finance /srv/hr /srv/clean /srv/exports /srv/vera-lab-classification.csv /opt/tools
rm -rf /tmp/.cache-x /dev/shm/.k /usr/local/bin/backup-helper /usr/local/bin/py3
rm -f /etc/sudoers.d/50-contractors /etc/sudoers.d/60-backup /etc/exports /etc/audit/rules.d/vera-lab.rules /etc/systemd/journald.conf.d/vera-lab.conf
sed -i '/\/opt\/tools\/bin/d' /root/.bashrc
sed -i '/vera-lab-root/d' /root/.ssh/authorized_keys 2>/dev/null
userdel toor 2>/dev/null
for u in john sarah mike oldtemp contractor1 amir beth chen dana eli svc-backup; do userdel -r "$u" 2>/dev/null; done
for g in finance payroll hr contractors; do groupdel "$g" 2>/dev/null; done
command -v auditctl >/dev/null && auditctl -D >/dev/null 2>&1
echo "lab removed"
