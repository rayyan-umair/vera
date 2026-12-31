#!/usr/bin/env bash
# VERA Linux lab: seeds one problem per Linux rule, plus negative controls.
# Idempotent: run it again to restore the seeded state. Undo with reset-lab.sh.
# Target: a disposable Ubuntu 22.04/24.04 VM. Never run this on a real server.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Run as root on a disposable VM."; exit 1; }
command -v setfacl >/dev/null || apt-get install -y acl >/dev/null
command -v setcap  >/dev/null || apt-get install -y libcap2-bin >/dev/null

say() { printf '\033[38;2;18;128;92m■\033[0m %s\n' "$*"; }

# start from a clean slate so the script can be re-run without stacking state
chattr -i /etc/vera-test.conf 2>/dev/null || true
rm -rf /srv/shared /srv/board /srv/finance /srv/hr /srv/clean /srv/exports /opt/tools /tmp/.cache-x /dev/shm/.k

# ── accounts and groups ─────────────────────────────────────────────
for g in finance payroll hr contractors; do getent group "$g" >/dev/null || groupadd "$g"; done
mkuser() { id "$1" >/dev/null 2>&1 || useradd -m -s /bin/bash "$1"; }
for u in john sarah mike oldtemp contractor1 amir beth chen dana eli; do mkuser "$u"; done
id svc-backup >/dev/null 2>&1 || useradd -r -m -s /usr/sbin/nologin svc-backup
usermod -aG finance john; usermod -aG finance oldtemp; usermod -aG hr sarah; usermod -aG contractors contractor1
for u in amir beth chen dana eli; do usermod -aG sudo "$u"; done           # with any existing member: 6 or more -> R11
id toor >/dev/null 2>&1 || useradd -o -u 0 -g 0 -M -d /root -s /bin/bash toor   # second UID 0 -> R11
echo 'oldtemp:Retired-2025!' | chpasswd; usermod -L oldtemp                  # a real password, locked ...
install -d -m 700 -o oldtemp -g oldtemp /home/oldtemp/.ssh                 # ... but a key still logs in -> R12
echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHZlcmEtbGFiLW9sZHRlbXAta2V5LWZvci1kZW1vLTAx oldtemp@laptop" > /home/oldtemp/.ssh/authorized_keys
chown oldtemp:oldtemp /home/oldtemp/.ssh/authorized_keys; chmod 600 /home/oldtemp/.ssh/authorized_keys
install -d -m 700 /root/.ssh                                                 # root accepts a key directly -> R18
grep -q vera-lab-root /root/.ssh/authorized_keys 2>/dev/null || echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHZlcmEtbGFiLXJvb3Qta2V5LWZvci1kZW1vLW9ubHkx admin@vera-lab-root" >> /root/.ssh/authorized_keys
chmod 600 /root/.ssh/authorized_keys
say "accounts: john sarah mike oldtemp contractor1 svc-backup toor + 5 admins in sudo"

# ── /srv/shared: anyone can write, 200 subfolders below -> one R01, affected 200 ──
install -d -m 0755 /srv/shared
for i in $(seq -w 1 200); do install -d -m 0755 "/srv/shared/team-$i"; done
chmod 0777 /srv/shared
mkdir -p /etc/samba
cat > /etc/samba/smb.conf <<'EOF'
[global]
   workgroup = LAB
   map to guest = Bad User
[shared]
   path = /srv/shared
   guest ok = yes
   writable = yes
[clean]
   path = /srv/clean
   valid users = @finance
   read only = yes
EOF
install -d -m 0755 /srv/exports
echo "/srv/exports *(rw,no_root_squash,sync,no_subtree_check)" > /etc/exports    # -> R04 (NFS)
say "/srv/shared 0777 + 200 subfolders; Samba guest write; NFS export rw,no_root_squash"

# ── /srv/board (Restricted: board minutes, acquisition shortlist): readable by anyone -> R02, Critical ──
install -d -m 0755 /srv/board
for f in minutes-2026-q3.pdf minutes-2026-q4.pdf acquisition-shortlist.xlsx; do echo "board material" > "/srv/board/$f"; chmod 0644 "/srv/board/$f"; done

# ── /opt/tools/bin on root's PATH, writable by group users -> R03 ──
install -d -m 0755 /opt/tools
install -d -m 0775 -g users /opt/tools/bin
grep -q '/opt/tools/bin' /root/.bashrc || echo 'export PATH="$PATH:/opt/tools/bin"' >> /root/.bashrc

# ── /srv/finance: a default ACL that subfolders inherit ──
install -d -m 0750 -g finance /srv/finance
setfacl -m d:g:finance:rx,d:o::- /srv/finance
for d in payroll budget reports audit; do mkdir -p "/srv/finance/$d"; done
# payroll (Restricted): finance has rwx but the mask is r-x -> john can read, not write; no review -> R05; no audit rule -> R13
chmod 0770 /srv/finance/payroll
setfacl -m g:finance:rwx,m::rx /srv/finance/payroll
for f in salaries-2026.csv bonus-pool.xlsx; do echo "payroll data" > "/srv/finance/payroll/$f"; done
setfacl -m g:finance:rw,m::r /srv/finance/payroll/*.csv /srv/finance/payroll/*.xlsx
# budget (Confidential): owned by john -> R09
chown -R john /srv/finance/budget; echo "budget" > /srv/finance/budget/fy27.xlsx; chown john /srv/finance/budget/fy27.xlsx
# reports (same classification as parent): default ACL removed -> R10
setfacl -k /srv/finance/reports
# audit (Restricted, under an untagged parent): default ACL removed -> intended boundary, no R10 (negative control)
setfacl -k /srv/finance/audit; echo "audit workpapers" > /srv/finance/audit/workpapers.docx
say "/srv/finance: payroll (mask), budget (owner john), reports (default ACL removed), audit (boundary)"

# ── /srv/hr (Confidential): named users sarah and mike, then mike is deleted -> R06 sarah, R07 mike ──
install -d -m 0770 -g hr /srv/hr
echo "reviews" > /srv/hr/performance-reviews.docx; echo "cases" > /srv/hr/grievances.docx
chgrp hr /srv/hr/*.docx; chmod 0660 /srv/hr/*.docx
setfacl -m u:sarah:rwx,u:mike:rx /srv/hr
id mike >/dev/null 2>&1 && userdel -r mike 2>/dev/null || true
say "/srv/hr: named-user ACL entries; mike deleted (orphaned entry)"

# ── privilege paths ──
install -m 4755 /usr/bin/true /usr/local/bin/backup-helper                    # setuid root, no package -> R15
install -m 0755 /usr/bin/python3.12 /usr/local/bin/py3 2>/dev/null || install -m 0755 "$(readlink -f /usr/bin/python3)" /usr/local/bin/py3
setcap cap_setuid+ep /usr/local/bin/py3                                       # -> R16
echo "contractor1 ALL=(root) NOPASSWD: /usr/bin/vim" > /etc/sudoers.d/50-contractors   # -> R17
chmod 0440 /etc/sudoers.d/50-contractors
echo "svc-backup ALL=(root) NOPASSWD: /usr/bin/rsync --server --sender -logDtpre.iLsfxC . /srv/" > /etc/sudoers.d/60-backup
chmod 0440 /etc/sudoers.d/60-backup
say "setuid helper, cap_setuid on a Python copy, contractor1 NOPASSWD vim"

# ── hidden executables in writable places -> two R19 ──
install -d -m 0755 /tmp/.cache-x
install -m 0755 /usr/bin/true "/tmp/.cache-x/..."
install -m 0755 /usr/bin/true /dev/shm/.k
# ── immutable file -> R21 ──
chattr -i /etc/vera-test.conf 2>/dev/null || true
echo "# planted by the VERA lab" > /etc/vera-test.conf; chattr +i /etc/vera-test.conf
# ── home folder open to others -> R23 ──
chmod 0755 /home/sarah
say "hidden ELF in /tmp/.cache-x and /dev/shm, immutable /etc/vera-test.conf, /home/sarah 0755"

# ── logging: auditd small, journald volatile -> R14; watches for every sensitive folder except payroll -> R13 on payroll only ──
mkdir -p /etc/systemd/journald.conf.d /etc/audit/rules.d
printf '[Journal]\nStorage=volatile\n' > /etc/systemd/journald.conf.d/vera-lab.conf
cat > /etc/audit/rules.d/vera-lab.rules <<'EOF'
-w /srv/hr -p wa -k vera-hr
-w /srv/board -p wa -k vera-board
-w /srv/finance/budget -p wa -k vera-budget
-w /srv/finance/audit -p wa -k vera-audit
-w /etc/sudoers.d -p wa -k vera-sudoers
EOF
# auditd compiles rules.d into audit.rules when it starts: after a reboot that copy still holds an earlier run's fix for payroll
command -v augenrules >/dev/null && augenrules >/dev/null 2>&1 || true
if command -v auditctl >/dev/null; then
  pgrep -x auditd >/dev/null || auditd 2>/dev/null || true
  auditctl -e 1 >/dev/null 2>&1 || true
  auditctl -D >/dev/null 2>&1 || true
  grep -v '^#' /etc/audit/rules.d/vera-lab.rules | while read -r r; do [[ -n "$r" ]] && auditctl $r >/dev/null 2>&1 || true; done
fi

# ── negative controls ──
install -d -m 2770 -g finance /srv/clean
setfacl -m d:g:finance:rwx /srv/clean
echo "ok" > /srv/clean/policy.pdf; chgrp finance /srv/clean/policy.pdf; chmod 0640 /srv/clean/policy.pdf
say "negative controls: /srv/clean, /tmp 1777, package-owned setuid binaries"

cat > /srv/vera-lab-classification.csv <<'EOF'
host,path,level
,/srv/shared,Internal
,/srv/board,Restricted
,/srv/finance/payroll,Restricted
,/srv/finance/budget,Confidential
,/srv/finance/audit,Restricted
,/srv/hr,Confidential
,/srv/clean,Internal
EOF
say "lab seeded. Classification tags: /srv/vera-lab-classification.csv"
