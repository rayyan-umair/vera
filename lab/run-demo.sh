#!/usr/bin/env bash
# The full VERA demo, end to end, on a disposable Linux VM with the lab seeded:
# pass 1 scan → classify → review → analyse → real activity → owners plan and fix → pass 2 scan → verified → evidence pack.
# The Windows lab joins as a fixture (lab/windows/seed-lab.ps1 is the real thing on a Windows VM).
set -euo pipefail
cd "$(dirname "$0")/.."
VERA=${VERA:-vera}
# the lab is a fixed script: ignore any settings saved by vera setup on this VM
export VERA_SETTINGS=none
OUT=${OUT:-demo}
DB="$OUT/vera.db"
C="--db $DB --config config"
BASE="--baseline lab/linux/baseline.build-vm.json"
SCAN=(--root / --include /dev/shm --exclude '/home/claude/**' --exclude '/root/.nuget/**' --exclude '/root/.dotnet/**'
      --exclude '/tmp/vera-oracle-*' --exclude '/tmp/vera-oracle-*/**' --exclude '/tmp/vera-tests-*' --exclude '/tmp/vera-tests-*/**')   # test leftovers
# the home folder of whoever ran sudo holds this clone and its build output: the lab seeds nothing there
[[ -n "${SUDO_USER:-}" && "$SUDO_USER" != root ]] && SCAN+=(--exclude "/home/$SUDO_USER" --exclude "/home/$SUDO_USER/**")
T="$OUT/transcripts"
mkdir -p "$OUT"; find "$OUT" -mindepth 1 -maxdepth 1 ! -name site -exec rm -rf {} +   # keep the demo site
mkdir -p "$OUT/bundles" "$T"
strip() { sed -r 's/\x1b\[[0-9;]*m//g'; }
rec() { local name=$1; shift; { echo "\$ vera ${*}"; NO_COLOR=1 $VERA "$@" 2>&1 | strip; } | tee "$T/$name.txt" | sed -n '1,400p' >/dev/null; }
id_of() { NO_COLOR=1 $VERA findings $C --status all --json | python3 -c "import json,sys; r=[f for f in json.load(sys.stdin) if f['ruleId']=='$1' and f['targetKey'].lower()==sys.argv[1].lower()]; print(r[0]['id'] if r else '')" "$2"; }

echo "== seed"; bash lab/linux/seed-lab.sh
NOW1=$(date -u +%FT%TZ)
echo "== pass 1"
rec collect-pass1 collect "${SCAN[@]}" --label "Linux lab, pass 1" --out "$OUT/bundles/lx-pass1.vbundle"
$VERA import "$OUT/bundles/lx-pass1.vbundle" $C --no-analyze
$VERA classify $C --import /srv/vera-lab-classification.csv
$VERA review $C --path /srv/finance/audit --all --decision keep --reviewer "Priya Shah (Internal Audit)" --comment "Audit workpapers: access confirmed"
rec analyze-pass1 analyze $C $BASE --host "$(hostname)"
$VERA lab import-windows-fixture $C --pass 1
$VERA review $C --host WIN-LAB-01 --path 'C:\Lab\Finance\Audit' --all --decision keep --reviewer "Priya Shah (Internal Audit)" --comment "Audit workpapers: access confirmed"
$VERA analyze $C --host WIN-LAB-01

echo "== real activity (auditd)"; bash lab/linux/activity.sh

echo "== owners plan"
H=$(hostname)
plan() { local id; id=$(id_of "$1" "$2"); [[ -n $id ]] && $VERA plan "$id" $C --owner "$3" --due "$4" --actor "$5" >/dev/null && echo "$id"; }
L1=$(plan R01 /srv/shared "Linux Platform team" 2027-01-15 "Priya Shah")
L2=$(plan R23 /home/sarah "Linux Platform team" 2027-01-15 "Priya Shah")
L3=$(plan R19 /dev/shm/.k "Security Operations" 2026-12-18 "Priya Shah")
L4=$(plan R16 /usr/local/bin/py3 "Linux Platform team" 2027-01-15 "Priya Shah")
L5=$(plan R06 /srv/hr "HR Systems" 2027-01-31 "Priya Shah")
L6=$(plan R13 /srv/finance/payroll "Security Operations" 2027-01-15 "Priya Shah")
L7=$(plan R21 /etc/vera-test.conf "Linux Platform team" 2027-01-15 "Priya Shah")
W1=$(plan R01 'C:\Lab\Shared' "Windows Infrastructure" 2027-01-15 "Priya Shah")
W2=$(plan R19 'C:\Users\Public\Libraries\updater.exe' "Security Operations" 2026-12-18 "Priya Shah")
W3=$(plan R22 'C:\Lab\HR\grievances.docx:payload.exe' "Security Operations" 2026-12-18 "Priya Shah")
W4=$(plan R06 'C:\Lab\HR' "HR Systems" 2027-01-31 "Priya Shah")
W5=$(plan R07 'C:\Lab\HR' "HR Systems" 2027-01-31 "Priya Shah")
W6=$(plan R13 'C:\Lab\Finance\Payroll' "Security Operations" 2027-01-15 "Priya Shah")
W7=$(plan R14 WIN-LAB-01 "Security Operations" 2027-01-15 "Priya Shah")
W8=$(plan R04 'smb:Shared$' "Windows Infrastructure" 2027-01-15 "Priya Shah")
W9=$(plan R08 'C:\Lab\Legal' "Legal IT" 2027-01-31 "Priya Shah")
A1=$(id_of R20 "$H"); $VERA accept "$A1" $C --justification "Separate /tmp and /dev/shm mounts are scheduled for the January rebuild" --approver "M. Okafor, CISO" --expires 2027-02-28 --actor "Priya Shah" >/dev/null
$VERA review $C --host "$H" --path /srv/finance/payroll --principal john --decision keep --reviewer "Dana Ruiz (Payroll owner)" --comment "Payroll analyst"
$VERA review $C --host "$H" --path /srv/finance/payroll --principal oldtemp --decision remove --reviewer "Dana Ruiz (Payroll owner)" --comment "Left the company in 2025"
W10=$(plan R02 'C:\Lab\Board' "Windows Infrastructure" 2026-12-31 "Priya Shah")

echo "== fixes applied (and one fix that was not)"; bash lab/linux/fix-lab.sh
for id in $L1 $L2 $L3 $L4 $L5 $L6 $L7 $W1 $W2 $W3 $W4 $W5 $W6 $W7 $W8 $W9; do $VERA remediated "$id" $C --actor "it-amir" --note "Fix applied per VERA recommendation" >/dev/null; done

echo "== pass 2"
rec collect-pass2 collect "${SCAN[@]}" --label "Linux lab, pass 2 after fixes" --out "$OUT/bundles/lx-pass2.vbundle"
rec import-pass2 import "$OUT/bundles/lx-pass2.vbundle" $C $BASE
$VERA lab import-windows-fixture $C --pass 2
rec analyze-windows-pass2 analyze $C --host WIN-LAB-01
$VERA close "$L1" $C --actor "Priya Shah" --note "Sign-off: verified by re-scan" >/dev/null
$VERA close "$W1" $C --actor "Priya Shah" --note "Sign-off: verified by re-scan" >/dev/null

echo "== evidence"
$VERA keygen --out "$OUT/vera-signing.pem" >/dev/null
rec report report $C --out "$OUT/evidence" --sign "$OUT/vera-signing.pem" --org "VERA Lab" --bundles "$OUT/bundles"
rec verify verify "$OUT/evidence" --key "$OUT/vera-signing.pub.pem"

echo "== transcripts"
rec findings findings $C --status all
rec finding-shared finding "$L1" $C
rec access-john-payroll access $C --host "$H" --account john --path /srv/finance/payroll
rec access-john-payroll-win access $C --host WIN-LAB-01 --account John --path 'C:\Lab\Finance\Payroll'
rec who-payroll who $C --host "$H" --path /srv/finance/payroll
rec discover-list discover $C --host "$H" --list
rec discover-hidden discover $C --host "$H" --query hidden-in-temp
rec discover-setuid discover $C --host "$H" --query setuid
rec discover-new discover $C --host "$H" --query exec-in-writable --new-since "$(NO_COLOR=1 $VERA scans $C | grep " $H " | awk 'NR==1{print $1}')"
rec timeline-hr timeline $C --host "$H" --path /srv/hr
rec readiness readiness $C --host "$H"
rec diff diff $C --host "$H"
rec ask-john-payroll ask can jhon write payroll $C --host "$H"
rec ask-board ask who can read the board $C --host "$H"
rec ask-root ask who can become root $C --host "$H"
rec ask-hr-changes ask what changed in /srv/hr $C --host "$H"
rec ask-win-network ask can John read Payroll over the network $C --host WIN-LAB-01
rec rules rules
rec scans scans $C
# VERA writes owner-only files (umask 077) and this ran as root: hand the demo to whoever ran sudo, so the desktop app can open it
[[ -n "${SUDO_USER:-}" && "$SUDO_USER" != root ]] && chown -R "$SUDO_USER": "$OUT"
echo "done: $OUT"
