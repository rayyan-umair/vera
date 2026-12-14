#!/usr/bin/env bash
# Generates real audited activity for the Timeline: a permission change in /srv/hr by sarah,
# a sudo run by contractor1, and an edit in /srv/board.
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "Run as root."; exit 1; }
su -s /bin/bash sarah -c 'chmod 0660 /srv/hr/grievances.docx 2>/dev/null; echo "note" >> /srv/hr/performance-reviews.docx'
su -s /bin/bash contractor1 -c 'sudo -n /usr/bin/vim --version >/dev/null 2>&1'
echo "draft agenda" >> /srv/board/minutes-2026-q4.pdf
chmod 0640 /srv/board/acquisition-shortlist.xlsx
echo "activity generated"
