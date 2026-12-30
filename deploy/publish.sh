#!/bin/sh
# Push the public report to a second repository. Run by honeypot-publish.timer.
# The deploy key here can write to that repository only, never to the code.
set -eu
state=/var/lib/honeypot-live
repo=$state/repo
export GIT_SSH_COMMAND="ssh -i $state/key -o IdentitiesOnly=yes -o UserKnownHostsFile=$state/known_hosts -o StrictHostKeyChecking=yes"

# Whoever logs in over SSH with a key is the owner: leave their tests out.
# Anchored at the start: anyone can put this text later in a line of the SSH log.
journalctl -u ssh -o cat --no-pager | sed -n 's/^Accepted publickey for [^ ]* from \([0-9a-f.:]*\) port [0-9]* ssh2.*/\1/p' \
    | cat - "$state/owner-ips" 2>/dev/null | sort -u > "$state/owner-ips.new"
mv "$state/owner-ips.new" "$state/owner-ips"

if [ ! -d "$repo/.git" ]; then
    git init -q -b main "$repo"
    git -C "$repo" remote add origin "$(cat "$state/remote")"
fi

{
    echo "Live data from [http-honeypot](https://github.com/eduardoklein/http-honeypot), updated every hour."
    echo "Source addresses are cut to their network. Request bodies and headers are not listed."
    echo
    PYTHONDONTWRITEBYTECODE=1 python3 /opt/honeypot/report.py --recent 20 --exclude "$state/owner-ips" /var/log/honeypot/requests.jsonl*
} > "$state/report.md"
mv "$state/report.md" "$repo/README.md"

git -C "$repo" add README.md
git -C "$repo" diff --cached --quiet || git -C "$repo" -c user.name=honeypot \
    -c user.email=14783097+eduardoklein@users.noreply.github.com commit -qm "Update report"
git -C "$repo" push -q origin main
