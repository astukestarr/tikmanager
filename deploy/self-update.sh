#!/usr/bin/env bash
# Upgrade TikManager to a released version, as root.
#   - run by tikmanager-update.service when an administrator clicks "Upgrade now" (the web app writes the wanted version
#     to /var/lib/tikmanager/update-request; tikmanager-update.path starts this script)
#   - or by hand:  sudo bash /opt/tikmanager/deploy/self-update.sh            (newest stable release)
#                  sudo bash /opt/tikmanager/deploy/self-update.sh beta       (newest release, betas included)
#                  sudo bash /opt/tikmanager/deploy/self-update.sh 1.2.3      (a specific version; 1.2.3-beta.1 for a beta)
# Versions listed as withdrawn in RELEASES.json on the repository's default branch are never installed.
# Downloads the release from the repository in TM_UPDATE_REPO (root-owned settings file only), checks it, backs up the
# current code and the database, installs it with its own deploy/update.sh, and rolls back if it doesn't start.
# Signed releases: from 4.42.0-beta.24 on, every release file has a signature (tikmanager-<version>.tar.gz.sig, made on
# the maintainer's computer by tools/sign_release.py) and is installed only if it was made by a key in the INSTALLED
# deploy/release-signers - so someone who gets into the GitHub account still can't push code to servers. By hand only,
# TM_ALLOW_UNSIGNED=1 installs an unsigned release (e.g. going back to a version from before signing).
#
# This runs as root, so it never writes into /var/lib/tikmanager (the web app's own folder, where a compromised web app
# could plant links): progress goes to /var/lib/tikmanager-update (root-owned, readable by the service) and database
# copies to /var/backups/tikmanager (root only). From the web app it reads only the version number, digits and dots.
set -euo pipefail

# run from a private copy: the code folder (and this file) is replaced during the upgrade
if [[ "${TM_SELF_COPY:-}" != 1 ]]; then
  COPY=$(mktemp /tmp/tm-self-update.XXXXXX)
  cp "$0" "$COPY"
  TM_SELF_COPY=1 exec bash "$COPY" "$@"
fi
[[ $EUID -eq 0 ]] || { echo "Run with sudo."; exit 1; }

DATA=/var/lib/tikmanager
CODE=/opt/tikmanager
PREV=/opt/tikmanager.prev
ENV=/etc/tikmanager/tikmanager.env
REQ=$DATA/update-request
STATE=/var/lib/tikmanager-update
STATUS=$STATE/status.json
BACKUPS=/var/backups/tikmanager
VER=""
FROM="?"

install -d -m 0750 -o root -g tikmanager "$STATE"
install -d -m 0700 -o root -g root "$BACKUPS"

status() {   # state, detail -> status.json (read by the web app)
  local detail=${2//\"/\'}
  local tmp
  tmp=$(mktemp "$STATE/.status.XXXXXX")
  printf '{"state":"%s","version":"%s","from":"%s","detail":"%s","at":%s}\n' "$1" "$VER" "$FROM" "$detail" "$(date +%s)" > "$tmp"
  chmod 0640 "$tmp"
  chgrp tikmanager "$tmp"
  mv -f "$tmp" "$STATUS"
  echo "[$1] $detail"
}

FROM=$(sed -n 's/^__version__ = "\(.*\)"/\1/p' "$CODE/version.py" 2>/dev/null || echo "?")
REPO=$(sed -n 's/^TM_UPDATE_REPO=//p' "$ENV" 2>/dev/null | tail -1 | tr -d '"'"'"' ')
REPO=${REPO:-astukestarr/tikmanager}
[[ "$REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || { VER="?"; status failed "TM_UPDATE_REPO is not owner/repo"; exit 1; }

# which version: argument, else the web request (a regular file only - not a link or pipe; digits, letters, dots, dashes),
# else the newest release
VER="${1:-}"
FROM_WEB=0
if [[ -z "$VER" && -f "$REQ" && ! -L "$REQ" ]]; then VER=$(timeout 5 runuser -u tikmanager -- head -c 24 -- "$REQ" 2>/dev/null | tr -dc '0-9a-z.-'); FROM_WEB=1; fi
rm -f -- "$REQ"
# version sort key: 1.2.3-beta.1 < 1.2.3-beta.2 < 1.2.3 (a release comes after its betas)
VKEY='import re,sys
def k(v):
    m = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)(?:-beta\.(\d+))?", v.strip())
    return (int(m[1]), int(m[2]), int(m[3]), 0 if m[4] else 1, int(m[4] or 0)) if m else None'
WITHDRAWN=$(curl -fsSL -H "User-Agent: TikManager-updater" "https://raw.githubusercontent.com/$REPO/HEAD/RELEASES.json" 2>/dev/null \
            | python3 -c 'import json,sys; print(" ".join(str(v).lstrip("v") for v in (json.load(sys.stdin).get("withdrawn") or [])))' 2>/dev/null || true)
all_tags() {   # every tag NAME, one per line, across all pages (GitHub returns at most 100 per page, newest first). Each
  # page's JSON is streamed to python over STDIN - never an argument or env var - so a repo with many tags can't overflow
  # ARG_MAX (the old version concatenated the JSON through env vars and died with "Argument list too long" once the repo
  # had enough tags). Only the small tag-name list is kept.
  local page=1 batch names
  while (( page <= 10 )); do
    batch=$(curl -fsSL -H "User-Agent: TikManager-updater" "https://api.github.com/repos/$REPO/tags?per_page=100&page=$page") || break
    [[ "$batch" == \[* ]] || break   # empty / non-array (rate-limited or an error object): stop paging with what we have
    names=$(printf '%s' "$batch" | python3 -c 'import json,sys; print("\n".join(str(x.get("name") or "") for x in json.load(sys.stdin)))') || break
    [[ -n "$names" ]] && printf '%s\n' "$names"
    (( $(printf '%s\n' "$names" | grep -c .) < 100 )) && break
    page=$((page + 1))
  done
  return 0
}
if [[ -z "$VER" || "$VER" == "latest" || "$VER" == "beta" ]]; then   # the highest tag (betas only when asked for), skipping withdrawn ones
  VER=$(all_tags \
        | BETA=$([[ "$VER" == "beta" ]] && echo 1 || echo 0) PULLED="$WITHDRAWN" python3 -c "$VKEY"'
import os, sys
pulled = set(os.environ["PULLED"].split())
names = [v.lstrip("v") for v in sys.stdin.read().split() if k(v)]
betas = [v for v in names if "-beta." in v]
t = [v for v in names if "-beta." not in v] + ([max(betas, key=k)] if os.environ["BETA"] == "1" and betas else [])   # newest beta only
t = [v for v in t if v not in pulled]
print(max(t, key=k) if t else "")')
fi
[[ "$VER" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-beta\.[0-9]+)?$ ]] || { status failed "No valid version to install ($VER)"; exit 1; }
if [[ "$VER" == "$FROM" ]]; then status done "Already on $VER"; exit 0; fi
if [[ " $WITHDRAWN " == *" $VER "* && "${TM_ALLOW_WITHDRAWN:-}" != 1 ]]; then
  status failed "$VER was withdrawn (RELEASES.json) - not installed"; exit 1
fi
# a beta from the web must be the newest beta - an older one was superseded (often because the newer one fixes it)
if [[ "$FROM_WEB" == 1 && "$VER" == *-beta.* ]]; then
  NEWEST=$(all_tags | python3 -c "$VKEY"'
import sys
b = [v.lstrip("v") for v in sys.stdin.read().split() if k(v) and "-beta." in v]
print(max(b, key=k) if b else "")')
  [[ -z "$NEWEST" || "$VER" == "$NEWEST" ]] || { status failed "$VER isn't the newest beta ($NEWEST) - not installed. Click Check for updates, then Upgrade now"; exit 1; }
fi
# never downgrade from the web request (an older release may have known problems); by hand, only with TM_ALLOW_DOWNGRADE=1
if [[ "$FROM" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-beta\.[0-9]+)?$ ]] \
   && python3 -c "$VKEY"'
sys.exit(0 if k(sys.argv[1]) < k(sys.argv[2]) else 1)' "$VER" "$FROM"; then
  if [[ "$FROM_WEB" == 1 || "${TM_ALLOW_DOWNGRADE:-}" != 1 ]]; then
    status failed "$VER is older than the installed $FROM - not installed"; exit 1
  fi
fi

# signed releases: the first version that was signed, and the keys this installation trusts (its own copy)
MIN_SIGNED="4.42.0-beta.24"
SIGNERS="$CODE/deploy/release-signers"
NEED_SIG=0
if [[ -f "$SIGNERS" ]] && python3 -c "$VKEY"'
sys.exit(0 if k(sys.argv[1]) >= k(sys.argv[2]) else 1)' "$VER" "$MIN_SIGNED"; then NEED_SIG=1; fi
if [[ "$NEED_SIG" == 1 && "${TM_ALLOW_UNSIGNED:-}" == 1 && "$FROM_WEB" == 0 ]]; then NEED_SIG=0; echo "TM_ALLOW_UNSIGNED=1: not checking the signature"; fi

status running "Downloading $VER from github.com/$REPO"
WORK=$(mktemp -d /tmp/tm-update.XXXXXX)
trap 'rm -rf "$WORK" "${COPY:-$0}"' EXIT
REL="https://github.com/$REPO/releases/download/v$VER/tikmanager-$VER.tar.gz"
if [[ "$NEED_SIG" == 1 ]]; then
  # only the release file: its signature is made for exactly that file
  curl -fsSL -H "User-Agent: TikManager-updater" -o "$WORK/release.tar.gz" "$REL" || { status failed "Couldn't download v$VER (is its release published?)"; exit 1; }
  if ! curl -fsSL -H "User-Agent: TikManager-updater" -o "$WORK/release.tar.gz.sig" "$REL.sig"; then
    status failed "$VER isn't signed yet - not installed. Each release is signed shortly after it's published; try again later"; exit 1
  fi
  command -v ssh-keygen >/dev/null || { status failed "ssh-keygen (openssh-client) is needed to check the release's signature: apt install openssh-client"; exit 1; }
  if ! ssh-keygen -Y verify -f "$SIGNERS" -I tikmanager-release -n tikmanager-release -s "$WORK/release.tar.gz.sig" < "$WORK/release.tar.gz" >"$WORK/sig.log" 2>&1; then
    status failed "The download of $VER isn't signed by a TikManager release key - NOT installed. Tell the maintainer; don't install it by hand"; exit 1
  fi
  echo "Signature OK: $(head -1 "$WORK/sig.log")"
# the release's download file first (GitHub counts those downloads - .github/workflows/release.yml), else the tag's archive
elif ! curl -fsSL -H "User-Agent: TikManager-updater" -o "$WORK/release.tar.gz" "$REL" \
   && ! curl -fsSL -H "User-Agent: TikManager-updater" -o "$WORK/release.tar.gz" "https://github.com/$REPO/archive/refs/tags/v$VER.tar.gz"; then
  status failed "Couldn't download v$VER (does the tag exist?)"; exit 1
fi
tar -xzf "$WORK/release.tar.gz" -C "$WORK" --no-same-owner
SRC=$(find "$WORK" -mindepth 1 -maxdepth 1 -type d | head -1)
[[ -f "$SRC/server.py" && -f "$SRC/deploy/update.sh" ]] || { status failed "The download doesn't look like TikManager"; exit 1; }
grep -q "__version__ = \"$VER\"" "$SRC/version.py" || { status failed "The download's version.py isn't $VER"; exit 1; }
python3 -c 'import sys; [compile(open(f, encoding="utf-8").read(), f, "exec") for f in sys.argv[1:]]' "$SRC"/*.py \
  || { status failed "The new version has Python errors - not installed"; exit 1; }

status running "Backing up the current version ($FROM) and the database"
rm -rf "$PREV"
cp -a "$CODE" "$PREV"
# A consistent snapshot while TikManager keeps running, done by the service's own user: it writes a compact copy into
# its OWN data folder with SQLite's online-backup API (page by page - bounded memory, and no 2 GB limit the way
# serialize() has), then streams that copy to the root-owned backup over stdout. Root still never opens a file inside
# the web app's folder - it only creates $DBCOPY (in its own root-only /var/backups) and reads the service user's stdout.
DBCOPY="$BACKUPS/backup-before-$VER.db"
TMPDB="$DATA/.backup-$VER.db"
clean_tmp() { runuser -u tikmanager -- rm -f -- "$TMPDB" "$TMPDB-wal" "$TMPDB-shm" 2>/dev/null || true; }
clean_tmp
if ! err=$(cd / && runuser -u tikmanager -- python3 -I -c \
      'import sqlite3, sys
src = sqlite3.connect("file:" + sys.argv[1] + "?mode=ro", uri=True)
dst = sqlite3.connect(sys.argv[2])
with dst:
    src.backup(dst)
dst.close(); src.close()' \
      "$DATA/tikmanager.db" "$TMPDB" 2>&1); then
  clean_tmp; status failed "Couldn't back up the database - not installed (${err##*: })"; exit 1
fi
if ! (umask 077; runuser -u tikmanager -- cat -- "$TMPDB" > "$DBCOPY") || [[ ! -s "$DBCOPY" ]]; then
  clean_tmp; rm -f -- "$DBCOPY"; status failed "Couldn't save the database backup - not installed"; exit 1
fi
clean_tmp
# keep the newest 3 (root-only folder: only this script writes names there)
find "$BACKUPS" -maxdepth 1 -type f -name 'backup-before-*.db' -printf '%T@ %p\n' | sort -rn | tail -n +4 | cut -d' ' -f2- \
  | while IFS= read -r old; do rm -f -- "$old"; done

status running "Installing $VER"
if bash "$SRC/deploy/update.sh" >"$WORK/update.log" 2>&1 && sleep 5 && systemctl is-active --quiet tikmanager; then
  status done "Upgraded from $FROM to $VER"
else
  status running "$VER didn't start - rolling back to $FROM"
  rsync -a --delete "$PREV/" "$CODE/"
  cp "$CODE/deploy/tikmanager.service" /etc/systemd/system/tikmanager.service
  systemctl daemon-reload
  systemctl restart tikmanager
  status failed "$VER didn't start; rolled back to $FROM. Details: journalctl -u tikmanager-update -u tikmanager"
  exit 1
fi
