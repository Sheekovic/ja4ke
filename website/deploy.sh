#!/usr/bin/env bash
# Builds ja4ke.com and uploads it over SSH, after backing up what is live.
#
#   JA4KE_SSH="-p PORT user@host" website/deploy.sh
#
# The server is not stored here: pass it in JA4KE_SSH. The site goes to
# ~/domains/ja4ke.com/public_html; the old copy to ~/backups/ja4ke.com-<time>.
# public_html/capture (the capture.ja4ke.com subdomain) is left alone.
set -euo pipefail
: "${JA4KE_SSH:?set JA4KE_SSH, e.g. JA4KE_SSH=\"-p 22 user@host\"}"
here="$(cd "$(dirname "$0")" && pwd)"
python="${PYTHON:-python}"

"$python" "$here/build.py"
# shellcheck disable=SC2086
ssh -o BatchMode=yes $JA4KE_SSH 'set -e
  live=~/domains/ja4ke.com/public_html
  backup=~/backups/ja4ke.com-$(date +%Y%m%d-%H%M%S)
  mkdir -p "$backup" && cp -a "$live/." "$backup/"
  # Subdomain folders live inside public_html (capture/ is capture.ja4ke.com):
  # keep every top-level folder the build does not make.
  find "$live" -mindepth 1 -maxdepth 1 ! -name capture -exec rm -rf {} +
  echo "backed up to $backup"'
# shellcheck disable=SC2086
tar -C "$here/dist" -cf - . | ssh -o BatchMode=yes $JA4KE_SSH 'tar -C ~/domains/ja4ke.com/public_html -xf -'
curl -fsS -o /dev/null -w "https://ja4ke.com/ %{http_code}\n" https://ja4ke.com/
