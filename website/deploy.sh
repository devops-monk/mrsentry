#!/bin/sh
# Build the website and publish it to the VPS. Only /var/www/mrsentry is touched; the nginx site
# (/etc/nginx/sites-available/mrsentry.devops-monk.com.conf) and its certificate are already in place.
#   sh website/deploy.sh            # host defaults to root@168.231.79.163
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
host="${MRSENTRY_SITE_HOST:-root@168.231.79.163}"
python="${PYTHON:-$here/../.venv/bin/python}"
"$python" "$here/build.py"
rsync -az --delete "$here/dist/" "$host:/var/www/mrsentry/"
ssh "$host" 'find /var/www/mrsentry -type d -exec chmod 755 {} + && find /var/www/mrsentry -type f -exec chmod 644 {} +'
curl -fsS -o /dev/null -w "https://mrsentry.devops-monk.com -> %{http_code}\n" https://mrsentry.devops-monk.com/
