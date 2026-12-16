#!/bin/sh
# Bind Apache to the port provided by the platform (Render sets PORT=10000).
# Local `docker run` keeps using port 80 unless PORT is set explicitly.
set -eu

PORT="${PORT:-80}"

if [ "$PORT" != "80" ]; then
    if [ -f /etc/apache2/ports.conf ]; then
        sed -ri "s/^Listen[[:space:]]+80[[:space:]]*$/Listen ${PORT}/" /etc/apache2/ports.conf
    fi
    if [ -f /etc/apache2/sites-available/000-default.conf ]; then
        sed -ri "s/:80>/:${PORT}>/g" /etc/apache2/sites-available/000-default.conf
    fi
fi

exec "$@"
