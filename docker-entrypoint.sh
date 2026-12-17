#!/bin/sh
# VulnScope Pro container entrypoint.
#
# 1) Bind Apache to the port provided by the platform (Render sets PORT=10000).
#    Local `docker run` keeps using port 80 unless PORT is set explicitly.
# 2) Keep Nmap executable on hardened container runtimes. The image grants
#    /usr/bin/nmap the NET_RAW file capability for SYN scans, but some runtimes
#    (including Render) drop CAP_NET_RAW from the container bounding set. In
#    that case execve() fails with EPERM, so Nmap appears "not installed".
#    Probe it at startup and strip the file capability when needed; Nmap then
#    runs unprivileged and uses TCP connect scans, which still support service
#    detection and NSE.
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

NMAP_BIN="$(command -v nmap 2>/dev/null || true)"
if [ -n "$NMAP_BIN" ] && ! "$NMAP_BIN" --version >/dev/null 2>&1; then
    if [ "$(id -u)" = "0" ] && command -v setcap >/dev/null 2>&1; then
        setcap -r "$NMAP_BIN" 2>/dev/null || true
    fi
    if "$NMAP_BIN" --version >/dev/null 2>&1; then
        echo "vulnscope-entrypoint: CAP_NET_RAW is unavailable; stripped Nmap file capabilities (TCP connect scans will be used)." >&2
    elif [ "$(id -u)" = "0" ] && [ "$NMAP_BIN" != "/usr/local/bin/nmap" ] \
        && cp "$NMAP_BIN" /usr/local/bin/nmap 2>/dev/null; then
        # Some hardened runtimes also drop CAP_SETFCAP, so removing the
        # security.capability xattr fails. A plain copy does not carry the
        # xattr and is picked up by the engine's binary probe.
        chmod 0755 /usr/local/bin/nmap 2>/dev/null || true
        if /usr/local/bin/nmap --version >/dev/null 2>&1; then
            echo "vulnscope-entrypoint: could not strip Nmap capabilities; installed a capability-free copy at /usr/local/bin/nmap (TCP connect scans will be used)." >&2
        else
            rm -f /usr/local/bin/nmap 2>/dev/null || true
            echo "vulnscope-entrypoint: warning: nmap is installed at $NMAP_BIN but cannot be executed." >&2
        fi
    else
        echo "vulnscope-entrypoint: warning: nmap is installed at $NMAP_BIN but cannot be executed." >&2
    fi
fi

exec "$@"
