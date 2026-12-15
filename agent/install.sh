#!/usr/bin/env bash
set -euo pipefail
umask 077
cd -- "$(dirname -- "$0")"
if [[ $EUID -ne 0 ]]; then
    echo "Run the installer as root." >&2
    exit 1
fi
if [[ $# -ne 1 && $# -ne 3 ]]; then
    echo "Usage: bash agent/install.sh https://hub:8443 [--ca /absolute/path/to/ca.pem]" >&2
    exit 2
fi
base_url=$1
shift
ca_args=()
if [[ $# -eq 2 ]]; then
    [[ $1 == --ca && $2 == /* && -f $2 ]] || { echo "Invalid CA path." >&2; exit 2; }
    ca_args=(--ca /etc/hst-agent/ca.pem)
fi
/usr/bin/python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3,9) else 1)' || {
    echo 'Python 3.9 or later is required. Install python3 from the AlmaLinux repositories.' >&2
    exit 1
}
install -d -m 0755 /opt/hst-agent /opt/hst-agent/agent
install -d -m 0700 /etc/hst-agent /var/lib/hst-agent
if [[ -f /etc/hst-agent/config.json ]]; then
    /usr/bin/python3 -c 'import sys,json; sys.exit(json.load(open("/etc/hst-agent/config.json"))["url"].rstrip("/") != sys.argv[1].rstrip("/"))' "$base_url" || {
        echo "Agent already enrolled with a different hub." >&2
        exit 1
    }
fi
if [[ $# -eq 2 && $2 != /etc/hst-agent/ca.pem ]]; then
    install -m 0600 "$2" /etc/hst-agent/ca.pem
fi
install -m 0644 -- __init__.py adapters.py catalog.py homebackup.py inspection.py live.py logreader.py lve.py mail.py metrics.py runtime.py sitechecks.py transport.py waf.py /opt/hst-agent/agent/
install -m 0644 hst-agent.service /etc/systemd/system/hst-agent.service
cd /opt/hst-agent
if [[ ! -f /etc/hst-agent/config.json ]]; then
    /usr/bin/python3 -m agent.runtime --enroll "$base_url" "${ca_args[@]}"
fi
systemctl daemon-reload
systemctl enable hst-agent.service
systemctl restart hst-agent.service
systemctl is-active --quiet hst-agent.service
echo 'Agent started. View logs using journalctl -u hst-agent.'
