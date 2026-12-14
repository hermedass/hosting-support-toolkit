#!/usr/bin/env bash
set -Eeuo pipefail
umask 022
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $EUID -eq 0 ]] || { echo "Run with sudo bash install.sh" >&2; exit 1; }
source /etc/os-release
case "$ID:${VERSION_ID%%.*}" in
    almalinux:9) python_bin=python3.11 ;;
    almalinux:10) python_bin=python3 ;;
    *) echo "This installer targets AlmaLinux 9 and 10." >&2; exit 1 ;;
esac
cd -- "$(dirname -- "$0")"
exec 9>/run/hosting-support-toolkit-install.lock
flock -n 9 || { echo "Another installer is running." >&2; exit 1; }
if [[ -f /etc/hosting-support-toolkit/installed ]]; then
    cat /etc/hosting-support-toolkit/installed
    systemctl --no-pager is-active hst-api.service hst-web.service
    exit
fi
for file in requirements.txt central/app.py installer/wizard.py deploy/hst-api.service web/dist/index.html; do
    [[ -s $file ]] || { echo "Incomplete release: $file is missing." >&2; exit 1; }
done
install_dir=/opt/hosting-support-toolkit
config_dir=/etc/hosting-support-toolkit
if [[ ! -f $config_dir/installer-owner ]]; then
    for target in "$install_dir" "$config_dir" /var/www/hst-panel /var/lib/hst-panel /var/lib/pgsql/hst-panel /etc/systemd/system/hst-pg.service /etc/systemd/system/hst-api.service /etc/systemd/system/hst-web.service /etc/nginx/hst-panel; do
        [[ ! -e $target && ! -L $target ]] || { echo "Installation path already exists: $target" >&2; exit 1; }
    done
    getent passwd hstpanel >/dev/null && { echo "The service user hstpanel already exists." >&2; exit 1; }
    getent group hstpanel >/dev/null && { echo "The group hstpanel already exists." >&2; exit 1; }
    install -d -m 0700 "$config_dir"
    touch "$config_dir/installer-owner"
fi
dnf install -y "$python_bin" "$python_bin-pip" nginx openssl policycoreutils-python-utils
command -v curl >/dev/null || dnf install -y curl
getent passwd hstpanel >/dev/null || useradd --system --user-group --home-dir /var/lib/hst-panel --shell /sbin/nologin hstpanel
install -d -m 0755 "$install_dir" /var/www/hst-panel
install -d -o hstpanel -g hstpanel -m 0700 /var/lib/hst-panel
cp -R central installer deploy "$install_dir/"
cp -R web/dist/. /var/www/hst-panel/
cp requirements.txt "$install_dir/"
chown -R root:root "$install_dir" /var/www/hst-panel
chmod -R u=rwX,go=rX "$install_dir" /var/www/hst-panel
"$python_bin" -m venv "$install_dir/venv"
"$install_dir/venv/bin/pip" --disable-pip-version-check install -r "$install_dir/requirements.txt"
restorecon -RF /var/www/hst-panel
exec "$install_dir/venv/bin/python" "$install_dir/installer/manager.py" "$@"

