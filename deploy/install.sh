#!/usr/bin/env bash
# Armadillo Zero installer. Run as root: ./install.sh <user>...
# Installs the agent service, the observer shell and the sshd restrictions.
# Idempotent: safe to re-run for the same or different user lists.
set -euo pipefail

if [[ $# -lt 1 ]]; then
    echo "usage: $0 <user>..." >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
BIN_DIR="${REPO_DIR}/agent/zig-out/bin"
OBSERVER_BIN="/usr/local/bin/armadillo-observer"

# 1. Validate the target users: refuse root and non-existent users.
for user in "$@"; do
    if [[ "${user}" == "root" ]]; then
        echo "install: refusing to manage root" >&2
        exit 1
    fi
    if ! id "${user}" >/dev/null 2>&1; then
        echo "install: user does not exist: ${user}" >&2
        exit 1
    fi
done

# 2. System user owning the agent, its socket and its spool.
if ! id armadillo >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /sbin/nologin armadillo
fi

# 3. Binaries and observer config.
install -d -o root -g root -m 0755 /usr/local/bin /etc/armadillo
install -o root -g root -m 0755 "${BIN_DIR}/armadillo-observer" "${BIN_DIR}/armadillo-agent" /usr/local/bin/
install -o root -g root -m 0644 "${SCRIPT_DIR}/observer.conf" /etc/armadillo/observer.conf

# 4. Register the observer as a valid login shell and switch the users to it.
touch /etc/shells
if ! grep -qxF "${OBSERVER_BIN}" /etc/shells; then
    echo "${OBSERVER_BIN}" >> /etc/shells
fi
for user in "$@"; do
    usermod -s "${OBSERVER_BIN}" "${user}"
done

# 5. Users must not escape the observer with chsh.
chmod u-s /usr/bin/chsh

# 6. sshd: deny rc files and forwarding for the managed users.
join_commas() {
    local IFS=','
    echo "$*"
}
MATCH_USERS="$(join_commas "$@")"
install -d -o root -g root -m 0755 /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/50-armadillo-zero.conf <<EOF
# Managed by Armadillo Zero deploy/install.sh. Do not edit by hand.
Match User ${MATCH_USERS}
    PermitUserRC no
    DisableForwarding yes
EOF

# 7. Warn about internal-sftp: subsystem sessions then bypass the observer.
if sshd -T 2>/dev/null | awk '$1 == "subsystem" && $2 == "sftp" { print $3 }' | grep -qx 'internal-sftp'; then
    echo "WARNING: sshd uses 'subsystem sftp internal-sftp'; sftp sessions bypass the" >&2
    echo "observer. Switch to the external sftp-server path, e.g." >&2
    echo "  Subsystem sftp /usr/libexec/openssh/sftp-server" >&2
fi

# 8. Validate sshd, reload it, and bring up the agent service.
sshd -t
systemctl reload sshd
install -o root -g root -m 0644 "${SCRIPT_DIR}/armadillo-agent.service" /etc/systemd/system/armadillo-agent.service
systemctl daemon-reload
systemctl enable --now armadillo-agent
