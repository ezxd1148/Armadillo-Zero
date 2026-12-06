#!/usr/bin/env bash
# Armadillo Zero installer. Run as root: ./install.sh <user>...
# Installs the agent service, the observer shell and the sshd restrictions.
# Idempotent: safe to re-run for the same or different user lists (the managed
# user set is persisted in /etc/armadillo/observed-users and unioned).
#
# Ordering: validate everything (users, binaries, staged sshd config via
# `sshd -t`), install and start the agent and confirm it is active with a live
# socket — only then touch anything auth-affecting. Shell switching is the
# last step. On any failure after an auth-affecting change, roll back: restore
# the previous login shells, undo /etc/shells and chsh changes, remove the
# sshd snippet and reload sshd.
set -euo pipefail

if [[ $# -lt 1 ]]; then
    echo "usage: $0 <user>..." >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
BIN_DIR="${REPO_DIR}/agent/zig-out/bin"
OBSERVER_BIN="/usr/local/bin/armadillo-observer"
SNIPPET="/etc/ssh/sshd_config.d/50-armadillo-zero.conf"
USERS_FILE="/etc/armadillo/observed-users"
SOCKET="/run/armadillo/observer.sock"

# 1. Validate the target users: refuse root (by name or by resolved UID) and
#    non-existent users, before changing anything.
for user in "$@"; do
    if [[ "${user}" == "root" ]]; then
        echo "install: refusing to manage root" >&2
        exit 1
    fi
    if ! id "${user}" >/dev/null 2>&1; then
        echo "install: user does not exist: ${user}" >&2
        exit 1
    fi
    if [[ "$(id -u "${user}")" -eq 0 ]]; then
        echo "install: refusing to manage UID 0 account: ${user}" >&2
        exit 1
    fi
done

# 2. Validate the binaries are present and executable.
for bin in armadillo-observer armadillo-agent; do
    if [[ ! -x "${BIN_DIR}/${bin}" ]]; then
        echo "install: missing binary: ${BIN_DIR}/${bin} (build agent/ first)" >&2
        exit 1
    fi
done

# 3. System user owning the agent, its socket and its spool.
if ! id armadillo >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /sbin/nologin armadillo
fi

# 4. Binaries and observer config (not auth-affecting).
install -d -o root -g root -m 0755 /usr/local/bin /etc/armadillo
install -o root -g root -m 0755 "${BIN_DIR}/armadillo-observer" "${BIN_DIR}/armadillo-agent" /usr/local/bin/
install -o root -g root -m 0644 "${SCRIPT_DIR}/observer.conf" /etc/armadillo/observer.conf

# 5. Preserve the managed user set across runs: union the new users into
#    /etc/armadillo/observed-users and restrict the full set via sshd.
MANAGED="$( { cat "${USERS_FILE}" 2>/dev/null || true; printf '%s\n' "$@"; } | sort -u )"
printf '%s\n' "${MANAGED}" > "${USERS_FILE}"
chmod 0644 "${USERS_FILE}"
MANAGED_CSV="$(printf '%s\n' "${MANAGED}" | paste -sd, -)"

# 6. Record the pre-install state for rollback.
PREV_USERS=()
PREV_SHELLS=()
for user in "$@"; do
    PREV_USERS+=("${user}")
    PREV_SHELLS+=("$(getent passwd "${user}" | cut -d: -f7)")
done
CHSH_MODE="$(stat -c %a /usr/bin/chsh 2>/dev/null || true)"
SNIPPET_BAK=""
if [[ -e "${SNIPPET}" ]]; then
    SNIPPET_BAK="$(mktemp)"
    cp "${SNIPPET}" "${SNIPPET_BAK}"
fi
SHELLS_HAD_OBSERVER=0
if grep -qxF "${OBSERVER_BIN}" /etc/shells 2>/dev/null; then
    SHELLS_HAD_OBSERVER=1
fi

restore_snippet() {
    if [[ -n "${SNIPPET_BAK}" ]]; then
        cp "${SNIPPET_BAK}" "${SNIPPET}"
    else
        rm -f "${SNIPPET}"
    fi
}

rollback_auth() {
    echo "install: failure — rolling back auth-affecting changes" >&2
    local i
    for i in "${!PREV_USERS[@]}"; do
        usermod -s "${PREV_SHELLS[$i]}" "${PREV_USERS[$i]}" || true
    done
    if [[ "${SHELLS_HAD_OBSERVER}" -eq 0 ]]; then
        sed -i "\#^${OBSERVER_BIN}\$#d" /etc/shells || true
    fi
    if [[ -n "${CHSH_MODE}" ]]; then
        chmod "${CHSH_MODE}" /usr/bin/chsh || true
    fi
    restore_snippet
    systemctl reload sshd || true
}

# 7. Stage the sshd restrictions, then validate the whole sshd config.
install -d -o root -g root -m 0755 /etc/ssh/sshd_config.d
cat > "${SNIPPET}" <<EOF
# Managed by Armadillo Zero deploy/install.sh. Do not edit by hand.
Match User ${MANAGED_CSV}
    PermitUserRC no
    DisableForwarding yes
EOF
if ! sshd -t; then
    echo "install: sshd -t rejected the staged config — removing snippet" >&2
    restore_snippet
    exit 1
fi

# 8. Warn about internal-sftp: subsystem sessions then bypass the observer.
if sshd -T 2>/dev/null | awk '$1 == "subsystem" && $2 == "sftp" { print $3 }' | grep -qx 'internal-sftp'; then
    echo "WARNING: sshd uses 'subsystem sftp internal-sftp'; sftp sessions bypass the" >&2
    echo "observer. Switch to the external sftp-server path, e.g." >&2
    echo "  Subsystem sftp /usr/libexec/openssh/sftp-server" >&2
fi

# 9. Install and start the agent; confirm it is active with a live socket
#    BEFORE any auth-affecting change.
install -o root -g root -m 0644 "${SCRIPT_DIR}/armadillo-agent.service" /etc/systemd/system/armadillo-agent.service
systemctl daemon-reload
systemctl enable --now armadillo-agent
for _ in $(seq 1 40); do
    if systemctl is-active --quiet armadillo-agent && [[ -S "${SOCKET}" ]]; then
        break
    fi
    sleep 0.25
done
if ! systemctl is-active --quiet armadillo-agent || [[ ! -S "${SOCKET}" ]]; then
    echo "install: armadillo-agent did not become active with ${SOCKET} — rolling back" >&2
    systemctl disable --quiet --now armadillo-agent || true
    rm -f /etc/systemd/system/armadillo-agent.service
    systemctl daemon-reload
    restore_snippet
    exit 1
fi

# 10. Auth-affecting changes, with rollback on any failure from here on.
trap rollback_auth ERR

# Validate and apply the sshd restrictions.
systemctl reload sshd

# Register the observer as a valid login shell.
if [[ "${SHELLS_HAD_OBSERVER}" -eq 0 ]]; then
    echo "${OBSERVER_BIN}" >> /etc/shells
fi

# Users must not escape the observer with chsh.
chmod u-s /usr/bin/chsh

# Switch the login shells — the last step.
for user in "$@"; do
    usermod -s "${OBSERVER_BIN}" "${user}"
done

trap - ERR
echo "install: armadillo-agent active on ${SOCKET}; observer shell set for: $*"
