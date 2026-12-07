#!/usr/bin/env bash
# Armadillo Zero installer. Run as root: ./install.sh <user>...
# Installs the agent service, the observer shell and the sshd restrictions.
# Idempotent: safe to re-run for the same or different user lists (the managed
# user set is persisted in /etc/armadillo/observed-users and unioned).
#
# Transactional: everything is validated first, then one snapshot of all
# prior state is taken, and a single trap rolls back every change (files,
# unit enabled/active state, login shells, sshd snippet) on any failure,
# interrupt or termination. Shell switching is the last step.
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
CONF_FILE="/etc/armadillo/observer.conf"
UNIT_FILE="/etc/systemd/system/armadillo-agent.service"
SOCKET="/run/armadillo/observer.sock"
PAM_CHSH="/etc/pam.d/chsh"
PAM_MARK="# Armadillo Zero: only root may change login shells"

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

# 3. Snapshot all prior state before the FIRST mutation. One private dir
#    (0700 by mktemp -d), removed on every exit.
SNAP="$(mktemp -d)"
KEEP_SNAP=0  # set by rollback when a restore failed: keep the snapshot for manual recovery
trap '[[ "${KEEP_SNAP}" -eq 1 ]] || rm -rf "${SNAP}"' EXIT

# Atomic executable replacement: temp file in the same dir, then rename
# (rename never hits ETXTBSY on a running binary).
atomic_install() {  # SRC DEST
    local tmp="$(dirname "$2")/.$(basename "$2").tmp.$$"
    install -m 0755 -o root -g root "$1" "${tmp}" && mv -f "${tmp}" "$2" || { rm -f "${tmp}"; return 1; }
}

SNIPPET_WAS_PRESENT=0
if [[ -e "${SNIPPET}" ]]; then
    SNIPPET_WAS_PRESENT=1
    cp "${SNIPPET}" "${SNAP}/sshd-snippet"
fi
USERS_WAS_PRESENT=0
if [[ -e "${USERS_FILE}" ]]; then
    USERS_WAS_PRESENT=1
    cp "${USERS_FILE}" "${SNAP}/observed-users"
fi
CONF_WAS_PRESENT=0
if [[ -e "${CONF_FILE}" ]]; then
    CONF_WAS_PRESENT=1
    cp "${CONF_FILE}" "${SNAP}/observer.conf"
fi
OBS_WAS_PRESENT=0
if [[ -e /usr/local/bin/armadillo-observer ]]; then
    OBS_WAS_PRESENT=1
    cp /usr/local/bin/armadillo-observer "${SNAP}/armadillo-observer"
fi
AGENT_WAS_PRESENT=0
if [[ -e /usr/local/bin/armadillo-agent ]]; then
    AGENT_WAS_PRESENT=1
    cp /usr/local/bin/armadillo-agent "${SNAP}/armadillo-agent"
fi
ARMADILLO_WAS_PRESENT=0
if id armadillo >/dev/null 2>&1; then
    ARMADILLO_WAS_PRESENT=1
fi
UNIT_WAS_PRESENT=0
if [[ -e "${UNIT_FILE}" ]]; then
    UNIT_WAS_PRESENT=1
    cp "${UNIT_FILE}" "${SNAP}/armadillo-agent.service"
fi
UNIT_WAS_ENABLED=0
if systemctl is-enabled --quiet armadillo-agent 2>/dev/null; then
    UNIT_WAS_ENABLED=1
fi
UNIT_WAS_ACTIVE=0
if systemctl is-active --quiet armadillo-agent 2>/dev/null; then
    UNIT_WAS_ACTIVE=1
fi
PREV_USERS=()
PREV_SHELLS=()
for user in "$@"; do
    PREV_USERS+=("${user}")
    PREV_SHELLS+=("$(getent passwd "${user}" | cut -d: -f7)")
done
SHELLS_HAD_OBSERVER=0
if grep -qxF "${OBSERVER_BIN}" /etc/shells 2>/dev/null; then
    SHELLS_HAD_OBSERVER=1
fi
CHSH_MODE="$(stat -c %a /usr/bin/chsh 2>/dev/null || true)"
PAM_CHSH_WAS_PRESENT=0
if [[ -e "${PAM_CHSH}" ]]; then
    PAM_CHSH_WAS_PRESENT=1
    cp "${PAM_CHSH}" "${SNAP}/pam-chsh"
fi

# 4. ONE rollback trap covering every later step.
rollback() {
    echo "install: failure — rolling back to the pre-install snapshot" >&2
    local i
    trap - ERR INT TERM
    set +e  # one failed restore must not abort the rest
    local agent_restore_failed=0  # agent binary, unit or config not restored: don't restart it
    for i in "${!PREV_USERS[@]}"; do
        usermod -s "${PREV_SHELLS[$i]}" "${PREV_USERS[$i]}" || KEEP_SNAP=1
    done
    if [[ "${SHELLS_HAD_OBSERVER}" -eq 0 ]]; then
        if [[ -f /etc/shells ]]; then
            sed -i "\#^${OBSERVER_BIN}\$#d" /etc/shells || KEEP_SNAP=1
        fi
    fi
    if [[ -n "${CHSH_MODE}" ]]; then
        chmod "${CHSH_MODE}" /usr/bin/chsh || KEEP_SNAP=1
    fi
    rm -f "${PAM_CHSH}.armadillo.tmp"
    if [[ "${PAM_CHSH_WAS_PRESENT}" -eq 1 ]]; then
        cp "${SNAP}/pam-chsh" "${PAM_CHSH}" || KEEP_SNAP=1
    else
        rm -f "${PAM_CHSH}" || KEEP_SNAP=1
    fi
    if [[ "${SNIPPET_WAS_PRESENT}" -eq 1 ]]; then
        cp "${SNAP}/sshd-snippet" "${SNIPPET}" || KEEP_SNAP=1
    else
        rm -f "${SNIPPET}"
    fi
    if [[ "${USERS_WAS_PRESENT}" -eq 1 ]]; then
        cp "${SNAP}/observed-users" "${USERS_FILE}" || KEEP_SNAP=1
    else
        rm -f "${USERS_FILE}"
    fi
    if [[ "${CONF_WAS_PRESENT}" -eq 1 ]]; then
        cp "${SNAP}/observer.conf" "${CONF_FILE}" || { KEEP_SNAP=1; agent_restore_failed=1; }
    else
        rm -f "${CONF_FILE}"
    fi
    # Restore or remove the installed executables.
    if [[ "${OBS_WAS_PRESENT}" -eq 1 ]]; then
        atomic_install "${SNAP}/armadillo-observer" /usr/local/bin/armadillo-observer || KEEP_SNAP=1
    else
        rm -f /usr/local/bin/armadillo-observer
    fi
    if [[ "${AGENT_WAS_PRESENT}" -eq 1 ]]; then
        atomic_install "${SNAP}/armadillo-agent" /usr/local/bin/armadillo-agent || { KEEP_SNAP=1; agent_restore_failed=1; }
    else
        rm -f /usr/local/bin/armadillo-agent
    fi
    # Unit file last among the files, then reload, then service state: the
    # service only (re)starts once every artifact is back in place.
    if [[ "${UNIT_WAS_PRESENT}" -eq 1 ]]; then
        cp "${SNAP}/armadillo-agent.service" "${UNIT_FILE}" || { KEEP_SNAP=1; agent_restore_failed=1; }
    else
        if [[ -e "${UNIT_FILE}" ]]; then  # this run installed it
            systemctl disable --quiet --now armadillo-agent || KEEP_SNAP=1
        fi
        rm -f "${UNIT_FILE}"
    fi
    systemctl daemon-reload || KEEP_SNAP=1
    if [[ "${UNIT_WAS_PRESENT}" -eq 1 ]]; then
        # Never disable/stop an agent that was already enabled/active before
        # this run — restore exactly the previous service state.
        if [[ "${UNIT_WAS_ENABLED}" -eq 1 ]]; then
            systemctl enable --quiet armadillo-agent || KEEP_SNAP=1
        else
            systemctl disable --quiet armadillo-agent || KEEP_SNAP=1
        fi
        if [[ "${UNIT_WAS_ACTIVE}" -eq 1 && "${agent_restore_failed}" -eq 0 ]]; then
            systemctl restart armadillo-agent || KEEP_SNAP=1  # restart: may be running the new binary
        elif [[ "${UNIT_WAS_ACTIVE}" -eq 1 ]]; then
            echo "install: NOT restarting armadillo-agent: its binary, unit or config was not restored" >&2
        else
            systemctl stop armadillo-agent || KEEP_SNAP=1
        fi
    fi
    # Undo the service account if this run created it.
    if [[ "${ARMADILLO_WAS_PRESENT}" -eq 0 ]]; then
        userdel armadillo || true
    fi
    systemctl reload sshd || KEEP_SNAP=1
    if [[ "${KEEP_SNAP}" -eq 1 ]]; then
        echo "install: a restore FAILED; snapshot kept for manual recovery at ${SNAP}" >&2
        echo "  Manual recovery: copy back what is in ${SNAP} (absent = did not exist before):" >&2
        echo "    armadillo-observer, armadillo-agent -> /usr/local/bin/   armadillo-agent.service -> ${UNIT_FILE}" >&2
        echo "    observer.conf -> ${CONF_FILE}   observed-users -> ${USERS_FILE}" >&2
        echo "    sshd-snippet -> ${SNIPPET}   pam-chsh -> ${PAM_CHSH}" >&2
        for i in "${!PREV_USERS[@]}"; do
            echo "    usermod -s '${PREV_SHELLS[$i]}' '${PREV_USERS[$i]}'" >&2
        done
        echo "  then: systemctl daemon-reload; systemctl restart armadillo-agent; systemctl reload sshd" >&2
    fi
    exit 1
}
trap rollback ERR INT TERM

# Every failure inside the transactional block must route through rollback
# (an explicit `exit 1` would not fire bash's ERR trap).
fail() {
    echo "install: $*" >&2
    rollback
}

# 5. System user owning the agent, its socket and its spool.
if ! id armadillo >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /sbin/nologin armadillo
fi

# 6. Binaries and observer config.
install -d -o root -g root -m 0755 /usr/local/bin /etc/armadillo
atomic_install "${BIN_DIR}/armadillo-observer" /usr/local/bin/armadillo-observer
atomic_install "${BIN_DIR}/armadillo-agent" /usr/local/bin/armadillo-agent
install -o root -g root -m 0644 "${SCRIPT_DIR}/observer.conf" "${CONF_FILE}"

# 7. Persist the managed user set: union the new users into
#    /etc/armadillo/observed-users (restored on rollback) and restrict the
#    full set via sshd.
MANAGED="$( { cat "${USERS_FILE}" 2>/dev/null || true; printf '%s\n' "$@"; } | sort -u )"
printf '%s\n' "${MANAGED}" > "${USERS_FILE}"
chmod 0644 "${USERS_FILE}"
MANAGED_CSV="$(printf '%s\n' "${MANAGED}" | paste -sd, -)"

# 8. Stage the sshd restrictions, then validate the whole sshd config.
install -d -o root -g root -m 0755 /etc/ssh/sshd_config.d
cat > "${SNIPPET}" <<EOF
# Managed by Armadillo Zero deploy/install.sh. Do not edit by hand.
Match User ${MANAGED_CSV}
    PermitUserRC no
    DisableForwarding yes
EOF
if ! sshd -t; then
    fail "sshd -t rejected the staged config"
fi

# 9. Warn about internal-sftp: subsystem sessions then bypass the observer.
if sshd -T 2>/dev/null | awk '$1 == "subsystem" && $2 == "sftp" { print $3 }' | grep -qx 'internal-sftp'; then
    echo "WARNING: sshd uses 'subsystem sftp internal-sftp'; sftp sessions bypass the" >&2
    echo "observer. Switch to the external sftp-server path, e.g." >&2
    echo "  Subsystem sftp /usr/libexec/openssh/sftp-server" >&2
fi

# 10. Install and start the agent; confirm it is active with a live socket
#     BEFORE any auth-affecting change.
install -o root -g root -m 0644 "${SCRIPT_DIR}/armadillo-agent.service" "${UNIT_FILE}"
systemctl daemon-reload
systemctl enable --now armadillo-agent
for _ in $(seq 1 40); do
    if systemctl is-active --quiet armadillo-agent && [[ -S "${SOCKET}" ]]; then
        break
    fi
    sleep 0.25
done
if ! systemctl is-active --quiet armadillo-agent || [[ ! -S "${SOCKET}" ]]; then
    fail "armadillo-agent did not become active with ${SOCKET}"
fi

# 11. Auth-affecting changes (still under the rollback trap).
systemctl reload sshd
if [[ "${SHELLS_HAD_OBSERVER}" -eq 0 ]]; then
    echo "${OBSERVER_BIN}" >> /etc/shells
fi
# chsh: PAM lets only root through (PAM files are %config(noreplace), so this survives
# package updates); dropping setuid as well is undone by updates, hence belt and braces.
if ! grep -qxF "${PAM_MARK}" "${PAM_CHSH}" 2>/dev/null; then
    {
        printf '%s\n' "${PAM_MARK}" "auth       sufficient   pam_rootok.so" "auth       required     pam_deny.so"
        if [[ -e "${PAM_CHSH}" ]]; then cat "${PAM_CHSH}"; fi
    } > "${PAM_CHSH}.armadillo.tmp"
    chmod 0644 "${PAM_CHSH}.armadillo.tmp"
    mv -f "${PAM_CHSH}.armadillo.tmp" "${PAM_CHSH}"
fi
if [[ -e /usr/bin/chsh ]]; then
    chmod u-s /usr/bin/chsh
fi
for user in "$@"; do
    usermod -s "${OBSERVER_BIN}" "${user}"
done

# 12. Success: disarm the rollback trap (the EXIT trap still cleans the
#     snapshot dir) and report.
trap - ERR INT TERM
echo "install: armadillo-agent active on ${SOCKET}; observer shell set for: $*"
