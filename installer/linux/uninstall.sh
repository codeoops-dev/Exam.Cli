#!/usr/bin/env bash
# Exam.Cli Linux Uninstaller (systemd)
# Stops/disables exam-service.service, cleans up any leftover lockdown firewall,
# Bluetooth, and USB storage blocks, removes binaries and unit file, and
# preserves exam data unless --purge is explicitly passed.

set -euo pipefail

INSTALL_DIR="/usr/local/bin"
CONFIG_DIR="/etc/exam-cli"
DATA_DIR="/var/lib/exam-cli"
LOG_DIR="/var/log/exam-cli"
RUN_DIR="/run/exam-cli"
UNIT_DST="/etc/systemd/system/exam-service.service"
PURGE=0
DRY_RUN=0

usage() {
    cat <<'EOF'
Usage: sudo ./uninstall.sh [OPTIONS]

Options:
  --install-dir <DIR>   Binary installation directory (default: /usr/local/bin)
  --config-dir <DIR>    Configuration directory (default: /etc/exam-cli)
  --data-dir <DIR>      Data directory (default: /var/lib/exam-cli)
  --log-dir <DIR>       Audit log directory (default: /var/log/exam-cli)
  --purge               Permanently delete config, logs, state, bundles, results, and workspaces
  --dry-run             Print planned actions without modifying the system
  -h, --help            Show this help message
EOF
}

log_info() {
    printf '[INFO] %s\n' "$*"
}

log_warn() {
    printf '[WARN] %s\n' "$*" >&2
}

run_cmd() {
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        printf '[DRY-RUN] %s\n' "$*"
    else
        "$@"
    fi
}

cleanup_lockdown_state() {
    log_info "Checking for leftover examcli_lockdown firewall/hardware rules..."

    # 1. Clean up nftables table examcli_lockdown
    if command -v nft >/dev/null 2>&1; then
        for family in inet ip ip6; do
            if nft list table "${family}" examcli_lockdown >/dev/null 2>&1; then
                log_info "Removing leftover nftables table: ${family} examcli_lockdown"
                run_cmd nft delete table "${family}" examcli_lockdown || true
            fi
        done
    fi

    # 2. Clean up iptables / ip6tables examcli_lockdown chain
    for ipt in iptables ip6tables; do
        if command -v "${ipt}" >/dev/null 2>&1; then
            if "${ipt}" -L examcli_lockdown -n >/dev/null 2>&1; then
                log_info "Removing leftover ${ipt} chain: examcli_lockdown"
                run_cmd "${ipt}" -D OUTPUT -j examcli_lockdown 2>/dev/null || true
                run_cmd "${ipt}" -D INPUT -j examcli_lockdown 2>/dev/null || true
                run_cmd "${ipt}" -F examcli_lockdown 2>/dev/null || true
                run_cmd "${ipt}" -X examcli_lockdown 2>/dev/null || true
            fi
        fi
    done

    # 3. Restore Bluetooth via rfkill
    if command -v rfkill >/dev/null 2>&1; then
        log_info "Ensuring Bluetooth is unblocked via rfkill..."
        run_cmd rfkill unblock bluetooth || true
    fi

    # 4. Restore USB storage authorized_default=1 on root hubs if left locked (0)
    shopt -s nullglob
    local usb_auth_files=(/sys/bus/usb/devices/usb*/authorized_default)
    shopt -u nullglob

    for auth_file in "${usb_auth_files[@]}"; do
        if [[ -r "${auth_file}" ]]; then
            local current_val
            current_val="$(cat "${auth_file}" 2>/dev/null || true)"
            if [[ "${current_val}" == "0" ]]; then
                log_info "Restoring ${auth_file} -> 1"
                if [[ "${DRY_RUN}" -eq 1 ]]; then
                    printf '[DRY-RUN] echo 1 > %s\n' "${auth_file}"
                else
                    printf '1\n' > "${auth_file}" || log_warn "Could not write ${auth_file}"
                fi
            fi
        fi
    done
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --install-dir)
            INSTALL_DIR="${2:?Missing value for --install-dir}"
            shift 2
            ;;
        --config-dir)
            CONFIG_DIR="${2:?Missing value for --config-dir}"
            shift 2
            ;;
        --data-dir)
            DATA_DIR="${2:?Missing value for --data-dir}"
            shift 2
            ;;
        --log-dir)
            LOG_DIR="${2:?Missing value for --log-dir}"
            shift 2
            ;;
        --purge)
            PURGE=1
            shift
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf '[ERROR] Unknown argument: %s\n' "$1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    printf '[ERROR] This uninstaller must be run as root (e.g. via sudo).\n' >&2
    exit 1
fi

log_info "Uninstalling Exam.Cli from Linux..."

# 1. Stop and disable systemd service
if command -v systemctl >/dev/null 2>&1; then
    if systemctl is-active --quiet exam-service.service 2>/dev/null; then
        run_cmd systemctl stop exam-service.service
    fi
    if systemctl is-enabled --quiet exam-service.service 2>/dev/null; then
        run_cmd systemctl disable exam-service.service
    fi
fi

# 2. Clean up any leftover lockdown firewall, Bluetooth, and USB blocks
cleanup_lockdown_state

# 3. Remove systemd unit file
if [[ -f "${UNIT_DST}" ]]; then
    run_cmd rm -f "${UNIT_DST}"
    if command -v systemctl >/dev/null 2>&1; then
        run_cmd systemctl daemon-reload
    fi
fi

# 4. Remove binaries and runtime socket directory
for bin_name in exam-service exam-cli exam-admin; do
    bin_path="${INSTALL_DIR}/${bin_name}"
    if [[ -f "${bin_path}" ]]; then
        run_cmd rm -f "${bin_path}"
        log_info "Removed ${bin_path}"
    fi
done

if [[ -d "${RUN_DIR}" ]]; then
    run_cmd rm -rf "${RUN_DIR}"
fi

# 5. Optionally purge data/config/logs
if [[ "${PURGE}" -eq 1 ]]; then
    for dir in "${DATA_DIR}" "${LOG_DIR}" "${CONFIG_DIR}"; do
        if [[ -d "${dir}" ]]; then
            run_cmd rm -rf "${dir}"
            log_info "Purged ${dir}"
        fi
    done
else
    log_info "Preserved exam data (${DATA_DIR}, ${LOG_DIR}, ${CONFIG_DIR}). Pass --purge to delete."
fi

log_info "Exam.Cli Linux uninstallation complete."
