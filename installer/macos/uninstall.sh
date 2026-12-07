#!/usr/bin/env bash
# Exam.Cli macOS Uninstaller (launchd LaunchDaemon)
# Unloads com.examcli.service.plist, flushes any leftover pf lockdown anchor,
# re-enables Bluetooth if left disabled, removes binaries and plist, and
# preserves exam data unless --purge is explicitly passed.

set -euo pipefail

INSTALL_DIR="/usr/local/bin"
DATA_DIR="/Library/Application Support/ExamCli"
LOG_DIR="/var/log/exam-cli"
RUN_DIR="/var/run/exam-cli"
WORKSPACE_ROOT="/Users/Shared/ExamWorkspace"
PLIST_DST="/Library/LaunchDaemons/com.examcli.service.plist"
SERVICE_LABEL="com.examcli.service"
PF_ANCHOR="com.examcli.lockdown"
PURGE=0
DRY_RUN=0

usage() {
    cat <<'EOF'
Usage: sudo ./uninstall.sh [OPTIONS]

Options:
  --install-dir <DIR>     Binary installation directory (default: /usr/local/bin)
  --data-dir <DIR>        Data directory (default: /Library/Application Support/ExamCli)
  --log-dir <DIR>         Audit log directory (default: /var/log/exam-cli)
  --workspace-root <DIR>  Visible workspace root (default: /Users/Shared/ExamWorkspace)
  --purge                 Permanently delete data, logs, and workspace root
  --dry-run               Print planned actions without modifying the system
  -h, --help              Show this help message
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
    log_info "Checking for leftover macOS pf lockdown rules and Bluetooth state..."

    # 1. Flush any leftover pf anchor rules
    if command -v pfctl >/dev/null 2>&1; then
        log_info "Flushing pf anchor '${PF_ANCHOR}'..."
        run_cmd pfctl -a "${PF_ANCHOR}" -F all 2>/dev/null || true
    fi

    # 2. Re-enable Bluetooth if left disabled
    if command -v blueutil >/dev/null 2>&1; then
        log_info "Ensuring Bluetooth power is enabled via blueutil..."
        run_cmd blueutil --power 1 || true
    elif command -v defaults >/dev/null 2>&1; then
        local bt_plist="/Library/Preferences/com.apple.Bluetooth"
        local bt_state
        bt_state="$(defaults read "${bt_plist}" ControllerPowerState 2>/dev/null || true)"
        if [[ "${bt_state}" == "0" ]]; then
            log_info "Restoring Bluetooth ControllerPowerState=1..."
            run_cmd defaults write "${bt_plist}" ControllerPowerState -int 1 || true
            run_cmd killall -HUP blued 2>/dev/null || true
        fi
    fi
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --install-dir)
            INSTALL_DIR="${2:?Missing value for --install-dir}"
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
        --workspace-root)
            WORKSPACE_ROOT="${2:?Missing value for --workspace-root}"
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

log_info "Uninstalling Exam.Cli from macOS..."

# 1. Unload LaunchDaemon
if command -v launchctl >/dev/null 2>&1; then
    if launchctl print "system/${SERVICE_LABEL}" >/dev/null 2>&1; then
        run_cmd launchctl bootout "system/${SERVICE_LABEL}" || true
    elif [[ -f "${PLIST_DST}" ]]; then
        run_cmd launchctl unload -w "${PLIST_DST}" 2>/dev/null || true
    fi
fi

# 2. Clean up any leftover pf lockdown rules and Bluetooth state
cleanup_lockdown_state

# 3. Remove LaunchDaemon plist
if [[ -f "${PLIST_DST}" ]]; then
    run_cmd rm -f "${PLIST_DST}"
    log_info "Removed ${PLIST_DST}"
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

# 5. Optionally purge data/logs/workspaces
if [[ "${PURGE}" -eq 1 ]]; then
    for dir in "${DATA_DIR}" "${LOG_DIR}" "${WORKSPACE_ROOT}"; do
        if [[ -d "${dir}" ]]; then
            run_cmd rm -rf "${dir}"
            log_info "Purged ${dir}"
        fi
    done
else
    log_info "Preserved exam data (${DATA_DIR}, ${LOG_DIR}, ${WORKSPACE_ROOT}). Pass --purge to delete."
fi

log_info "Exam.Cli macOS uninstallation complete."
