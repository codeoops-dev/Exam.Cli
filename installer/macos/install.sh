#!/usr/bin/env bash
# Exam.Cli macOS Installer (launchd LaunchDaemon)
# Installs exam-service, exam-cli, exam-admin, hardened directories,
# default /Library/Application Support/ExamCli/config.json, and
# /Library/LaunchDaemons/com.examcli.service.plist.

set -euo pipefail

BIN_SOURCE_DIR=""
INSTALL_DIR="/usr/local/bin"
DATA_DIR="/Library/Application Support/ExamCli"
LOG_DIR="/var/log/exam-cli"
RUN_DIR="/var/run/exam-cli"
WORKSPACE_ROOT="/Users/Shared/ExamWorkspace"
SERVER_URL="https://exam-server.local"
FORCE_CONFIG=0
NO_START=0
DRY_RUN=0

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PLIST_SRC="${SCRIPT_DIR}/com.examcli.service.plist"
PLIST_DST="/Library/LaunchDaemons/com.examcli.service.plist"
SERVICE_LABEL="com.examcli.service"

usage() {
    cat <<'EOF'
Usage: sudo ./install.sh [OPTIONS]

Options:
  --bin-dir <DIR>         Directory containing compiled exam-service, exam-cli, exam-admin
  --install-dir <DIR>     Target directory for binaries (default: /usr/local/bin)
  --data-dir <DIR>        Data root (default: /Library/Application Support/ExamCli)
  --log-dir <DIR>         Audit log directory (default: /var/log/exam-cli)
  --workspace-root <DIR>  Visible exam workspace root (default: /Users/Shared/ExamWorkspace)
  --server-url <URL>      Central exam server base URL (default: https://exam-server.local)
  --force                 Overwrite existing config.json if present
  --no-start              Install plist without loading it via launchctl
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

while [[ $# -gt 0 ]]; do
    case "$1" in
        --bin-dir)
            BIN_SOURCE_DIR="${2:?Missing value for --bin-dir}"
            shift 2
            ;;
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
        --server-url)
            SERVER_URL="${2:?Missing value for --server-url}"
            shift 2
            ;;
        --force)
            FORCE_CONFIG=1
            shift
            ;;
        --no-start)
            NO_START=1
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
    printf '[ERROR] This installer must be run as root (e.g. via sudo).\n' >&2
    exit 1
fi

STATE_DIR="${DATA_DIR}/state"
BUNDLES_DIR="${DATA_DIR}/bundles"
RESULTS_DIR="${DATA_DIR}/results"
CONFIG_FILE="${DATA_DIR}/config.json"

log_info "Installing Exam.Cli for macOS..."

# 1. Create hardened directory layout
#    - Sensitive directories (data root, state, bundles, results, logs): chmod 700 root:wheel
#    - Workspace root: chmod 711 root:wheel (traverse-only for standard users; no listing other sessions)
run_cmd install -d -m 0755 -o root -g wheel "${INSTALL_DIR}"
run_cmd install -d -m 0700 -o root -g wheel "${DATA_DIR}"
run_cmd install -d -m 0700 -o root -g wheel "${STATE_DIR}"
run_cmd install -d -m 0700 -o root -g wheel "${BUNDLES_DIR}"
run_cmd install -d -m 0700 -o root -g wheel "${RESULTS_DIR}"
run_cmd install -d -m 0700 -o root -g wheel "${LOG_DIR}"
run_cmd install -d -m 0755 -o root -g wheel "${RUN_DIR}"
run_cmd install -d -m 0711 -o root -g wheel "${WORKSPACE_ROOT}"

# 2. Unload existing daemon before replacing binaries (if upgrading)
if command -v launchctl >/dev/null 2>&1; then
    if launchctl print "system/${SERVICE_LABEL}" >/dev/null 2>&1; then
        log_info "Stopping existing LaunchDaemon ${SERVICE_LABEL}..."
        run_cmd launchctl bootout "system/${SERVICE_LABEL}" || true
    fi
fi

# 3. Copy binaries when present in --bin-dir
COPIED_BINARIES=()
if [[ -n "${BIN_SOURCE_DIR}" ]]; then
    if [[ ! -d "${BIN_SOURCE_DIR}" ]]; then
        log_warn "Binary source directory '${BIN_SOURCE_DIR}' does not exist; skipping binary copy."
    else
        for bin_name in exam-service exam-cli exam-admin; do
            src_bin="${BIN_SOURCE_DIR}/${bin_name}"
            dst_bin="${INSTALL_DIR}/${bin_name}"
            if [[ -f "${src_bin}" ]]; then
                run_cmd install -m 0755 -o root -g wheel "${src_bin}" "${dst_bin}"
                COPIED_BINARIES+=("${bin_name}")
            else
                log_warn "Binary '${bin_name}' not found in '${BIN_SOURCE_DIR}'; skipped."
            fi
        done
    fi
else
    log_info "No --bin-dir specified; skipping binary copy."
fi

# 4. Write default config.json (chmod 600 root:wheel)
if [[ "${FORCE_CONFIG}" -eq 1 || ! -f "${CONFIG_FILE}" ]]; then
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        printf '[DRY-RUN] Write default config to %s (0600 root:wheel)\n' "${CONFIG_FILE}"
    else
        cat > "${CONFIG_FILE}" <<EOF
{
  "service_name": "${SERVICE_LABEL}",
  "socket_path": "${RUN_DIR}/service.sock",
  "server_url": "${SERVER_URL}",
  "data_dir": "${DATA_DIR}",
  "state_dir": "${STATE_DIR}",
  "logs_dir": "${LOG_DIR}",
  "bundles_dir": "${BUNDLES_DIR}",
  "results_dir": "${RESULTS_DIR}",
  "workspaces_dir": "${WORKSPACE_ROOT}",
  "workspace_root": "${WORKSPACE_ROOT}",
  "offline_mode": true,
  "enforce_lockdown": true,
  "enforce_anti_vm": true,
  "auto_open_source_file": true
}
EOF
        chown root:wheel "${CONFIG_FILE}"
        chmod 0600 "${CONFIG_FILE}"
        log_info "Wrote configuration to ${CONFIG_FILE}"
    fi
else
    log_info "Preserving existing ${CONFIG_FILE} (use --force to overwrite)."
fi

# 5. Install and bootstrap LaunchDaemon plist
if [[ ! -f "${PLIST_SRC}" ]]; then
    printf '[ERROR] LaunchDaemon plist not found at %s\n' "${PLIST_SRC}" >&2
    exit 1
fi

run_cmd install -m 0644 -o root -g wheel "${PLIST_SRC}" "${PLIST_DST}"

if command -v launchctl >/dev/null 2>&1; then
    if [[ "${NO_START}" -eq 0 && -x "${INSTALL_DIR}/exam-service" ]]; then
        run_cmd launchctl bootstrap system "${PLIST_DST}"
        log_info "Loaded LaunchDaemon ${SERVICE_LABEL}"
    elif [[ ! -x "${INSTALL_DIR}/exam-service" ]]; then
        log_warn "${INSTALL_DIR}/exam-service is not installed yet; copy binaries before running 'launchctl bootstrap system ${PLIST_DST}'."
    fi
else
    log_warn "launchctl not found; installed plist to ${PLIST_DST} without loading."
fi

log_info "Exam.Cli macOS installation complete."
printf '  Install Dir    : %s\n' "${INSTALL_DIR}"
printf '  Config File    : %s\n' "${CONFIG_FILE}"
printf '  Data Dir       : %s\n' "${DATA_DIR}"
printf '  Log Dir        : %s\n' "${LOG_DIR}"
printf '  Workspace Root : %s\n' "${WORKSPACE_ROOT}"
printf '  Socket Path    : %s/service.sock\n' "${RUN_DIR}"
printf '  Binaries       : %s\n' "${COPIED_BINARIES[*]:-None copied}"
