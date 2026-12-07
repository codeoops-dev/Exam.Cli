#!/usr/bin/env bash
# Exam.Cli Linux Installer (systemd)
# Installs exam-service, exam-cli, exam-admin, hardened directories,
# default /etc/exam-cli/config.json, and exam-service.service.

set -euo pipefail

BIN_SOURCE_DIR=""
INSTALL_DIR="/usr/local/bin"
CONFIG_DIR="/etc/exam-cli"
DATA_DIR="/var/lib/exam-cli"
LOG_DIR="/var/log/exam-cli"
RUN_DIR="/run/exam-cli"
SERVER_URL="https://exam-server.local"
FORCE_CONFIG=0
NO_START=0
DRY_RUN=0

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UNIT_SRC="${SCRIPT_DIR}/exam-service.service"
UNIT_DST="/etc/systemd/system/exam-service.service"

usage() {
    cat <<'EOF'
Usage: sudo ./install.sh [OPTIONS]

Options:
  --bin-dir <DIR>       Directory containing compiled exam-service, exam-cli, exam-admin
  --install-dir <DIR>   Target directory for binaries (default: /usr/local/bin)
  --config-dir <DIR>    Configuration directory (default: /etc/exam-cli)
  --data-dir <DIR>      Data root for state, bundles, results, workspaces (default: /var/lib/exam-cli)
  --log-dir <DIR>       Audit log directory (default: /var/log/exam-cli)
  --server-url <URL>    Central exam server base URL (default: https://exam-server.local)
  --force               Overwrite existing config.json if present
  --no-start            Enable systemd unit without starting it immediately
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
WORKSPACES_DIR="${DATA_DIR}/workspaces"
CONFIG_FILE="${CONFIG_DIR}/config.json"

log_info "Installing Exam.Cli for Linux..."

# 1. Create directory layout with strict permissions
#    - Sensitive dirs (config, state, bundles, results, logs): chmod 700 (root:root)
#    - Data root & workspaces: chmod 711 so candidates can traverse into their own
#      explicit per-session subfolder without listing other sessions or reading data root.
run_cmd install -d -m 0755 -o root -g root "${INSTALL_DIR}"
run_cmd install -d -m 0700 -o root -g root "${CONFIG_DIR}"
run_cmd install -d -m 0711 -o root -g root "${DATA_DIR}"
run_cmd install -d -m 0700 -o root -g root "${STATE_DIR}"
run_cmd install -d -m 0700 -o root -g root "${BUNDLES_DIR}"
run_cmd install -d -m 0700 -o root -g root "${RESULTS_DIR}"
run_cmd install -d -m 0711 -o root -g root "${WORKSPACES_DIR}"
run_cmd install -d -m 0700 -o root -g root "${LOG_DIR}"
run_cmd install -d -m 0755 -o root -g root "${RUN_DIR}"

# 2. Stop running service before replacing binaries (if upgrading)
if command -v systemctl >/dev/null 2>&1; then
    if systemctl is-active --quiet exam-service.service 2>/dev/null; then
        log_info "Stopping running exam-service.service before updating binaries..."
        run_cmd systemctl stop exam-service.service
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
                run_cmd install -m 0755 -o root -g root "${src_bin}" "${dst_bin}"
                COPIED_BINARIES+=("${bin_name}")
            else
                log_warn "Binary '${bin_name}' not found in '${BIN_SOURCE_DIR}'; skipped."
            fi
        done
    fi
else
    log_info "No --bin-dir specified; skipping binary copy."
fi

# 4. Write default config.json (chmod 600 root:root)
if [[ "${FORCE_CONFIG}" -eq 1 || ! -f "${CONFIG_FILE}" ]]; then
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        printf '[DRY-RUN] Write default config to %s (0600 root:root)\n' "${CONFIG_FILE}"
    else
        cat > "${CONFIG_FILE}" <<EOF
{
  "service_name": "exam-service",
  "socket_path": "${RUN_DIR}/service.sock",
  "server_url": "${SERVER_URL}",
  "data_dir": "${DATA_DIR}",
  "state_dir": "${STATE_DIR}",
  "logs_dir": "${LOG_DIR}",
  "bundles_dir": "${BUNDLES_DIR}",
  "results_dir": "${RESULTS_DIR}",
  "workspaces_dir": "${WORKSPACES_DIR}",
  "workspace_root": "${WORKSPACES_DIR}",
  "offline_mode": true,
  "enforce_lockdown": true,
  "enforce_anti_vm": true,
  "auto_open_source_file": true
}
EOF
        chown root:root "${CONFIG_FILE}"
        chmod 0600 "${CONFIG_FILE}"
        log_info "Wrote configuration to ${CONFIG_FILE}"
    fi
else
    log_info "Preserving existing ${CONFIG_FILE} (use --force to overwrite)."
fi

# 5. Install and enable systemd service unit
if [[ ! -f "${UNIT_SRC}" ]]; then
    printf '[ERROR] systemd unit file not found at %s\n' "${UNIT_SRC}" >&2
    exit 1
fi

run_cmd install -m 0644 -o root -g root "${UNIT_SRC}" "${UNIT_DST}"

if command -v systemctl >/dev/null 2>&1; then
    run_cmd systemctl daemon-reload
    run_cmd systemctl enable exam-service.service
    if [[ "${NO_START}" -eq 0 && -x "${INSTALL_DIR}/exam-service" ]]; then
        run_cmd systemctl restart exam-service.service
        log_info "Started exam-service.service"
    elif [[ ! -x "${INSTALL_DIR}/exam-service" ]]; then
        log_warn "${INSTALL_DIR}/exam-service is not installed yet; copy binaries before starting exam-service.service."
    fi
else
    log_warn "systemctl not found; installed unit file to ${UNIT_DST} without enabling."
fi

log_info "Exam.Cli Linux installation complete."
printf '  Install Dir : %s\n' "${INSTALL_DIR}"
printf '  Config File : %s\n' "${CONFIG_FILE}"
printf '  Data Dir    : %s\n' "${DATA_DIR}"
printf '  Log Dir     : %s\n' "${LOG_DIR}"
printf '  Socket Path : %s/service.sock\n' "${RUN_DIR}"
printf '  Binaries    : %s\n' "${COPIED_BINARIES[*]:-None copied}"
