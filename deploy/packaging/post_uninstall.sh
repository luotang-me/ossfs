#!/usr/bin/env bash
# P55 (P1-37): RPM/DEB post-uninstall hook — cleans up systemd state.
set -euo pipefail
if [ "${OSSFS2_SKIP_SYSTEMCTL:-0}" != "1" ] && [ "$(id -u)" -eq 0 ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl --no-ask-password daemon-reload 2>/dev/null || true
fi
exit 0
