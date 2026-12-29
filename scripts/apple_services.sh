#!/usr/bin/env bash
# List the background services of this macOS version by process name, for
# crates/fireshark-backend/src/services/changes/apple_services.txt:
#   bash scripts/apple_services.sh > crates/fireshark-backend/src/services/changes/apple_services.txt
set -euo pipefail
export LC_ALL=C

{
    # These two have no launchd entry. XPC services start with "com.apple.",
    # which the code knows.
    printf '%s\n' kernel_task launchd
    for plist in /System/Library/LaunchDaemons/*.plist /System/Library/LaunchAgents/*.plist; do
        plutil -extract Program raw -o - "$plist" 2>/dev/null ||
            plutil -extract ProgramArguments.0 raw -o - "$plist" 2>/dev/null || true
    done | grep '^/' | grep -Ev '^(/System/Applications|/usr/bin|/bin)/' | sed 's|.*/||'
} | cut -b 1-16 | sort -u # macOS cuts process names in packets to 16 bytes
