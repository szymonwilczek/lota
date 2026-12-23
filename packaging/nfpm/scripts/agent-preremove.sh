#!/bin/sh
# SPDX-License-Identifier: MIT
# Pre-remove for lota-agent: stop and disable the units and undo the
# installer's changes to the host, on a real uninstall only.
# RPM passes the remaining-instance count (0 on uninstall);
# dpkg passes the "remove"/"purge" verb.
# Upgrade leaves the running unit alone.
set -e

case "$1" in
    0 | remove | purge)
        # all shipped units; one left running outlives its deleted binary
        systemctl --no-reload disable --now \
                  lota-agent.service lota-agent.socket lota-attest.service \
                  >/dev/null 2>&1 || true
        # the installer is still on disk here; its failure keeps no package
        if [ -x /usr/bin/lota-install ]; then
            /usr/bin/lota-install --undo --yes --plain || true
        fi
        ;;
esac
