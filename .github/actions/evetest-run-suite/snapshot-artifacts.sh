#!/bin/sh
# Copyright (c) 2026 Zededa, Inc.
# SPDX-License-Identifier: Apache-2.0
#
# Refreshes the runner-owned copy of a suite's artifact directory from the
# sandbox's own, which evetest keeps writing to (for example the archive of
# "evetest eve collect-info"). The watcher sets the two variables; evetest-collect
# copies only regular files, never following a link of the sandbox.

exec sudo -n /usr/local/bin/evetest-collect "$EVETEST_SNAPSHOT_SUBDIR" "$EVETEST_SNAPSHOT_DEST"
