// SPDX-FileCopyrightText: 2026 ZackSecurity
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build !windows

package main

import "os"

// terminalSupportsColor reports whether the file is an interactive terminal.
func terminalSupportsColor(f *os.File) bool {
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}
