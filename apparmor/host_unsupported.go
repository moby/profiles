//go:build !linux

// SPDX-FileCopyrightText: Copyright The Moby Authors
// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright The containerd Authors

package apparmor

func hostSupports() bool {
	return false
}
