// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

// Package version holds build and copyright information.
package version

// Version is set at build time with -ldflags "-X .../version.Version=v1.2.3".
var Version = "dev"

// Copyright is the project copyright notice. Keep it in sync with NOTICE
// (scripts/copyright.sh does this).
const Copyright = "Copyright 2026 polyahub"

// License is the SPDX identifier of the project license.
const License = "Apache-2.0"
