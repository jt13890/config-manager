// Package scripts holds the agent installer, which the server also serves.
package scripts

import _ "embed"

// Install is install.sh as shipped.
//
//go:embed install.sh
var Install string
