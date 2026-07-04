package dashboard

import _ "embed"

// indexHTML is the operational dashboard, served at / for browsers.
//
//go:embed index.html
var indexHTML string
