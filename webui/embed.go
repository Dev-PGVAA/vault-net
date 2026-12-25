package webui

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var distFS embed.FS

// FS returns the embedded frontend build directory (webui/dist).
func FS() (fs.FS, error) {
	return fs.Sub(distFS, "dist")
}
