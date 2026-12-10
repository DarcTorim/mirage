// Package web встраивает собранный фронтенд в бинарь.
package web

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var dist embed.FS

// FS — файлы фронтенда (index.html, app.js, app.css, sub.html, sub.js).
func FS() fs.FS {
	f, _ := fs.Sub(dist, "dist")
	return f
}
