package main

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
)

// ui is the dashboard as built (web/ui's dist plus its public files), copied in by the release build. A
// build without it serves only the API: point relay.json's static at a built dashboard instead.
//
//go:embed all:ui
var ui embed.FS

func staticFiles(dir string) (fs.FS, error) {
	if dir != "" {
		if _, err := os.Stat(dir); err != nil {
			return nil, fmt.Errorf("static: %w", err)
		}
		return os.DirFS(dir), nil
	}
	sub, err := fs.Sub(ui, "ui")
	if err != nil {
		return nil, err
	}
	if _, err := fs.Stat(sub, "index.html"); err != nil {
		fmt.Fprintln(os.Stderr, "fleet-relay: this build has no dashboard; set static in relay.json")
	}
	return sub, nil
}
