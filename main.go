package main

import (
	"embed"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
)

//go:embed all:frontend/dist
var assets embed.FS

// One binary, two faces. Run as credenzacli (mac symlink, or the console build on
// windows) it's the cli, anything else is the UI. The old do-everything cli
// (init, cred add, ctx add, doctor) is gone - that's UI only now.
func main() {
	name := strings.TrimSuffix(strings.ToLower(filepath.Base(os.Args[0])), ".exe")
	if name == "credenzacli" {
		os.Exit(runCLI(os.Args[1:]))
	}
	runGUI()
}

func runGUI() {
	adoptLoginPATH()
	app := NewApp()
	err := wails.Run(&options.App{
		Title:       "Credenza",
		Width:       1040,
		Height:      720,
		MinWidth:    820,
		MinHeight:   560,
		AssetServer: &assetserver.Options{Assets: assets},
		// BackgroundColour: &options.RGBA{R: 237, G: 228, B: 216, A: 1}, // brand linen
		BackgroundColour: &options.RGBA{R: 6, G: 9, B: 15, A: 1}, // neam --bg
		OnStartup:        app.startup,
		Bind:             []interface{}{app},
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
