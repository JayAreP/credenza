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

const writeCLIArg = "--write-cli"

// One binary, two faces. Run as credenzacli (mac symlink, or the console build on
// windows) it's the cli, anything else is the UI. The old do-everything cli
// (init, cred add, ctx add, doctor) is gone - that's UI only now.
func main() {
	name := strings.TrimSuffix(strings.ToLower(filepath.Base(os.Args[0])), ".exe")
	if name == "credenzacli" {
		os.Exit(runCLI(os.Args[1:]))
	}
	// the app reruns itself elevated with this when it lives in Program Files
	if len(os.Args) == 2 && os.Args[1] == writeCLIArg {
		if err := writeCLI(); err != nil {
			os.Exit(1)
		}
		return
	}
	runGUI()
}

func runGUI() {
	adoptLoginPATH()
	app := NewApp()
	err := wails.Run(&options.App{
		Title:       "Credenza",
		Width:       1120,
		Height:      760,
		MinWidth:    900,
		MinHeight:   560,
		AssetServer: &assetserver.Options{Assets: assets},
		// BackgroundColour: &options.RGBA{R: 237, G: 228, B: 216, A: 1}, // brand linen
		BackgroundColour: &options.RGBA{R: 13, G: 15, B: 19, A: 1}, // pigpen bg
		OnStartup:        app.startup,
		Bind:             []interface{}{app},
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
