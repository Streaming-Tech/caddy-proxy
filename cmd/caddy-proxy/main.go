package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/Streaming-Tech/caddy-proxy/internal/config"
)

func main() {
	printOnly := flag.Bool("print-config", false, "Render the Caddyfile to stdout and exit without running Caddy")
	flag.Parse()

	cfg, err := config.LoadFromLookup(os.Getenv, os.Stderr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "caddy-proxy configuration error: %v\n", err)
		os.Exit(1)
	}

	caddyfile, err := config.RenderCaddyfile(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "caddy-proxy render error: %v\n", err)
		os.Exit(1)
	}

	if *printOnly {
		fmt.Print(caddyfile)
		return
	}

	if err := os.MkdirAll(filepath.Dir(cfg.CaddyfilePath), 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "caddy-proxy failed to prepare directory for %s: %v\n", cfg.CaddyfilePath, err)
		os.Exit(1)
	}
	if err := os.WriteFile(cfg.CaddyfilePath, []byte(caddyfile), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "caddy-proxy failed to write %s: %v\n", cfg.CaddyfilePath, err)
		os.Exit(1)
	}

	args := []string{cfg.CaddyBinary, "run", "--config", cfg.CaddyfilePath, "--adapter", "caddyfile"}
	if err := syscall.Exec(cfg.CaddyBinary, args, os.Environ()); err != nil {
		fmt.Fprintf(os.Stderr, "caddy-proxy failed to exec %s: %v\n", cfg.CaddyBinary, err)
		os.Exit(1)
	}
}
