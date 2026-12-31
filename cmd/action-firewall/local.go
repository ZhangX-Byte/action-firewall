//go:build !js

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/local"
	"github.com/ZhangX-Byte/action-firewall/internal/localapi"
	"github.com/ZhangX-Byte/action-firewall/internal/localhooks"
	"github.com/ZhangX-Byte/action-firewall/internal/webui"
)

const localUsage = `Usage:
  action-firewall local [--addr 127.0.0.1:8787] [--data-dir DIR] [--team HTTPS_ORIGIN ...]

Run personal local activity records and reminders without Docker, MySQL, OIDC, or Demo data.
Binds loopback addresses only. Press Ctrl+C to stop.
--team adds a link for this run only. Sign in on that origin; no background sync or team tokens here.
Configure Codex or Claude Code hooks separately with "action-firewall hooks --help".`

func runLocal(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("local", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	addr := fs.String("addr", "127.0.0.1:8787", "loopback listen address")
	dataDir := fs.String("data-dir", "", "private local data directory (default ~/.action-firewall/local)")
	var teams []string
	fs.Func("team", "trusted console origin", func(raw string) error {
		origin, err := localapi.TeamOrigin(raw)
		if err != nil || len(teams) >= localapi.MaxTeamOrigins {
			return errors.New("invalid team origin")
		}
		for _, old := range teams {
			if origin == old {
				return errors.New("duplicate team origin")
			}
		}
		teams = append(teams, origin)
		return nil
	})
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(out, localUsage)
		return nil
	} else if err != nil || fs.NArg() != 0 {
		return errors.New(localUsage)
	}
	if !isLoopbackAddr(*addr) {
		return errors.New("action-firewall local only allows loopback addresses (127.0.0.1, localhost, [::1])")
	}

	if err := localhooks.RecoverPending(*dataDir); err != nil {
		return err
	}
	store, err := local.Open(*dataDir)
	if err != nil {
		return err
	}
	if _, err := store.DrainSpool(); err != nil {
		return err
	}

	uiHandler, err := webui.Handler()
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", *addr, err)
	}
	defer ln.Close()

	tcpAddr, _ := ln.Addr().(*net.TCPAddr)
	boundHost := "127.0.0.1"
	boundPort := 0
	if tcpAddr != nil {
		if tcpAddr.IP != nil && tcpAddr.IP.IsLoopback() {
			if tcpAddr.IP.To4() == nil {
				boundHost = "[::1]"
			} else {
				boundHost = tcpAddr.IP.String()
			}
		}
		boundPort = tcpAddr.Port
	}

	exePath, _ := os.Executable()
	cwd, _ := os.Getwd()

	apiSrv, err := localapi.New(localapi.Options{
		Store:       store,
		Version:     version,
		BoundHost:   boundHost,
		BoundPort:   boundPort,
		UI:          uiHandler,
		BinaryPath:  exePath,
		DefaultProj: cwd,
		TeamOrigins: teams,
	})
	if err != nil {
		return err
	}

	stopIPC, ipcErr := store.StartIngestIPC()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Periodically drain offline/sandbox spool events while running.
	stopDrain := inBackground(func(bgCtx context.Context) {
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		var lastErrAt time.Time
		for {
			select {
			case <-bgCtx.Done():
				return
			case <-ticker.C:
				if _, err := store.DrainSpool(); err != nil {
					if time.Since(lastErrAt) >= 30*time.Second {
						lastErrAt = time.Now()
						fmt.Fprintf(os.Stderr, "local spool drain warning: %v\n", err)
					}
				}
			}
		}
	})
	defer stopDrain()

	httpSrv := &http.Server{
		Handler:           apiSrv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	baseURL := fmt.Sprintf("http://%s:%d", boundHost, boundPort)
	launchURL := fmt.Sprintf("%s/?local_code=%s", baseURL, apiSrv.LaunchCode())
	fmt.Fprintf(out, "Action Firewall personal local mode (%s)\n", version)
	fmt.Fprintf(out, "Listening:    %s (loopback only)\n", baseURL)
	fmt.Fprintf(out, "Open browser: %s\n", launchURL)
	fmt.Fprintf(out, "Pairing code: %s (for unlocking another browser tab)\n", apiSrv.PairingCode())
	fmt.Fprintf(out, "Data dir:     %s\n", store.Dir())
	if ipcErr != nil {
		fmt.Fprintf(out, "Ingest mode:  private spool queue (%s)\n", store.SpoolDir())
	} else {
		fmt.Fprintf(out, "Ingest mode:  private local IPC + offline spool queue\n")
	}
	fmt.Fprintln(out, "Stop:         Press Ctrl+C")
	fmt.Fprintln(out, strings.Repeat("-", 60))

	errCh := make(chan error, 1)
	go func() {
		if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	var serveErr error
	select {
	case <-ctx.Done():
	case serveErr = <-errCh:
	}

	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutCtx)
	if stopIPC != nil {
		_ = stopIPC(shutCtx)
	}
	_, _ = store.DrainSpool()
	return serveErr
}
