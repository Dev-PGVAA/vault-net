//go:build darwin

package main

/*
#cgo CFLAGS: -x objective-c -fobjc-arc
#cgo LDFLAGS: -framework Cocoa -framework WebKit
#include <stdlib.h>
#include "cocoa_darwin.h"
*/
import "C"

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"vaultnet/internal/api"
	"vaultnet/internal/store"
	"vaultnet/webui"
)

var (
	globalSrv     *api.Server
	globalHTTPSrv *http.Server
	terminateOnce sync.Once
	instanceLock  *os.File
)

func init() {
	// AppKit demands main thread ownership.
	runtime.LockOSThread()
}

//export goOnSystemWake
func goOnSystemWake() {
	if globalSrv != nil {
		go globalSrv.NotifySystemWake("macOS NSWorkspaceDidWakeNotification")
	}
}

//export goOnPanicPause
func goOnPanicPause() {
	if globalSrv == nil {
		return
	}
	go func() {
		req, _ := http.NewRequest(http.MethodPost, "http://127.0.0.1/api/vaults/panic-pause", nil)
		req.Header.Set("X-VaultNet-Token", globalSrv.SessionToken())
		rec := &discardResponseWriter{hdr: make(http.Header)}
		globalSrv.Handler().ServeHTTP(rec, req)
	}()
}

//export goOnAppWillTerminate
func goOnAppWillTerminate() {
	terminateOnce.Do(func() {
		if globalHTTPSrv != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = globalHTTPSrv.Shutdown(ctx)
			cancel()
		}
		if globalSrv != nil {
			globalSrv.Close()
		}
		if instanceLock != nil {
			_ = syscall.Flock(int(instanceLock.Fd()), syscall.LOCK_UN)
			_ = instanceLock.Close()
			instanceLock = nil
		}
	})
}

func acquireSingleInstanceLock(dataDir string) (*os.File, bool) {
	runDir := filepath.Join(dataDir, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return nil, true
	}
	lockPath := filepath.Join(runDir, "app.lock")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, true
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, false
	}
	_ = f.Truncate(0)
	_, _ = fmt.Fprintf(f, "%d\n", os.Getpid())
	return f, true
}

type discardResponseWriter struct {
	hdr http.Header
}

func (d *discardResponseWriter) Header() http.Header         { return d.hdr }
func (d *discardResponseWriter) Write(b []byte) (int, error) { return len(b), nil }
func (d *discardResponseWriter) WriteHeader(int)             {}

func ensureMacOSGUIPath() {
	// Finder / LaunchServices starts .app bundles with /usr/bin:/bin:/usr/sbin:/sbin,
	// so prepend user CLI and Homebrew paths to ensure agy, claude, codex, docker, and sing-box are discoverable.
	cur := os.Getenv("PATH")
	extra := []string{}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		extra = append(extra,
			filepath.Join(home, ".local", "bin"),
			filepath.Join(home, ".orbstack", "bin"),
			filepath.Join(home, ".bun", "bin"),
			filepath.Join(home, ".cargo", "bin"),
			filepath.Join(home, ".npm-global", "bin"),
		)
	}
	extra = append(extra, "/opt/homebrew/bin", "/opt/homebrew/sbin", "/usr/local/bin")
	parts := append(extra, strings.Split(cur, ":")...)
	seen := make(map[string]bool)
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	_ = os.Setenv("PATH", strings.Join(out, ":"))
}

func main() {
	ensureMacOSGUIPath()

	st, err := store.Open("")
	if err != nil {
		fmt.Fprintf(os.Stderr, "VaultNet store error: %v\n", err)
		os.Exit(1)
	}
	lockFile, acquired := acquireSingleInstanceLock(st.DataDir())
	if !acquired {
		C.ActivateExistingVaultNetApp()
		os.Exit(0)
	}
	instanceLock = lockFile

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		goOnAppWillTerminate()
		os.Exit(0)
	}()
	uiFS, err := webui.FS()
	if err != nil {
		fmt.Fprintf(os.Stderr, "VaultNet UI FS error: %v\n", err)
		os.Exit(1)
	}

	srv, err := api.New(st, uiFS)
	if err != nil {
		fmt.Fprintf(os.Stderr, "VaultNet API init error: %v\n", err)
		os.Exit(1)
	}
	srv.EnableSessionAuth()
	globalSrv = srv

	// Point OAuth interceptor to bundled CLI binary (`Contents/MacOS/vaultnet-cli`) if present
	if exe, err := os.Executable(); err == nil {
		cliSibling := filepath.Join(filepath.Dir(exe), "vaultnet-cli")
		if _, stErr := os.Stat(cliSibling); stErr == nil {
			_ = os.Setenv("VAULTNET_CLI_BIN", cliSibling)
		}
	}

	// Bind preferred loopback port 127.0.0.1:24800, or ephemeral 127.0.0.1:0 if already in use
	ln, err := net.Listen("tcp", "127.0.0.1:24800")
	if err != nil {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			fmt.Fprintf(os.Stderr, "VaultNet loopback bind failed: %v\n", err)
			os.Exit(1)
		}
	}

	addr := ln.Addr().String()
	globalHTTPSrv = &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		if err := globalHTTPSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(os.Stderr, "VaultNet local server error: %v\n", err)
		}
	}()

	mainURL := C.CString("http://" + addr + "/")
	menubarURL := C.CString("http://" + addr + "/?mode=menubar")
	defer C.free(unsafe.Pointer(mainURL))
	defer C.free(unsafe.Pointer(menubarURL))

	C.RunMacOSApp(mainURL, menubarURL)
}
