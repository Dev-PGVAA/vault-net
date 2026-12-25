package cages

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"vaultnet/internal/types"
)

func TestNativeCageCommand(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell execution test is skipped on Windows")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			var probe [3]byte
			if _, err := io.ReadFull(conn, probe[:]); err == nil {
				_, _ = conn.Write([]byte{5, 0})
			}
			_ = conn.Close()
		}
	}()

	dir := t.TempDir()
	program := filepath.Join(dir, "test cli")
	if err := os.WriteFile(program, []byte(`#!/bin/sh
printf '%s\n' "$HOME" "$CLAUDE_CONFIG_DIR" "$http_proxy" "${OPENAI_API_KEY:-}" "${BROWSER:-}" "$@"
`), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPENAI_API_KEY", "host-token")
	t.Setenv("CLAUDE_CONFIG_DIR", "/host/claude")
	t.Setenv("BROWSER", "/host/browser")
	t.Setenv("HTTP_PROXY", "http://host-proxy")
	port := listener.Addr().(*net.TCPAddr).Port
	vault := types.VaultConfig{ID: "safebox", ListenPort: port, ClaudeConfigDir: "/other/profile"}
	m := NewManager(dir)
	cage := types.AGYCageConfig{
		ID: "test", Program: program, VaultID: vault.ID, RuntimeMode: types.CageModeNative,
		HomeDir: m.NewHomeDir("test"), Args: []string{"normal", "arg with spaces"},
	}
	for _, tc := range []struct {
		name      string
		login     bool
		loginArgs []string
		want      []string
	}{
		{"launch", false, []string{"auth"}, cage.Args},
		{"login", true, []string{"auth"}, []string{"auth"}},
		{"empty login", true, []string{}, cage.Args},
		{"default login", true, nil, cage.Args},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cage.LoginArgs = tc.loginArgs
			cmd, err := m.Command(context.Background(), cage, vault, tc.login, false, []string{"$(literal)"})
			if err != nil {
				t.Fatal(err)
			}
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatal(err, string(out))
			}
			want := []string{cage.HomeDir, filepath.Join(cage.HomeDir, ".claude"), fmt.Sprintf("http://127.0.0.1:%d", port), "", ""}
			want = append(append(want, tc.want...), "$(literal)", "")
			if string(out) != strings.Join(want, "\n") {
				t.Fatalf("unexpected program output %q", out)
			}
		})
	}
	cage.RuntimeMode = types.CageModeContainer
	t.Setenv("PATH", t.TempDir())
	if _, err := m.Command(context.Background(), cage, vault, false, false, nil); err == nil || !strings.Contains(err.Error(), "Docker CLI unavailable") {
		t.Fatalf("missing Docker must block execution: %v", err)
	}
	_ = listener.Close()
	cage.RuntimeMode = types.CageModeNative
	if _, err := m.Command(context.Background(), cage, vault, true, true, nil); err == nil {
		t.Fatal("closed Safebox gate must block execution")
	}
}

func TestAGYAndBrowserArguments(t *testing.T) {
	for _, tc := range []struct {
		cage  types.AGYCageConfig
		login bool
		want  []string
	}{
		{types.AGYCageConfig{}, false, []string{"acp"}},
		{types.AGYCageConfig{}, true, []string{"acp", "--login"}},
		{types.AGYCageConfig{LoginArgs: []string{}}, true, []string{"acp"}},
		{types.AGYCageConfig{Program: "agy"}, false, nil},
	} {
		if got := commandArgs(tc.cage, "", tc.login, nil); !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("unexpected AGY arguments: %q, want %q", got, tc.want)
		}
	}
	got := isolatedBrowserArgs("/cage-home", types.VaultConfig{ListenPort: 23456},
		[]string{"--proxy-server=direct://", "--user-data-dir", "/host-profile", "--enable-quic", "--new-window", "https://example.test"})
	want := []string{"--user-data-dir=" + filepath.Join("/cage-home", "browser-profile"), "--proxy-server=socks5://127.0.0.1:23456"}
	if !reflect.DeepEqual(got[:2], want) || !reflect.DeepEqual(got[len(got)-2:], []string{"--new-window", "https://example.test"}) || len(got) != 12 {
		t.Fatalf("unexpected browser args: %q", got)
	}
	if SanitizeSlug("Работа") == SanitizeSlug("Личное") || SanitizeSlug("Работа") != SanitizeSlug("работа") {
		t.Fatal("non-ASCII slugs must be stable and distinct")
	}

	// Verify T3 Code direct invocations (--version, acp with host flags, usage --json with host --log-file)
	containerAGY := types.AGYCageConfig{
		Program:          "agy",
		Args:             []string{"acp"},
		RuntimeMode:      types.CageModeContainer,
		DisableTelemetry: true,
	}
	if got := commandArgs(containerAGY, "", false, []string{"--version"}); !reflect.DeepEqual(got, []string{"--version"}) {
		t.Fatalf("expected --version passthrough, got %q", got)
	}
	if got := commandArgs(containerAGY, "", false, []string{"--log-file", "/var/folders/tmp/usage.log", "usage", "--json"}); !reflect.DeepEqual(got, []string{"--log-file", "/tmp/agy-cli.log", "usage", "--json"}) {
		t.Fatalf("expected sanitized usage probe args, got %q", got)
	}
	if got := commandArgs(containerAGY, "", false, []string{"acp", "--gemini-dir", "/Users/demo/.t3/p", "--app-data-dir", "antigravity-acp", "--log-file", "/Users/demo/.t3/acp.log"}); !reflect.DeepEqual(got, []string{"acp", "--gemini-dir", "/home/agent/.gemini", "--app-data-dir", "antigravity-cli", "--disable-telemetry", "--log-file", "/tmp/agy-cli.log"}) {
		t.Fatalf("expected sanitized container acp args, got %q", got)
	}
}
