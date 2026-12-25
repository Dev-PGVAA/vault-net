package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"vaultnet/internal/store"
	"vaultnet/internal/types"
)

func TestMCPStdioHandshakeAndSecretBoundary(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Update(func(s *types.AppState) error {
		s.Nodes = []types.ProxyNode{{
			ID:         "n1",
			Name:       "DE Node",
			Protocol:   types.ProtoVLESS,
			Server:     "198.51.100.1",
			Port:       443,
			UUID:       "SUPER-SECRET-UUID-1234",
			Password:   "SUPER-SECRET-PASS",
			PrivateKey: "SUPER-SECRET-WG-KEY",
			Country:    "DE",
		}}
		s.Cages = []types.AGYCageConfig{{
			ID:          "claude-api",
			Name:        "claude-api",
			VaultID:     "v1",
			RuntimeMode: types.CageModeContainer,
			Program:     "claude",
		}}
		return nil
	})

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"network","arguments":{"action":"nodes"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"profiles","arguments":{"action":"list"}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	srv := NewServer(st, "http://127.0.0.1:1")
	if err := srv.ServeStdio(context.Background(), strings.NewReader(input), &out); err != nil {
		t.Fatalf("ServeStdio failed: %v", err)
	}

	raw := out.String()
	for _, secret := range []string{"SUPER-SECRET-UUID-1234", "SUPER-SECRET-PASS", "SUPER-SECRET-WG-KEY"} {
		if strings.Contains(raw, secret) {
			t.Fatalf("MCP output leaked secret %q!", secret)
		}
	}

	lines := strings.Split(strings.TrimSpace(raw), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 JSON-RPC responses (notification omitted), got %d:\n%s", len(lines), raw)
	}
	var initResp rpcResponse
	if err := json.Unmarshal([]byte(lines[0]), &initResp); err != nil || initResp.Error != nil {
		t.Fatalf("unexpected initialize response: %s", lines[0])
	}
	if !strings.Contains(lines[1], `"profiles"`) || !strings.Contains(lines[1], `"quarantine"`) {
		t.Fatalf("tools/list missing expected tools: %s", lines[1])
	}
	var profResp struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[3]), &profResp); err != nil || profResp.Result.IsError || len(profResp.Result.Content) == 0 || !strings.Contains(profResp.Result.Content[0].Text, `"claude-api"`) {
		t.Fatalf("profiles/list missing claude-api: %s", lines[3])
	}
}
