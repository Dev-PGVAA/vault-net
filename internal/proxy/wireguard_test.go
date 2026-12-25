package proxy

import (
	"context"
	"os/exec"
	"testing"

	"vaultnet/internal/types"
)

func TestWireGuardParseAndSingBoxCheck(t *testing.T) {
	conf := `# DE Frankfurt WG
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.66.0.2/32

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
Endpoint = 198.51.100.10:51820
AllowedIPs = 0.0.0.0/0
`
	nodes, audit, err := ParseInputWithAudit(conf, "Manual")
	if err != nil {
		t.Fatalf("parse wireguard conf: %v", err)
	}
	if len(nodes) != 1 || audit.ImportedCount != 1 {
		t.Fatalf("expected 1 node, got %d (audit=%+v)", len(nodes), audit)
	}
	n := nodes[0]
	if n.Protocol != types.ProtoWireGuard || n.Server != "198.51.100.10" || n.Port != 51820 {
		t.Fatalf("unexpected wireguard node: %+v", n)
	}

	vault := types.VaultConfig{
		ID:          "wg-test",
		SidecarPort: 24899,
	}
	cfgJSON, err := BuildVaultSingBoxConfig(vault, n, nil)
	if err != nil {
		t.Fatalf("build vault sing-box config with wireguard: %v", err)
	}
	if _, err := exec.LookPath("sing-box"); err == nil {
		if err := ValidateWithSingBox(context.Background(), cfgJSON); err != nil {
			t.Fatalf("sing-box check failed for wireguard config: %v\n%s", err, string(cfgJSON))
		}
	}

	uri := "wg://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=@198.51.100.11:51820?public_key=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=&address=10.66.0.3/32#WG-URI"
	uriNode, err := ParseURI(uri)
	if err != nil {
		t.Fatalf("parse wg URI: %v", err)
	}
	if uriNode.Protocol != types.ProtoWireGuard || uriNode.Name != "WG-URI" {
		t.Fatalf("unexpected URI node: %+v", uriNode)
	}
}
