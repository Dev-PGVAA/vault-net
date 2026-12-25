//go:build darwin

package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestParseNetworkServiceOrder(t *testing.T) {
	sample := `An asterisk (*) denotes that a network service is disabled.
(1) USB 10/100/1000 LAN
(Hardware Port: USB 10/100/1000 LAN, Device: en6)

(2) Thunderbolt Bridge
(Hardware Port: Thunderbolt Bridge, Device: bridge0)

(3) Wi-Fi
(Hardware Port: Wi-Fi, Device: en0)

(*) Disabled Ethernet
(Hardware Port: Ethernet, Device: en5)

(5) Happ
(Hardware Port: su.ffg.happ, Device: )
`
	got := parseNetworkServiceOrder(sample)
	want := []netServiceEntry{
		{Name: "USB 10/100/1000 LAN", Device: "en6"},
		{Name: "Wi-Fi", Device: "en0"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseNetworkServiceOrder = %+v, want %+v", got, want)
	}
}

func TestParseGetDNSServersOutput(t *testing.T) {
	if got := parseGetDNSServersOutput("There aren't any DNS Servers set on Wi-Fi.\n"); len(got) != 0 {
		t.Fatalf("expected empty DHCP list, got %v", got)
	}
	got := parseGetDNSServersOutput("1.1.1.1\n9.9.9.9\nnot-an-ip\n")
	want := []string{"1.1.1.1", "9.9.9.9"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseGetDNSServersOutput = %v, want %v", got, want)
	}
}

func TestParseTUNConfigParams(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "cfg.json")
	cfg := `{"inbounds":[{"type":"tun","interface_name":"utun88","address":["172.19.0.1/30","fdfe:dcba:9876::1/126"]}]}`
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	tun, dns := parseTUNConfigParams(p)
	if tun != "utun88" || dns != "172.19.0.2" {
		t.Fatalf("got tun=%q dns=%q, want utun88 / 172.19.0.2", tun, dns)
	}
}
