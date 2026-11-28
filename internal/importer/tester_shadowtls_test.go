package importer

import (
	"testing"

	"github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

// A shadow-tls node is two outbounds. The probe box must contain both, otherwise
// the shadowsocks layer detours to a tag that was never registered and sing-box
// fails with "outbound detour not found".
func TestStartProxyBoxRegistersEveryLayer(t *testing.T) {
	const nodeURI = "ss://MjAyMi1ibGFrZTMtYWVzLTI1Ni1nY206TURFeU16UTFOamM0T1dGaVkyUmxaakF4TWpNME5UWTNPRGxoWW1Oa1pXWT06Wm1Wa1kySmhPVGczTmpVME16SXhNR1psWkdOaVlUazROelkxTkRNeU1UQT0@node.example.net:18801/?plugin=shadow-tls%3Bhost%3Dexample.com%3Bpassword%3Ds3cr3t%21pa%26ss%3Bversion%3D3#HK"

	outbounds := buildShadowTLSFixture(t, nodeURI)
	if len(outbounds) != 2 {
		t.Fatalf("outbounds = %d, want 2", len(outbounds))
	}

	instance, port, err := startProxyBox(t.Context(), "test-shadowtls", outbounds)
	if err != nil {
		t.Fatalf("startProxyBox() error = %v (detour target missing?)", err)
	}
	defer instance.Close()
	if port == 0 {
		t.Fatal("startProxyBox() returned no port")
	}

	// The single-layer call form used to be the bug: passing only the terminal
	// outbound must still be detectable as a failure.
	if _, _, err := startProxyBox(t.Context(), "test-shadowtls", outbounds[1:]); err == nil {
		t.Fatal("expected detour-not-found failure when the transport layer is omitted")
	}
}

// buildShadowTLSFixture builds the two outbounds for a shadow-tls URI without
// pulling the builder package in, which would create an import cycle.
func buildShadowTLSFixture(t *testing.T, uri string) []option.Outbound {
	t.Helper()
	transport := option.Outbound{
		Type: constant.TypeShadowTLS,
		Tag:  "test-shadowtls-shadowtls",
		Options: &option.ShadowTLSOutboundOptions{
			ServerOptions:               option.ServerOptions{Server: "node.example.net", ServerPort: 18801},
			Version:                     3,
			Password:                    "s3cr3t!pa&ss",
			OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{TLS: &option.OutboundTLSOptions{Enabled: true, ServerName: "example.com", Insecure: true}},
		},
	}
	ss := option.Outbound{
		Type: constant.TypeShadowsocks,
		Tag:  "test-shadowtls",
		Options: &option.ShadowsocksOutboundOptions{
			ServerOptions: option.ServerOptions{Server: "node.example.net", ServerPort: 18801},
			Method:        "2022-blake3-aes-256-gcm",
			Password:      "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=:ZmVkY2JhOTg3NjU0MzIxMGZlZGNiYTk4NzY1NDMyMTA=",
			DialerOptions: option.DialerOptions{Detour: "test-shadowtls-shadowtls"},
		},
	}
	_ = uri
	return []option.Outbound{transport, ss}
}
