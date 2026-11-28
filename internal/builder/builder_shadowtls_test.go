package builder

import (
	"strings"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

// shadowTLSNodeURI mirrors the shape of share links seen in the wild: the plugin
// parameter packs the shadow-tls options instead of using plugin_opts, the
// password contains an '&', and the userinfo base64 has no padding.
const shadowTLSNodeURI = "ss://MjAyMi1ibGFrZTMtYWVzLTI1Ni1nY206TURFeU16UTFOamM0T1dGaVkyUmxaakF4TWpNME5UWTNPRGxoWW1Oa1pXWT06Wm1Wa1kySmhPVGczTmpVME16SXhNR1psWkdOaVlUazROelkxTkRNeU1UQT0@node.example.net:18801/?plugin=shadow-tls%3Bhost%3Dexample.com%3Bpassword%3Ds3cr3t%21pa%26ss%3Bversion%3D3#HK"

func TestBuildShadowsocksShadowTLSOutbounds(t *testing.T) {
	outbounds, err := BuildSingleNodeOutbounds("hk-01", shadowTLSNodeURI, false)
	if err != nil {
		t.Fatalf("BuildSingleNodeOutbounds() error = %v", err)
	}
	if len(outbounds) != 2 {
		t.Fatalf("outbounds = %d, want 2 (shadow-tls transport + shadowsocks)", len(outbounds))
	}

	transport := outbounds[0]
	if transport.Type != C.TypeShadowTLS {
		t.Fatalf("transport type = %q, want %q", transport.Type, C.TypeShadowTLS)
	}
	transportOptions, ok := transport.Options.(*option.ShadowTLSOutboundOptions)
	if !ok {
		t.Fatalf("transport options = %T", transport.Options)
	}
	if transportOptions.Password != "s3cr3t!pa&ss" {
		t.Fatalf("shadow-tls password = %q", transportOptions.Password)
	}
	if transportOptions.Version != 3 {
		t.Fatalf("shadow-tls version = %d, want 3", transportOptions.Version)
	}
	if transportOptions.TLS == nil || transportOptions.TLS.ServerName != "example.com" {
		t.Fatalf("shadow-tls TLS = %#v, want sni example.com", transportOptions.TLS)
	}

	ss := outbounds[1]
	if ss.Type != C.TypeShadowsocks {
		t.Fatalf("ss type = %q, want %q", ss.Type, C.TypeShadowsocks)
	}
	ssOptions, ok := ss.Options.(*option.ShadowsocksOutboundOptions)
	if !ok {
		t.Fatalf("ss options = %T", ss.Options)
	}
	if ssOptions.Method != "2022-blake3-aes-256-gcm" {
		t.Fatalf("method = %q", ssOptions.Method)
	}
	// A truncated password would still look plausible, so compare in full.
	const wantPassword = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=:ZmVkY2JhOTg3NjU0MzIxMGZlZGNiYTk4NzY1NDMyMTA="
	if ssOptions.Password != wantPassword {
		t.Fatalf("password = %q, want %q", ssOptions.Password, wantPassword)
	}
	if ssOptions.DialerOptions.Detour != transport.Tag {
		t.Fatalf("detour = %q, want %q", ssOptions.DialerOptions.Detour, transport.Tag)
	}
}

func TestBuildShadowsocksPluginSplitsInlineOptions(t *testing.T) {
	// Standard plugin_opts form with the plugin name only.
	uri := "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpzZWNyZXQ=@example.com:2377?plugin=shadow-tls&plugin_opts=sni%3Dcover.example.net%3Bpassword%3Dpw%3Bversion%3D2#n"
	outbounds, err := BuildSingleNodeOutbounds("n", uri, false)
	if err != nil {
		t.Fatalf("BuildSingleNodeOutbounds() error = %v", err)
	}
	transportOptions := outbounds[0].Options.(*option.ShadowTLSOutboundOptions)
	if transportOptions.Version != 2 {
		t.Fatalf("version = %d, want 2", transportOptions.Version)
	}
	if transportOptions.TLS == nil || transportOptions.TLS.ServerName != "cover.example.net" {
		t.Fatalf("sni = %#v", transportOptions.TLS)
	}
	if transportOptions.Password != "pw" {
		t.Fatalf("password = %q", transportOptions.Password)
	}
}

func TestBuildShadowsocksPluginRejectsUnknown(t *testing.T) {
	uri := "ss://YWVzLTI1Ni1nY206cGFzcw==@example.com:8388?plugin=mystery-plugin#x"
	_, err := BuildSingleNodeOutbounds("x", uri, false)
	if err == nil {
		t.Fatal("expected error for unsupported plugin")
	}
	if !strings.Contains(err.Error(), "unsupported shadowsocks plugin") {
		t.Fatalf("error = %v", err)
	}
}

func TestBuildShadowsocksShadowTLSRequiresPassword(t *testing.T) {
	uri := "ss://YWVzLTI1Ni1nY206cGFzcw==@example.com:8388?plugin=shadow-tls%3Bhost%3Dexample.com%3Bversion%3D3#x"
	_, err := BuildSingleNodeOutbounds("x", uri, false)
	if err == nil || !strings.Contains(err.Error(), "requires a password") {
		t.Fatalf("error = %v, want missing password error", err)
	}
}

func TestParseShadowTLSOptionsEscapedSemicolon(t *testing.T) {
	// An escaped ';' must stay inside the value rather than splitting the pair.
	config := parseShadowTLSOptions(`host=a.example;password=pa\;ss;version=1`)
	if config.Password != "pa;ss" {
		t.Fatalf("password = %q, want %q", config.Password, "pa;ss")
	}
	if config.Host != "a.example" {
		t.Fatalf("host = %q", config.Host)
	}
	if config.Version != 1 {
		t.Fatalf("version = %d", config.Version)
	}
}

func TestDecodeShadowsocksUserInfoKeepsTrailingData(t *testing.T) {
	// Standard base64 decodes this with an error but a truncated result; decoding
	// must fail over to the raw variant and keep the full payload.
	const userInfo = "MjAyMi1ibGFrZTMtYWVzLTI1Ni1nY206TURFeU16UTFOamM0T1dGaVkyUmxaakF4TWpNME5UWTNPRGxoWW1Oa1pXWT06Wm1Wa1kySmhPVGczTmpVME16SXhNR1psWkdOaVlUazROelkxTkRNeU1UQT0"
	decoded, err := decodeShadowsocksUserInfo(userInfo)
	if err != nil {
		t.Fatalf("decodeShadowsocksUserInfo() error = %v", err)
	}
	const wantDecoded = "2022-blake3-aes-256-gcm:MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=:ZmVkY2JhOTg3NjU0MzIxMGZlZGNiYTk4NzY1NDMyMTA="
	if string(decoded) != wantDecoded {
		t.Fatalf("decoded = %q, want %q", decoded, wantDecoded)
	}
}
