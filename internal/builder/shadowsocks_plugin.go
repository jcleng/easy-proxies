package builder

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

// ShadowTLSOutboundTagSuffix is appended to a node tag to name its shadow-tls
// transport outbound. Exported so runtime managers can clean up both layers.
const ShadowTLSOutboundTagSuffix = "-shadowtls"

// shadowsocksPlugin holds a normalised SIP003 plugin declaration.
type shadowsocksPlugin struct {
	Name    string
	Options string
}

// shadowTLSConfig is the parsed client side of a shadow-tls plugin declaration.
type shadowTLSConfig struct {
	Host     string
	Password string
	Version  int
}

// parseShadowsocksPlugin normalises a SIP003 plugin declaration into a plugin
// name and its options, accepting both the standard two-parameter form and the
// legacy form that packs options into the plugin parameter.
func parseShadowsocksPlugin(rawPlugin, rawPluginOpts string) (shadowsocksPlugin, error) {
	value := strings.TrimSpace(rawPlugin)
	if value == "" {
		return shadowsocksPlugin{}, nil
	}

	// Non-standard share links (common in practice) pack the options into the
	// plugin parameter itself, e.g. "plugin=shadow-tls;host=a;password=b".
	name, inlineOpts, _ := strings.Cut(value, ";")
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return shadowsocksPlugin{}, fmt.Errorf("shadowsocks plugin name is empty")
	}

	opts := strings.TrimSpace(rawPluginOpts)
	if inlineOpts != "" {
		if opts != "" {
			opts = inlineOpts + ";" + opts
		} else {
			opts = inlineOpts
		}
	}

	switch name {
	case "obfs", "obfs-local", "simple-obfs":
		return shadowsocksPlugin{Name: "obfs-local", Options: opts}, nil
	case "v2ray-plugin":
		return shadowsocksPlugin{Name: "v2ray-plugin", Options: opts}, nil
	case "shadow-tls", "shadowtls":
		return shadowsocksPlugin{Name: "shadow-tls", Options: opts}, nil
	default:
		return shadowsocksPlugin{}, fmt.Errorf("unsupported shadowsocks plugin: %s", rawPlugin)
	}
}

// parseShadowTLSOptions parses "host=...;password=...;version=3". Values may be
// escaped per SIP003 rules, so '=' and ';' inside a value are kept together when
// they are backslash escaped.
func parseShadowTLSOptions(options string) shadowTLSConfig {
	config := shadowTLSConfig{Version: 3}
	for key, value := range splitSIP003Options(options) {
		switch strings.ToLower(key) {
		case "host", "sni", "servername":
			config.Host = value
		case "password", "passwd":
			config.Password = value
		case "version":
			if parsed, err := strconv.Atoi(strings.TrimSpace(value)); err == nil && parsed > 0 {
				config.Version = parsed
			}
		}
	}
	return config
}

// splitSIP003Options splits "a=1;b=2" honouring SIP003 backslash escaping.
func splitSIP003Options(raw string) map[string]string {
	result := make(map[string]string)
	var current strings.Builder
	flush := func() {
		pair := current.String()
		current.Reset()
		if pair == "" {
			return
		}
		key, value, found := strings.Cut(pair, "=")
		key = strings.TrimSpace(key)
		if key == "" {
			return
		}
		if !found {
			value = "1"
		}
		result[key] = value
	}
	escaped := false
	for _, r := range raw {
		switch {
		case escaped:
			current.WriteRune(r)
			escaped = false
		case r == '\\':
			escaped = true
		case r == ';':
			flush()
		default:
			current.WriteRune(r)
		}
	}
	flush()
	return result
}

// buildShadowsocksPluginOptions parses the SIP003 plugin declaration. Legacy
// links pack the whole "name;key=value" blurb into plugin, so both parameters
// are considered together.
func buildShadowsocksPluginOptions(u *url.URL) (shadowsocksPlugin, error) {
	query := u.Query()
	return parseShadowsocksPlugin(query.Get("plugin"), query.Get("plugin_opts"))
}

// buildShadowTLSOutbounds turns a shadow-tls SS node into the two outbounds that
// sing-box needs: a shadow-tls transport plus the shadowsocks layer riding on it.
func buildShadowTLSOutbounds(tag, method, password string, server option.ServerOptions, config shadowTLSConfig, udpOverTCP bool, skipCertVerify bool) ([]option.Outbound, error) {
	if config.Password == "" {
		return nil, fmt.Errorf("shadow-tls plugin requires a password")
	}
	host := config.Host
	if host == "" {
		host = server.Server
	}
	version := config.Version
	if version <= 0 {
		version = 3
	}

	tlsOptions := option.OutboundTLSOptions{
		Enabled:    true,
		ServerName: host,
		// A tampered certificate would break the disguise, so verification is
		// only disabled on request.
		Insecure: skipCertVerify,
		ALPN:     badoption.Listable[string]{"h2", "http/1.1"},
	}
	if version == 1 {
		// v1 pins TLS 1.2, mirroring the upstream client.
		tlsOptions.MinVersion = "1.2"
		tlsOptions.MaxVersion = "1.2"
	}

	shadowTag := tag + ShadowTLSOutboundTagSuffix
	if tag == "" {
		shadowTag = "shadowtls"
	}
	shadowOptions := option.ShadowTLSOutboundOptions{
		ServerOptions:               server,
		Version:                     version,
		Password:                    config.Password,
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{TLS: &tlsOptions},
	}

	ssOptions := option.ShadowsocksOutboundOptions{
		ServerOptions: server,
		Method:        method,
		Password:      password,
		DialerOptions: option.DialerOptions{Detour: shadowTag},
	}
	if udpOverTCP {
		ssOptions.UDPOverTCP = &option.UDPOverTCPOptions{Enabled: true}
	}

	return []option.Outbound{
		{Type: C.TypeShadowTLS, Tag: shadowTag, Options: &shadowOptions},
		{Type: C.TypeShadowsocks, Tag: tag, Options: &ssOptions},
	}, nil
}

// decodeShadowsocksUserInfo decodes the base64 method:password blob. Standard
// base64 silently truncates input whose padding is misplaced, so the strict
// variants are tried first and a wrong-padding result is rejected.
func decodeShadowsocksUserInfo(userInfo string) ([]byte, error) {
	encodings := []*base64.Encoding{
		base64.RawURLEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
	}
	var firstErr error
	for _, encoding := range encodings {
		decoded, err := encoding.DecodeString(userInfo)
		if err == nil {
			return decoded, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	return nil, firstErr
}
