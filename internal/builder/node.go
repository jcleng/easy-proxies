package builder

import (
	"fmt"
	"net/url"
	"strings"

	"easy_proxies/internal/config"
	"easy_proxies/internal/proxychain"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/auth"
)

type NodeValidationFailure struct {
	Name   string
	Port   uint16
	Reason string
}

func ValidateNodeConfig(cfg *config.Config, node config.NodeConfig) error {
	if cfg == nil {
		return fmt.Errorf("config is nil")
	}
	tag := NodeTag(node.Name)
	if tag == "" {
		tag = "node-validation"
	}
	if strings.TrimSpace(node.ChainProfileID) == "" {
		_, err := buildNodeOutbounds(tag, node.URI, cfg.SkipCertVerify)
		return err
	}
	profile, ok := proxychain.Find(cfg.ChainProfiles, node.ChainProfileID)
	if !ok || !profile.Enabled {
		return fmt.Errorf("chain profile %q is missing or disabled", node.ChainProfileID)
	}
	if len(profile.Hops) == 0 {
		return fmt.Errorf("chain profile %q has no hops", profile.Name)
	}
	hops := make([]string, 0, len(profile.Hops))
	for _, hop := range profile.Hops {
		hops = append(hops, hop.URI)
	}
	previousEntryTag, err := chainEntryTag(tag+"-baseline", hops, cfg.SkipCertVerify)
	if err != nil {
		return err
	}
	terminalOutbounds, err := buildNodeOutbounds(tag, node.URI, cfg.SkipCertVerify)
	if err != nil {
		return err
	}
	if err := validateDetourTransport(node.URI, hops[len(hops)-1]); err != nil {
		return err
	}
	// A multi-layer node (shadow-tls) enters through its first outbound.
	return SetOutboundDetour(&terminalOutbounds[0], previousEntryTag)
}

// chainEntryTag reports the tag of the outbound a chain's last member exposes as
// its entry point. For multi-layer members (shadow-tls) that is the transport
// layer, not the tag of the node itself.
func chainEntryTag(terminalTag string, hopURIs []string, skipCertVerify bool) (string, error) {
	tag := fmt.Sprintf("%s-hop-%d", terminalTag, len(hopURIs))
	layers, err := buildNodeOutbounds(tag, hopURIs[len(hopURIs)-1], skipCertVerify)
	if err != nil {
		return "", err
	}
	if len(layers) == 0 {
		return "", fmt.Errorf("uri %q produced no outbound", hopURIs[len(hopURIs)-1])
	}
	return layers[0].Tag, nil
}

func ValidateNodeConfigs(cfg *config.Config) []NodeValidationFailure {
	if cfg == nil {
		return []NodeValidationFailure{{Reason: "config is nil"}}
	}
	failures := make([]NodeValidationFailure, 0)
	for _, node := range cfg.Nodes {
		if err := ValidateNodeConfig(cfg, node); err != nil {
			failures = append(failures, NodeValidationFailure{
				Name:   node.Name,
				Port:   node.Port,
				Reason: err.Error(),
			})
		}
	}
	return failures
}

func BuildSingleNodeOutbound(tag, uri string, skipCertVerify bool) (option.Outbound, error) {
	return buildNodeOutbound(tag, uri, skipCertVerify)
}

// BuildSingleNodeOutbounds returns every outbound needed by one node URI. Callers
// that register outbounds with sing-box must use all of them, otherwise nodes
// built on a transport layer (shadow-tls) lose that layer.
func BuildSingleNodeOutbounds(tag, uri string, skipCertVerify bool) ([]option.Outbound, error) {
	return buildNodeOutbounds(tag, uri, skipCertVerify)
}

func SetOutboundDetour(outbound *option.Outbound, detour string) error {
	wrapper, ok := outbound.Options.(option.DialerOptionsWrapper)
	if !ok {
		return fmt.Errorf("outbound type %q does not support detour", outbound.Type)
	}
	dialerOptions := wrapper.TakeDialerOptions()
	dialerOptions.Detour = detour
	wrapper.ReplaceDialerOptions(dialerOptions)
	return nil
}

func BuildChainOutbounds(terminalTag, terminalURI string, hopURIs []string, skipCertVerify bool) ([]option.Outbound, error) {
	outbounds := make([]option.Outbound, 0, len(hopURIs)+1)
	previousTag := ""
	// appendNode registers every layer of one chain member and wires the inbound
	// detour of that member onto the previous member.
	appendNode := func(tag, uri, detourTag string) error {
		layers, err := buildNodeOutbounds(tag, uri, skipCertVerify)
		if err != nil {
			return err
		}
		if len(layers) == 0 {
			return fmt.Errorf("uri %q produced no outbound", uri)
		}
		if detourTag != "" {
			// Traffic reaches a member through its first layer, so that layer takes
			// the detour; inner layers already point at their own transport.
			if err := SetOutboundDetour(&layers[0], detourTag); err != nil {
				return err
			}
		}
		outbounds = append(outbounds, layers...)
		return nil
	}

	for index, hopURI := range hopURIs {
		if previousTag != "" {
			if err := validateDetourTransport(hopURI, hopURIs[index-1]); err != nil {
				return nil, fmt.Errorf("chain hop %d: %w", index+1, err)
			}
		}
		tag := fmt.Sprintf("%s-hop-%d", terminalTag, index+1)
		if err := appendNode(tag, hopURI, previousTag); err != nil {
			return nil, fmt.Errorf("build chain hop %d: %w", index+1, err)
		}
		previousTag = tag
	}
	if previousTag != "" {
		if err := validateDetourTransport(terminalURI, hopURIs[len(hopURIs)-1]); err != nil {
			return nil, fmt.Errorf("terminal outbound: %w", err)
		}
	}
	if err := appendNode(terminalTag, terminalURI, previousTag); err != nil {
		return nil, fmt.Errorf("build terminal outbound: %w", err)
	}
	return outbounds, nil
}

func validateDetourTransport(outboundURI, detourURI string) error {
	outboundScheme := uriScheme(outboundURI)
	detourScheme := uriScheme(detourURI)
	if (outboundScheme == "hysteria2" || outboundScheme == "hy2" || outboundScheme == "tuic") &&
		(detourScheme == "http" || detourScheme == "https") {
		return fmt.Errorf("%s requires UDP packet dialing, but HTTP detour cannot provide it", outboundScheme)
	}
	return nil
}

func uriScheme(rawURI string) string {
	parsed, err := url.Parse(strings.TrimSpace(rawURI))
	if err != nil {
		return ""
	}
	return strings.ToLower(parsed.Scheme)
}

func NodeTag(name string) string {
	return sanitizeTag(name)
}

// NodeTags assigns each node a unique outbound tag. Generated suffixes are
// reserved too, so a node literally named "x-2" never collides with the
// second "x". reserved holds tags already taken (e.g. chain hops).
func NodeTags(nodes []config.NodeConfig, reserved map[string]struct{}) []string {
	used := make(map[string]struct{}, len(nodes)+len(reserved))
	for tag := range reserved {
		used[tag] = struct{}{}
	}
	tags := make([]string, len(nodes))
	for i, node := range nodes {
		base := sanitizeTag(node.Name)
		if base == "" {
			base = fmt.Sprintf("node-%d", i+1)
		}
		tag := base
		for n := 2; ; n++ {
			if _, taken := used[tag]; !taken {
				break
			}
			tag = fmt.Sprintf("%s-%d", base, n)
		}
		used[tag] = struct{}{}
		tags[i] = tag
	}
	return tags
}

func BuildMultiPortInbound(cfg *config.Config, node config.NodeConfig, outboundTag string) (option.Inbound, error) {
	addr, err := parseAddr(cfg.MultiPort.Address)
	if err != nil {
		return option.Inbound{}, fmt.Errorf("parse multi-port address: %w", err)
	}
	options := &option.HTTPMixedInboundOptions{
		ListenOptions: option.ListenOptions{Listen: addr, ListenPort: node.Port},
	}
	if cfg.MultiPort.Username != "" {
		options.Users = []auth.User{{Username: cfg.MultiPort.Username, Password: cfg.MultiPort.Password}}
	}
	return option.Inbound{Type: C.TypeMixed, Tag: "in-" + outboundTag, Options: options}, nil
}
