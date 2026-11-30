package store

import (
	"encoding/json"
	"fmt"
	"net/netip"
)

// The types below freeze the JSON shapes a migration step reads and
// writes. Later changes of the domain types must not change what an old
// step produces, so the steps never use domain types.

// hostAccessRuleV1 is a host-access rule of settings.json version 1.
type hostAccessRuleV1 struct {
	ID         string `json:"id"`
	Protocol   string `json:"protocol"`
	Port       int    `json:"port"`
	SourceCIDR string `json:"sourceCidr"`
	Enabled    bool   `json:"enabled"`
	Comment    string `json:"comment"`
}

// firewallV2 is the firewall object of settings.json version 2.
type firewallV2 struct {
	DropInvalid        bool             `json:"dropInvalid"`
	MSSClamp           bool             `json:"mssClamp"`
	SYNFloodProtection bool             `json:"synFloodProtection"`
	PingLimit          bool             `json:"pingLimit"`
	Rules              []firewallRuleV2 `json:"rules"`
}

type firewallRuleV2 struct {
	ID              string        `json:"id"`
	Name            string        `json:"name"`
	Direction       string        `json:"direction"`
	Action          string        `json:"action"`
	Protocol        string        `json:"protocol"`
	Source          string        `json:"source"`
	Destination     destinationV2 `json:"destination"`
	DestinationPort portRangeV2   `json:"destinationPort"`
	Enabled         bool          `json:"enabled"`
	Comment         string        `json:"comment"`
}

type destinationV2 struct {
	Kind string `json:"kind"`
	CIDR string `json:"cidr,omitempty"`
}

type portRangeV2 struct {
	From int `json:"from"`
}

// migrateSettingsV1ToV2 turns every host-access rule into an inbound rule
// to this device (SPEC §16.3), named like "Host port 5001/tcp", and adds
// the global firewall settings with every protection on (SPEC §16.1a).
func migrateSettingsV1ToV2(doc map[string]json.RawMessage) error {
	var hostRules []hostAccessRuleV1
	if raw, ok := doc["hostAccessRules"]; ok {
		if err := json.Unmarshal(raw, &hostRules); err != nil {
			return fmt.Errorf("hostAccessRules: %w", err)
		}
	}
	firewall := firewallV2{DropInvalid: true, MSSClamp: true, SYNFloodProtection: true, PingLimit: true,
		Rules: make([]firewallRuleV2, 0, len(hostRules))}
	for _, rule := range hostRules {
		firewall.Rules = append(firewall.Rules, firewallRuleV2{
			ID:              rule.ID,
			Name:            fmt.Sprintf("Host port %d/%s", rule.Port, rule.Protocol),
			Direction:       "inbound",
			Action:          "accept",
			Protocol:        rule.Protocol,
			Source:          rule.SourceCIDR,
			Destination:     destinationV2{Kind: "host"},
			DestinationPort: portRangeV2{From: rule.Port},
			Enabled:         rule.Enabled,
			Comment:         rule.Comment,
		})
	}
	raw, err := json.Marshal(firewall)
	if err != nil {
		return fmt.Errorf("encode firewall: %w", err)
	}
	delete(doc, "hostAccessRules")
	doc["firewall"] = raw
	return nil
}

// migrateSettingsV2ToV3 makes every rule destination a plain string (SPEC
// §16.3): {"kind":"address","cidr":X} becomes X, a /32 written as the bare
// address; {"kind":"host"} becomes an empty destination with
// "legacyHost": true, because only the running host knows its address.
// Every other field of the rules stays as it is.
func migrateSettingsV2ToV3(doc map[string]json.RawMessage) error {
	raw, ok := doc["firewall"]
	if !ok {
		return nil
	}
	var firewall map[string]json.RawMessage
	if err := json.Unmarshal(raw, &firewall); err != nil {
		return fmt.Errorf("firewall: %w", err)
	}
	rawRules, ok := firewall["rules"]
	if !ok {
		return nil
	}
	var rules []map[string]json.RawMessage
	if err := json.Unmarshal(rawRules, &rules); err != nil {
		return fmt.Errorf("firewall.rules: %w", err)
	}
	for i, rule := range rules {
		if err := migrateDestinationV2ToV3(rule); err != nil {
			return fmt.Errorf("firewall.rules[%d]: %w", i, err)
		}
	}
	if err := setJSON(firewall, "rules", rules); err != nil {
		return err
	}
	return setJSON(doc, "firewall", firewall)
}

func migrateDestinationV2ToV3(rule map[string]json.RawMessage) error {
	if rule == nil {
		return fmt.Errorf("is not an object")
	}
	var destination destinationV2
	if raw, ok := rule["destination"]; ok {
		if err := json.Unmarshal(raw, &destination); err != nil {
			return fmt.Errorf("destination: %w", err)
		}
	}
	plain := destination.CIDR
	if prefix, err := netip.ParsePrefix(plain); err == nil && prefix.IsSingleIP() {
		plain = prefix.Addr().String()
	}
	if destination.Kind == "host" {
		plain = ""
		rule["legacyHost"] = json.RawMessage("true")
	}
	return setJSON(rule, "destination", plain)
}

// migrateSettingsV3ToV4 adds an empty rememberedSessions list (SPEC §8):
// version 3 kept every session in memory only.
func migrateSettingsV3ToV4(doc map[string]json.RawMessage) error {
	doc["rememberedSessions"] = json.RawMessage("[]")
	return nil
}

// publicIPLookupV5 is the publicIpLookup object of settings.json version 5.
type publicIPLookupV5 struct {
	Enabled bool   `json:"enabled"`
	URL     string `json:"url"`
}

// migrateSettingsV4ToV5 adds the public IP detection (SPEC §6.1), on and
// asking api.ipify.org, so existing installations detect it too.
func migrateSettingsV4ToV5(doc map[string]json.RawMessage) error {
	return setJSON(doc, "publicIpLookup", publicIPLookupV5{Enabled: true, URL: "https://api.ipify.org"})
}

// localAccessV6 is the localAccess object of settings.json version 6.
type localAccessV6 struct {
	SkipLogin      bool   `json:"skipLogin"`
	TrustedNetwork string `json:"trustedNetwork"`
}

// migrateSettingsV5ToV6 adds the local-access setting (SPEC §8.3), off, so
// existing installations keep requiring a login on every listener.
func migrateSettingsV5ToV6(doc map[string]json.RawMessage) error {
	return setJSON(doc, "localAccess", localAccessV6{})
}

func setJSON(object map[string]json.RawMessage, key string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("encode %s: %w", key, err)
	}
	object[key] = raw
	return nil
}
