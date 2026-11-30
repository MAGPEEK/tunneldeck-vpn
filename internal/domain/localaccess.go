package domain

import "net/netip"

// maxTrustedNetworkLength bounds the CIDR string; a full IPv6 prefix such as
// 2001:db8:0000:0000:0000:0000:0000:0000/128 stays well under it.
const maxTrustedNetworkLength = 64

// LocalAccess lets clients inside a trusted LAN range reach the UI without
// signing in (SPEC §8.3). It never applies to the remote HTTPS listener,
// which always requires a login, whatever the client address.
type LocalAccess struct {
	// SkipLogin lets a request from TrustedNetwork on the LAN listener skip
	// the login.
	SkipLogin bool `json:"skipLogin"`
	// TrustedNetwork is a single IP address (192.168.1.50) or a CIDR range
	// (192.168.1.0/24) whose clients may skip the login. It is required when
	// SkipLogin is on and must be a private range, so the login can never be
	// skipped for a public address.
	TrustedNetwork string `json:"trustedNetwork"`
}

// DefaultLocalAccess is off: every client signs in.
func DefaultLocalAccess() LocalAccess {
	return LocalAccess{}
}

// Validate requires, whenever TrustedNetwork is given, a valid CIDR in a
// private range, and requires one when SkipLogin is on.
func (l LocalAccess) Validate() error {
	v := &ValidationError{}
	switch {
	case l.TrustedNetwork == "":
		if l.SkipLogin {
			v.AddIssue("trustedNetwork", Issue("local_access_network_required"), "is required when the login is skipped")
		}
	case len(l.TrustedNetwork) > maxTrustedNetworkLength:
		v.AddIssue("trustedNetwork", Issue("local_access_network_invalid"), "must be a CIDR range such as 192.168.1.0/24")
	default:
		checkTrustedNetwork(v, l.TrustedNetwork)
	}
	return v.OrNil()
}

func checkTrustedNetwork(v *ValidationError, raw string) {
	prefix, err := parseTrustedNetwork(raw)
	if err != nil {
		v.AddIssue("trustedNetwork", Issue("local_access_network_invalid"),
			"must be an IP address such as 192.168.1.50 or a CIDR range such as 192.168.1.0/24")
		return
	}
	if !isPrivatePrefix(prefix) {
		v.AddIssue("trustedNetwork", Issue("local_access_network_not_private"),
			"must be a private LAN address, never a public address")
	}
}

// parseTrustedNetwork accepts a single IP address, taken as a /32 or /128,
// or a CIDR range, and returns it as a masked prefix.
func parseTrustedNetwork(raw string) (netip.Prefix, error) {
	if addr, err := netip.ParseAddr(raw); err == nil {
		return netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen()), nil
	}
	prefix, err := netip.ParsePrefix(raw)
	if err != nil {
		return netip.Prefix{}, err
	}
	return prefix.Masked(), nil
}

// isPrivatePrefix reports whether every address of prefix is private: its
// base address is loopback, link-local, private (RFC 1918, ULA) or
// carrier-grade NAT (RFC 6598). The default route and public ranges are
// rejected, so trusting them is impossible.
func isPrivatePrefix(prefix netip.Prefix) bool {
	addr := prefix.Masked().Addr()
	return addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsPrivate() ||
		cgnatPrefix.Contains(addr)
}

// Trusts reports whether a client at ip, reaching the LAN listener, may skip
// the login. It is false unless SkipLogin is on and ip is a valid address
// inside a valid, private TrustedNetwork.
func (l LocalAccess) Trusts(ip string) bool {
	if !l.SkipLogin || l.TrustedNetwork == "" {
		return false
	}
	prefix, err := parseTrustedNetwork(l.TrustedNetwork)
	if err != nil || !isPrivatePrefix(prefix) {
		return false
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	return prefix.Contains(addr.Unmap())
}
