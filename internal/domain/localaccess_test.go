package domain

import (
	"errors"
	"testing"
)

func TestLocalAccessValidate(t *testing.T) {
	tests := []struct {
		name      string
		access    LocalAccess
		wantField string // "" means valid
	}{
		{name: "default off", access: LocalAccess{}},
		{name: "off with a stored address stays valid", access: LocalAccess{TrustedNetwork: "192.168.1.0/24"}},
		{name: "on with a single IP", access: LocalAccess{SkipLogin: true, TrustedNetwork: "192.168.1.50"}},
		{name: "on with a private range", access: LocalAccess{SkipLogin: true, TrustedNetwork: "10.0.0.0/8"}},
		{name: "on without a network", access: LocalAccess{SkipLogin: true}, wantField: "trustedNetwork"},
		{name: "garbage address", access: LocalAccess{SkipLogin: true, TrustedNetwork: "not-an-ip"}, wantField: "trustedNetwork"},
		{name: "public address rejected", access: LocalAccess{SkipLogin: true, TrustedNetwork: "8.8.8.8"}, wantField: "trustedNetwork"},
		{name: "public range rejected", access: LocalAccess{SkipLogin: true, TrustedNetwork: "203.0.113.0/24"}, wantField: "trustedNetwork"},
		{name: "default route rejected", access: LocalAccess{SkipLogin: true, TrustedNetwork: "0.0.0.0/0"}, wantField: "trustedNetwork"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.access.Validate()
			if tt.wantField == "" {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				return
			}
			var v *ValidationError
			if !errors.As(err, &v) {
				t.Fatalf("Validate() = %v, want a *ValidationError", err)
			}
			if _, ok := v.Fields[tt.wantField]; !ok {
				t.Errorf("Validate() fields = %v, want field %q", v.Fields, tt.wantField)
			}
		})
	}
}

func TestLocalAccessTrusts(t *testing.T) {
	tests := []struct {
		name   string
		access LocalAccess
		ip     string
		want   bool
	}{
		{name: "single IP matches", access: LocalAccess{SkipLogin: true, TrustedNetwork: "192.168.2.50"}, ip: "192.168.2.50", want: true},
		{name: "single IP does not match another", access: LocalAccess{SkipLogin: true, TrustedNetwork: "192.168.2.50"}, ip: "192.168.2.51"},
		{name: "range contains the client", access: LocalAccess{SkipLogin: true, TrustedNetwork: "192.168.2.0/24"}, ip: "192.168.2.77", want: true},
		{name: "range excludes a client outside it", access: LocalAccess{SkipLogin: true, TrustedNetwork: "192.168.2.0/24"}, ip: "192.168.3.1"},
		{name: "off never trusts", access: LocalAccess{TrustedNetwork: "192.168.2.0/24"}, ip: "192.168.2.1"},
		{name: "empty network never trusts", access: LocalAccess{SkipLogin: true}, ip: "192.168.2.1"},
		{name: "invalid client IP", access: LocalAccess{SkipLogin: true, TrustedNetwork: "192.168.2.0/24"}, ip: "nonsense"},
		{name: "public network never trusts even on match", access: LocalAccess{SkipLogin: true, TrustedNetwork: "8.8.8.0/24"}, ip: "8.8.8.8"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.access.Trusts(tt.ip); got != tt.want {
				t.Errorf("Trusts(%q) = %v, want %v", tt.ip, got, tt.want)
			}
		})
	}
}
