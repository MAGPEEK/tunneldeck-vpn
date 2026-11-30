package store

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"tunneldeck/internal/domain"
)

func TestLocalAccessDefaults(t *testing.T) {
	tests := []struct {
		name string
		file string // "" = no settings file
		want domain.LocalAccess
	}{
		{name: "new installation", want: domain.DefaultLocalAccess()},
		{name: "schema 5 file", file: `{"schemaVersion":5,"publicIpLookup":{"enabled":true,"url":"https://api.ipify.org"}}`,
			want: domain.DefaultLocalAccess()},
		{name: "schema 6 file on", file: `{"schemaVersion":6,"localAccess":{"skipLogin":true,"trustedNetwork":"192.168.2.0/24"}}`,
			want: domain.LocalAccess{SkipLogin: true, TrustedNetwork: "192.168.2.0/24"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if tt.file != "" {
				writeFile(t, dir, SettingsFileName, tt.file)
			}
			if got := openTestStore(t, dir, newCipher(t, 1)).LocalAccess(); got != tt.want {
				t.Fatalf("LocalAccess = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestLocalAccessCorruptedFile(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, SettingsFileName, `{"schemaVersion":6,"localAccess":{"skipLogin":true,"trustedNetwork":"8.8.8.8"}}`)
	if _, err := Open(dir, newCipher(t, 1)); err == nil || !strings.Contains(err.Error(), "localAccess") {
		t.Fatalf("Open = %v, want a corrupted localAccess", err)
	}
}

func TestMigrateSettingsV5ToV6(t *testing.T) {
	doc := decodeDoc(t, `{"language":"de"}`)
	if err := migrateSettingsV5ToV6(doc); err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	want := canonicalJSON(t, `{"language":"de","localAccess":{"skipLogin":false,"trustedNetwork":""}}`)
	if string(got) != want {
		t.Fatalf("migrated = %s, want %s", got, want)
	}
}

func TestSetLocalAccess(t *testing.T) {
	s, dir := newTestStore(t)
	settings := domain.LocalAccess{SkipLogin: true, TrustedNetwork: "192.168.2.50"}
	if err := s.SetLocalAccess(settings); err != nil {
		t.Fatal(err)
	}
	if got := openTestStore(t, dir, newCipher(t, 1)).LocalAccess(); got != settings {
		t.Fatalf("reloaded = %+v, want %+v", got, settings)
	}
	if err := s.SetLocalAccess(domain.LocalAccess{SkipLogin: true, TrustedNetwork: "203.0.113.1"}); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("invalid setting err = %v", err)
	}
	if got := s.LocalAccess(); got != settings {
		t.Fatalf("setting after a rejected change = %+v", got)
	}
}
