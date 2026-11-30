package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"tunneldeck/internal/domain"
)

// fromIP sets the request's peer address, which clientIP reads.
func fromIP(ip string) requestOption {
	return func(r *http.Request) { r.RemoteAddr = ip + ":1234" }
}

// serveSecure sends r through the HTTPS listener wrapper, so
// isSecureListener is true.
func (e *testEnv) serveSecure(r *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	SecureListener(e.server).ServeHTTP(rec, r)
	return rec
}

func TestGetLocalAccessDefaultsOff(t *testing.T) {
	env := newTestEnv(t)
	rec := env.do(t, http.MethodGet, "/api/local-access", "")
	assertStatus(t, rec, http.StatusOK)
	got := decode[localAccessBody](t, rec)
	if got.SkipLogin || got.TrustedNetwork != "" {
		t.Errorf("default local access = %+v, want off", got)
	}
}

func TestPutLocalAccessRoundTrip(t *testing.T) {
	env := newTestEnv(t)
	rec := env.do(t, http.MethodPut, "/api/local-access", `{"skipLogin":true,"trustedNetwork":"192.168.2.0/24"}`)
	assertStatus(t, rec, http.StatusOK)
	if got := env.localAccess.LocalAccess(); !got.SkipLogin || got.TrustedNetwork != "192.168.2.0/24" {
		t.Errorf("stored = %+v, want it on with the range", got)
	}
}

func TestPutLocalAccessRejectsPublicNetwork(t *testing.T) {
	env := newTestEnv(t)
	rec := env.do(t, http.MethodPut, "/api/local-access", `{"skipLogin":true,"trustedNetwork":"8.8.8.8"}`)
	p := assertProblem(t, rec, http.StatusUnprocessableEntity, CodeValidationFailed)
	assertEveryFieldCoded(t, p)
	if _, ok := p.Fields["trustedNetwork"]; !ok {
		t.Errorf("fields = %v, want trustedNetwork", p.Fields)
	}
	if env.localAccess.LocalAccess().SkipLogin {
		t.Error("an invalid network was stored")
	}
}

func TestLocalAccessBypassOnTrustedLAN(t *testing.T) {
	env := newTestEnv(t)
	if err := env.localAccess.SetLocalAccess(domain.LocalAccess{SkipLogin: true, TrustedNetwork: "10.0.0.0/8"}); err != nil {
		t.Fatal(err)
	}

	// A private route without a session but from the trusted range is let in.
	rec := env.do(t, http.MethodGet, "/api/profiles", "", anonymous, fromIP("10.1.2.3"))
	assertStatus(t, rec, http.StatusOK)

	// The session endpoint reports the LAN as authenticated.
	rec = env.do(t, http.MethodGet, "/api/session", "", anonymous, fromIP("10.1.2.3"))
	session := decode[sessionResponse](t, rec)
	if !session.Authenticated || !session.LANTrusted || session.Username != testUser {
		t.Errorf("session = %+v, want authenticated LAN trust as %q", session, testUser)
	}
}

func TestLocalAccessNoBypassOutsideRange(t *testing.T) {
	env := newTestEnv(t)
	if err := env.localAccess.SetLocalAccess(domain.LocalAccess{SkipLogin: true, TrustedNetwork: "10.0.0.0/8"}); err != nil {
		t.Fatal(err)
	}
	rec := env.do(t, http.MethodGet, "/api/profiles", "", anonymous, fromIP("192.0.2.1"))
	assertProblem(t, rec, http.StatusUnauthorized, CodeUnauthenticated)
}

func TestLocalAccessDisabledNoBypass(t *testing.T) {
	env := newTestEnv(t)
	// Off by default: even from a LAN address the login is required.
	rec := env.do(t, http.MethodGet, "/api/profiles", "", anonymous, fromIP("10.1.2.3"))
	assertProblem(t, rec, http.StatusUnauthorized, CodeUnauthenticated)
}

func TestLocalAccessNeverBypassesRemoteListener(t *testing.T) {
	env := newTestEnv(t)
	if err := env.localAccess.SetLocalAccess(domain.LocalAccess{SkipLogin: true, TrustedNetwork: "10.0.0.0/8"}); err != nil {
		t.Fatal(err)
	}
	// Same trusted client IP, but through the HTTPS remote listener: denied.
	r := httptest.NewRequest(http.MethodGet, "/api/profiles", nil)
	r.RemoteAddr = "10.1.2.3:1234"
	rec := env.serveSecure(r)
	assertProblem(t, rec, http.StatusUnauthorized, CodeUnauthenticated)

	r = httptest.NewRequest(http.MethodGet, "/api/session", nil)
	r.RemoteAddr = "10.1.2.3:1234"
	session := decode[sessionResponse](t, env.serveSecure(r))
	if session.Authenticated || session.LANTrusted {
		t.Errorf("remote session = %+v, want unauthenticated", session)
	}
}
