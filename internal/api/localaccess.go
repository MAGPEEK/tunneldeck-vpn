package api

import (
	"net/http"

	"tunneldeck/internal/domain"
)

type localAccessBody struct {
	SkipLogin      bool   `json:"skipLogin"`
	TrustedNetwork string `json:"trustedNetwork"`
}

func (s *Server) getLocalAccess(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, localAccessBody(s.deps.LocalAccess.LocalAccess()))
}

// putLocalAccess validates and stores the local-access setting (SPEC §8.3).
func (s *Server) putLocalAccess(w http.ResponseWriter, r *http.Request) {
	var body localAccessBody
	if err := s.readJSON(w, r, &body); err != nil {
		writeError(w, r, err)
		return
	}
	if err := s.deps.LocalAccess.SetLocalAccess(domain.LocalAccess(body)); err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, localAccessBody(s.deps.LocalAccess.LocalAccess()))
}
