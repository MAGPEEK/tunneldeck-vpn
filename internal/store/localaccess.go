package store

import "tunneldeck/internal/domain"

// LocalAccess returns the local-access setting (SPEC §8.3).
func (s *Store) LocalAccess() domain.LocalAccess {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settings.LocalAccess
}

// SetLocalAccess validates and stores the local-access setting.
func (s *Store) SetLocalAccess(settings domain.LocalAccess) error {
	if err := settings.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.settings.clone()
	next.LocalAccess = settings
	return s.commitSettings(next)
}
