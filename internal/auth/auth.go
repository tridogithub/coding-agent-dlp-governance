// Package auth implements the dashboard's single-shared-password session
// auth — same model as the sibling claude-code-DLP-proxy-server: this is a
// small-team local tool, not something needing per-user accounts. A restart
// logs everyone out (sessions are in-memory only, never persisted).
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"sync"
	"time"
)

const (
	SessionCookieName = "guardctl_session"
	sessionTTL        = 12 * time.Hour
)

type Store struct {
	password string
	mu       sync.Mutex
	sessions map[string]time.Time // sessionID -> expiry
}

func NewStore(password string) *Store {
	return &Store{password: password, sessions: map[string]time.Time{}}
}

// Login returns a new session ID on a correct password, empty string
// otherwise. Constant-time comparison so response timing doesn't leak
// how much of the password was right.
func (s *Store) Login(candidate string) (sessionID string, ok bool) {
	if subtle.ConstantTimeCompare([]byte(candidate), []byte(s.password)) != 1 {
		return "", false
	}
	id, err := randomID()
	if err != nil {
		return "", false
	}
	s.mu.Lock()
	s.sessions[id] = time.Now().Add(sessionTTL)
	s.mu.Unlock()
	return id, true
}

func (s *Store) Logout(sessionID string) {
	s.mu.Lock()
	delete(s.sessions, sessionID)
	s.mu.Unlock()
}

func (s *Store) IsValid(sessionID string) bool {
	if sessionID == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	expiry, ok := s.sessions[sessionID]
	if !ok {
		return false
	}
	if time.Now().After(expiry) {
		delete(s.sessions, sessionID)
		return false
	}
	return true
}

func (s *Store) ParseSessionID(r *http.Request) string {
	c, err := r.Cookie(SessionCookieName)
	if err != nil {
		return ""
	}
	return c.Value
}

func randomID() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
