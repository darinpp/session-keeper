package app

import (
	"crypto/sha1"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const timeFormat = "2006-01-02T15:04:05Z"

// ClientRegistration is this app's cached OIDC client registration.
type ClientRegistration struct {
	ClientID     string `json:"clientId"`
	ClientSecret string `json:"clientSecret"`
	ExpiresAt    string `json:"expiresAt"`
	ReceivedAt   string `json:"receivedAt"`
}

// SSOToken is the cached SSO access token, compatible with AWS CLI format.
type SSOToken struct {
	StartURL     string `json:"startUrl"`
	Region       string `json:"region"`
	AccessToken  string `json:"accessToken"`
	ExpiresAt    string `json:"expiresAt"`
	ReceivedAt   string `json:"receivedAt"`
	RefreshToken string `json:"refreshToken,omitempty"`

	ClientID              string `json:"clientId,omitempty"`
	ClientSecret          string `json:"clientSecret,omitempty"`
	RegistrationExpiresAt string `json:"registrationExpiresAt,omitempty"`
}

// client returns the OIDC client the token was issued to, or nil if the
// token doesn't record one.
func (t *SSOToken) client() *ClientRegistration {
	if t.ClientID == "" || t.ClientSecret == "" {
		return nil
	}
	return &ClientRegistration{ClientID: t.ClientID, ClientSecret: t.ClientSecret, ExpiresAt: t.RegistrationExpiresAt}
}

func (t *SSOToken) ExpiresTime() (time.Time, error) {
	return time.Parse(timeFormat, t.ExpiresAt)
}

func (t *SSOToken) IsExpired() bool {
	exp, err := t.ExpiresTime()
	if err != nil {
		return true
	}
	return time.Now().UTC().After(exp)
}

func (t *SSOToken) TimeRemaining() time.Duration {
	exp, err := t.ExpiresTime()
	if err != nil {
		return 0
	}
	rem := time.Until(exp)
	if rem < 0 {
		return 0
	}
	return rem
}

// times parses the token's received and expiry timestamps.
func (t *SSOToken) times() (received, exp time.Time, ok bool) {
	received, err := time.Parse(timeFormat, t.ReceivedAt)
	if err != nil {
		return time.Time{}, time.Time{}, false
	}
	exp, err = t.ExpiresTime()
	if err != nil {
		return time.Time{}, time.Time{}, false
	}
	return received, exp, true
}

// RemainingFraction returns the fraction of the token's lifetime remaining,
// in [0, 1] — 1 if the lifetime can't be determined.
func (t *SSOToken) RemainingFraction() float64 {
	received, exp, ok := t.times()
	if !ok {
		return 1
	}
	return remainingFraction(time.Until(exp), exp.Sub(received))
}

// minDisplayTTL floors the span used for the moon-phase icon fraction, so a
// token issued with a shorter TTL doesn't render as artificially fresh next
// to its actual absolute remaining time.
const minDisplayTTL = time.Hour

// remainingFraction returns the fraction of span remaining, in [0, 1] — 1 if
// span can't be reasoned about — flooring span at minDisplayTTL.
func remainingFraction(remaining, span time.Duration) float64 {
	if span <= 0 {
		return 1
	}
	if span < minDisplayTTL {
		span = minDisplayTTL
	}
	f := float64(remaining) / float64(span)
	switch {
	case f < 0:
		return 0
	case f > 1:
		return 1
	default:
		return f
	}
}

// CacheDir returns ~/.aws/sso/cache/
func CacheDir() string {
	return filepath.Join(homeDir(), ".aws", "sso", "cache")
}

// LogFile returns the path the app writes its log to when it's not running
// attached to a terminal.
func LogFile() string {
	return filepath.Join(homeDir(), "Library", "Logs", ExecName+".log")
}

// TokenCacheFile returns the path of the token cache file named after key.
func TokenCacheFile(key string) string {
	h := sha1.Sum([]byte(key))
	return filepath.Join(CacheDir(), fmt.Sprintf("%x.json", h))
}

// ClientCacheFile returns the path for a given region's client registration cache.
func ClientCacheFile(region string) string {
	return filepath.Join(CacheDir(), fmt.Sprintf("%s-pkce-%s.json", ExecName, region))
}

// LoadToken reads the cached SSO token for key.
func LoadToken(key string) (*SSOToken, error) {
	data, err := os.ReadFile(TokenCacheFile(key))
	if err != nil {
		return nil, err
	}
	var token SSOToken
	if err := json.Unmarshal(data, &token); err != nil {
		return nil, err
	}
	return &token, nil
}

// SaveToken writes the SSO token to the cache atomically.
func SaveToken(key string, token *SSOToken) error {
	return atomicWriteJSON(TokenCacheFile(key), token)
}

// LoadClientRegistration reads the cached client registration.
func LoadClientRegistration(region string) (*ClientRegistration, error) {
	data, err := os.ReadFile(ClientCacheFile(region))
	if err != nil {
		return nil, err
	}
	var reg ClientRegistration
	if err := json.Unmarshal(data, &reg); err != nil {
		return nil, err
	}
	return &reg, nil
}

// SaveClientRegistration writes the client registration to the cache atomically.
func SaveClientRegistration(region string, reg *ClientRegistration) error {
	return atomicWriteJSON(ClientCacheFile(region), reg)
}

// atomicWriteJSON writes data as indented JSON to dest atomically.
// It writes to a temp file in the same directory, then renames.
func atomicWriteJSON(dest string, v any) error {
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "    ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	// Restrict permissions before any token data is written.
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, dest)
}
