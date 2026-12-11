package app

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
)

// Settings holds user-configurable app preferences, persisted separately
// from cached tokens/registrations.
type Settings struct {
	AutoSignIn   bool `json:"autoSignIn,omitempty"`
	WaitForLogin bool `json:"waitForLogin,omitempty"`
	SelfRefresh  bool `json:"selfRefresh,omitempty"`
}

// signInMode is what the app does once a session can no longer be refreshed.
type signInMode int

const (
	signInWhenActive signInMode = iota
	signInAutomatically
	signInOnLogin
)

func (m signInMode) String() string {
	return [...]string{"sign in when active", "sign in automatically", "wait for Login"}[m]
}

// signInMode returns the configured mode, which is signInWhenActive unless
// set otherwise.
func (s Settings) signInMode() signInMode {
	switch {
	case s.AutoSignIn:
		return signInAutomatically
	case s.WaitForLogin:
		return signInOnLogin
	default:
		return signInWhenActive
	}
}

func (s *Settings) setSignInMode(mode signInMode) {
	s.AutoSignIn, s.WaitForLogin = mode == signInAutomatically, mode == signInOnLogin
}

func settingsFile() string {
	return filepath.Join(homeDir(), "Library", "Application Support", BundleID, "settings.json")
}

// LoadSettings reads persisted settings, returning a zero-value Settings if
// none have been saved yet or they can't be read.
func LoadSettings() Settings {
	var s Settings
	data, err := os.ReadFile(settingsFile())
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("read settings: %v", err)
		}
		return s
	}
	if err := json.Unmarshal(data, &s); err != nil {
		log.Printf("parse settings: %v", err)
		return Settings{}
	}
	return s
}

// SaveSettings writes settings to disk atomically.
func SaveSettings(s Settings) error {
	return atomicWriteJSON(settingsFile(), s)
}
