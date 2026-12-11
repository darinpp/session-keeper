package app

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLoadSettings_DefaultsToSignInWhenActive(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	require.Equal(t, signInWhenActive, LoadSettings().signInMode())
}

func TestSettings_SignInModeRoundTrips(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	for _, mode := range []signInMode{signInOnLogin, signInAutomatically, signInWhenActive} {
		var s Settings
		s.setSignInMode(mode)
		require.NoError(t, SaveSettings(s))

		require.Equal(t, mode, LoadSettings().signInMode())
	}
}

func TestSaveSettings_RoundTrips(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	require.NoError(t, SaveSettings(Settings{AutoSignIn: true}))

	require.True(t, LoadSettings().AutoSignIn)
}

func TestLoadSettings_DefaultsToRefreshThroughAWS(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	require.False(t, LoadSettings().SelfRefresh)
}

func TestSaveSettings_KeepsAllSettings(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	want := Settings{AutoSignIn: true, WaitForLogin: true, SelfRefresh: true}

	require.NoError(t, SaveSettings(want))

	require.Equal(t, want, LoadSettings())
}
