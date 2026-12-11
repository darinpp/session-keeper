package app

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLoadSettings_DefaultsToManualSignIn(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	require.False(t, LoadSettings().AutoSignIn)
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

func TestSaveSettings_KeepsBothSettings(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	require.NoError(t, SaveSettings(Settings{AutoSignIn: true, SelfRefresh: true}))

	require.Equal(t, Settings{AutoSignIn: true, SelfRefresh: true}, LoadSettings())
}
