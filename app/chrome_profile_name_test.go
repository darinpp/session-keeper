package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func readJSON(t *testing.T, path string) map[string]any {
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var v map[string]any
	require.NoError(t, json.Unmarshal(data, &v))
	return v
}

func TestNameChromeProfile_NamesFreshProfile(t *testing.T) {
	dir := t.TempDir()

	require.NoError(t, nameChromeProfile(dir))

	prefs := readJSON(t, filepath.Join(dir, "Default", "Preferences"))
	require.Equal(t, map[string]any{"name": AppName, "using_default_name": false}, prefs["profile"])
	state := readJSON(t, filepath.Join(dir, "Local State"))
	require.Equal(t, map[string]any{"name": AppName, "is_using_default_name": false},
		state["profile"].(map[string]any)["info_cache"].(map[string]any)["Default"])
}

func TestNameChromeProfile_RenamesDefaultNameAndKeepsOtherSettings(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "Local State")
	require.NoError(t, os.WriteFile(statePath, []byte(`{"profile":{"info_cache":{"Default":`+
		`{"name":"Your Chrome","is_using_default_name":true,"avatar_icon":"x"}}},`+
		`"big":12345678901234567890}`), 0o600))

	require.NoError(t, nameChromeProfile(dir))

	data, err := os.ReadFile(statePath)
	require.NoError(t, err)
	// The large number must survive unchanged, not be rounded through float64.
	require.Contains(t, string(data), "12345678901234567890")
	state := readJSON(t, statePath)
	require.Equal(t, map[string]any{"name": AppName, "is_using_default_name": false, "avatar_icon": "x"},
		state["profile"].(map[string]any)["info_cache"].(map[string]any)["Default"])
}

func TestNameChromeProfile_KeepsCustomName(t *testing.T) {
	dir := t.TempDir()
	prefsPath := filepath.Join(dir, "Default", "Preferences")
	require.NoError(t, os.MkdirAll(filepath.Dir(prefsPath), 0o700))
	original := []byte(`{"profile":{"name":"Work AWS","using_default_name":false}}`)
	require.NoError(t, os.WriteFile(prefsPath, original, 0o600))

	require.NoError(t, nameChromeProfile(dir))

	data, err := os.ReadFile(prefsPath)
	require.NoError(t, err)
	require.Equal(t, original, data)
}
