package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// nameChromeProfile names userDataDir's default Chrome profile after the app,
// unless the profile already has a name of its own.
func nameChromeProfile(userDataDir string) error {
	if err := setProfileName(filepath.Join(userDataDir, "Default", "Preferences"),
		[]string{"profile"}, "using_default_name",
	); err != nil {
		return err
	}
	return setProfileName(filepath.Join(userDataDir, "Local State"),
		[]string{"profile", "info_cache", "Default"}, "is_using_default_name",
	)
}

// setProfileName sets the "name" at path's JSON object found by keys to
// AppName, unless defaultFlag there says the current name is a custom one.
func setProfileName(path string, keys []string, defaultFlag string) error {
	root := map[string]any{}
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		if err := dec.Decode(&root); err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
		}
	case !os.IsNotExist(err):
		return err
	}

	obj := root
	for _, k := range keys {
		child, ok := obj[k].(map[string]any)
		if !ok {
			child = map[string]any{}
			obj[k] = child
		}
		obj = child
	}
	if usingDefault, ok := obj[defaultFlag].(bool); ok && !usingDefault {
		return nil
	}
	obj["name"] = AppName
	obj[defaultFlag] = false
	if err := atomicWriteJSON(path, root); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}
