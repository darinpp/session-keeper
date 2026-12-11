package app

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// SSOInstance is an IAM Identity Center session the app keeps signed in: a
// named [sso-session] or the start URL of legacy profiles.
type SSOInstance struct {
	StartURL    string
	Region      string
	SessionName string // the [sso-session] name, empty for legacy profiles
	Profile     string // the first profile in ~/.aws/config that uses it
}

// CacheKey is what the AWS CLI names the instance's token cache file after.
func (i SSOInstance) CacheKey() string {
	if i.SessionName != "" {
		return i.SessionName
	}
	return i.StartURL
}

// configSection is one [profile NAME] or [sso-session NAME] block of
// ~/.aws/config.
type configSection struct {
	kind, name string
	keys       map[string]string
}

// ParseSSOInstances reads ~/.aws/config and returns the deduplicated SSO
// instances its profiles use, in file order.
func ParseSSOInstances() ([]SSOInstance, error) {
	configPath := filepath.Join(homeDir(), ".aws", "config")
	sections, err := readConfigSections(configPath)
	if err != nil {
		return nil, err
	}

	sessions := map[string]configSection{}
	for _, s := range sections {
		if s.kind == "sso-session" {
			sessions[s.name] = s
		}
	}

	seen := map[string]bool{}
	var instances []SSOInstance
	for _, s := range sections {
		if s.kind != "profile" {
			continue
		}
		inst := SSOInstance{StartURL: s.keys["sso_start_url"], Region: s.keys["sso_region"], Profile: s.name}
		if name := s.keys["sso_session"]; name != "" {
			session := sessions[name]
			inst.StartURL, inst.Region, inst.SessionName = session.keys["sso_start_url"], session.keys["sso_region"], name
		}
		if inst.StartURL == "" || inst.Region == "" || seen[inst.CacheKey()] {
			continue
		}
		seen[inst.CacheKey()] = true
		instances = append(instances, inst)
	}
	if len(instances) == 0 {
		return nil, fmt.Errorf("no SSO instances found in %s", configPath)
	}
	return instances, nil
}

// readConfigSections returns the profile and sso-session sections of the
// AWS config file at path.
func readConfigSections(path string) ([]configSection, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()

	var sections []configSection
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			kind, name := sectionHeader(strings.TrimSpace(line[1 : len(line)-1]))
			sections = append(sections, configSection{kind: kind, name: name, keys: map[string]string{}})
			continue
		}
		if k, v, ok := parseKV(line); ok && len(sections) > 0 {
			sections[len(sections)-1].keys[k] = v
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return sections, nil
}

// sectionHeader splits a section header such as "profile dev" into its kind
// and name, treating "default" as the profile named default.
func sectionHeader(header string) (kind, name string) {
	if header == "default" {
		return "profile", "default"
	}
	fields := strings.Fields(header)
	if len(fields) != 2 {
		return "", header
	}
	return fields[0], fields[1]
}

func parseKV(line string) (key, value string, ok bool) {
	if strings.HasPrefix(line, "#") || !strings.Contains(line, "=") {
		return "", "", false
	}
	parts := strings.SplitN(line, "=", 2)
	return strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]), true
}

func homeDir() string {
	h, _ := os.UserHomeDir()
	return h
}
