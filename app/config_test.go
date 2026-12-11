package app

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestTokenCacheFile(t *testing.T) {
	path := TokenCacheFile("https://example.awsapps.com/start")
	require.Contains(t, path, "e8be5486177c5b5392bd9aa76563515b29358e6e.json")
}

func TestTokenCacheFile_SessionNameMatchesAWSCLI(t *testing.T) {
	// The AWS CLI names an sso-session's token file after the SHA-1 of the session name.
	path := TokenCacheFile("lead-bank")
	require.Contains(t, path, "3196050d74fd44723d78e19b1cfe7d45d4cc4bab.json")
}

func TestSSOInstance_CacheKey(t *testing.T) {
	require.Equal(t, "corp", SSOInstance{StartURL: "https://x/start", SessionName: "corp"}.CacheKey())
	require.Equal(t, "https://x/start", SSOInstance{StartURL: "https://x/start"}.CacheKey())
}
