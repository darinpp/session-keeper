package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestIsNetworkError(t *testing.T) {
	require.True(t, isNetworkError(errors.New("dial tcp: lookup oidc.us-east-2.amazonaws.com: i/o timeout")))
	require.True(t, isNetworkError(errors.New("Post https://example.com: dial tcp: connection refused")))
	require.True(t, isNetworkError(errors.New("lookup example.com: no such host")))
	require.True(t, isNetworkError(errors.New("connect: network is unreachable")))
	require.True(t, isNetworkError(errors.New("dial tcp 1.2.3.4:443: no route to host")))
	// Wrapped errors (as returned by Authenticate)
	require.True(t, isNetworkError(fmt.Errorf("create token: %w",
		errors.New("operation error: dial tcp: lookup host: i/o timeout"))))
	// Non-network errors
	require.False(t, isNetworkError(errors.New("InvalidGrantException")))
	require.False(t, isNetworkError(errors.New("waiting for sign-in: context deadline exceeded")))
	require.False(t, isNetworkError(nil))
}

func TestWithWallClockTimeout_ExpiresWithDeadlineExceeded(t *testing.T) {
	ctx, cancel := withWallClockTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()

	<-ctx.Done()

	require.Equal(t, context.DeadlineExceeded, context.Cause(ctx))
}

func TestWithWallClockTimeout_CancelledByParent(t *testing.T) {
	parent, cancelParent := context.WithCancel(context.Background())
	ctx, cancel := withWallClockTimeout(parent, time.Hour)
	defer cancel()

	cancelParent()
	<-ctx.Done()

	require.Equal(t, context.Canceled, context.Cause(ctx))
}

// startFakeChrome runs a process whose command line contains dir and that, like
// Chrome, recreates dir and writes into it shortly after receiving SIGINT.
func startFakeChrome(t *testing.T, dir string) {
	script := `trap 'sleep 0.3; mkdir -p "$0"; touch "$0/Variations"; exit 0' INT; while :; do sleep 0.1; done`
	cmd := exec.Command("sh", "-c", script, dir)
	require.NoError(t, cmd.Start())
	go func() { _ = cmd.Wait() }()
	t.Cleanup(func() { _ = cmd.Process.Kill() })
}

func TestStopChrome_QuitsWithInterrupt(t *testing.T) {
	dir := filepath.Join(t.TempDir(), ExecName+"-chrome-test")
	marker := filepath.Join(t.TempDir(), "got-interrupt")
	script := `trap 'touch "$1"; exit 0' INT; trap 'exit 0' TERM; while :; do sleep 0.1; done`
	cmd := exec.Command("sh", "-c", script, dir, marker)
	require.NoError(t, cmd.Start())
	go func() { _ = cmd.Wait() }()
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	time.Sleep(200 * time.Millisecond)

	stopChrome(dir)

	_, err := os.Stat(marker)
	require.NoError(t, err)
}

func TestRemoveChromeProfile_WaitsForChromeToExit(t *testing.T) {
	dir := filepath.Join(t.TempDir(), ExecName+"-chrome-test")
	require.NoError(t, os.MkdirAll(dir, 0o700))
	startFakeChrome(t, dir)

	removeChromeProfile(dir)
	time.Sleep(time.Second)

	_, err := os.Stat(dir)
	require.True(t, os.IsNotExist(err))
}

func TestOpenBrowser_BackgroundFailsWhenHeadlessSkipped(t *testing.T) {
	skipHeadlessOnce.Store(true)

	cleanup, err := openBrowser("https://example.com", true)

	require.Error(t, err)
	require.Nil(t, cleanup)
}

func TestChromeOpenArgs_HeadlessUsesGivenProfile(t *testing.T) {
	args := chromeOpenArgs("/tmp/profile", "https://example.com", true)

	require.Subset(t, args, []string{"--headless=new", "--user-data-dir=/tmp/profile", "https://example.com"})
}

func TestChromeOpenArgs_WindowedIsNotHeadless(t *testing.T) {
	args := chromeOpenArgs("/tmp/profile", "https://example.com", false)

	require.NotContains(t, args, "--headless=new")
}

func TestAppChromeDir_IsUnderAppSupport(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	require.Equal(t, filepath.Join(home, "Library", "Application Support", BundleID, "chrome"), appChromeDir())
}

func TestClearChromeSessions_RemovesSavedTabsAndKeepsCookies(t *testing.T) {
	dir := t.TempDir()
	sessions := filepath.Join(dir, "Default", "Sessions")
	encrypted := filepath.Join(dir, "Default", "Sessions_Encrypted")
	cookies := filepath.Join(dir, "Default", "Cookies")
	for _, d := range []string{sessions, encrypted} {
		require.NoError(t, os.MkdirAll(d, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(d, "Session_1"), nil, 0o600))
	}
	require.NoError(t, os.WriteFile(cookies, nil, 0o600))

	require.NoError(t, clearChromeSessions(dir))

	_, err := os.Stat(sessions)
	require.True(t, os.IsNotExist(err))
	_, err = os.Stat(encrypted)
	require.True(t, os.IsNotExist(err))
	_, err = os.Stat(cookies)
	require.NoError(t, err)
}

func TestRemoveStaleChromeProfiles(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	stale := filepath.Join(os.TempDir(), ExecName+"-chrome-123")
	require.NoError(t, os.MkdirAll(stale, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(stale, "Variations"), nil, 0o600))

	removeStaleChromeProfiles()

	_, err := os.Stat(stale)
	require.True(t, os.IsNotExist(err))
}
