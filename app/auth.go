package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ssooidc"
)

const (
	clientName       = ExecName
	clientType       = "public"
	grantType        = "authorization_code"
	refreshGrantType = "refresh_token"
	redirectPath     = "/oauth/callback"
	ssoScope         = "sso:account:access"

	// interactiveWaitTimeout bounds how long a visible, user-initiated
	// sign-in waits for the browser redirect. backgroundWaitTimeout bounds a
	// silent headless attempt — nothing visible is ever shown, so it mainly
	// needs headroom for a cold Chrome start before the redirect lands.
	interactiveWaitTimeout = 5 * time.Minute
	backgroundWaitTimeout  = 90 * time.Second

	chromeExitTimeout = 5 * time.Second
)

func newOIDCClient(ctx context.Context, region string) (*ssooidc.Client, error) {
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(region))
	if err != nil {
		return nil, fmt.Errorf("load aws config: %w", err)
	}
	return ssooidc.NewFromConfig(cfg), nil
}

// saveTokenResponse builds the cached token from a CreateToken response for
// client and saves it, keeping prevRefresh when the response carries no new
// refresh token.
func saveTokenResponse(inst SSOInstance,
	resp *ssooidc.CreateTokenOutput, client *ClientRegistration, prevRefresh string,
) (*SSOToken, error) {
	if resp.ExpiresIn <= 0 {
		return nil, fmt.Errorf("server returned invalid ExpiresIn: %d", resp.ExpiresIn)
	}
	now := time.Now().UTC()
	token := &SSOToken{
		StartURL:     inst.StartURL,
		Region:       inst.Region,
		AccessToken:  *resp.AccessToken,
		ExpiresAt:    now.Add(time.Duration(resp.ExpiresIn) * time.Second).Format(timeFormat),
		ReceivedAt:   now.Format(timeFormat),
		RefreshToken: prevRefresh,

		ClientID:              client.ClientID,
		ClientSecret:          client.ClientSecret,
		RegistrationExpiresAt: client.ExpiresAt,
	}
	if resp.RefreshToken != nil {
		token.RefreshToken = *resp.RefreshToken
	}
	if err := SaveToken(inst.CacheKey(), token); err != nil {
		return nil, fmt.Errorf("save token: %w", err)
	}
	return token, nil
}

// Authenticate performs the SSO OIDC authorization_code + PKCE flow: it stands
// up a loopback callback listener, opens the system browser to the
// authorization endpoint, catches the redirect, and exchanges the code for a
// token.
func Authenticate(ctx context.Context, inst SSOInstance, background bool) (*SSOToken, error) {
	setupCtx, setupCancel := context.WithTimeout(ctx, networkTimeout)
	defer setupCancel()

	client, err := newOIDCClient(setupCtx, inst.Region)
	if err != nil {
		return nil, err
	}

	reg, err := getOrRegisterClient(setupCtx, client, inst)
	if err != nil {
		return nil, fmt.Errorf("register client: %w", err)
	}

	verifier, challenge := pkce()
	state := randToken(16)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen: %w", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	redirectURI := fmt.Sprintf("http://127.0.0.1:%d%s", port, redirectPath)

	type callbackResult struct {
		code, state, errDesc string
	}
	resultCh := make(chan callbackResult, 1)

	mux := http.NewServeMux()
	mux.HandleFunc(redirectPath, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if e := q.Get("error"); e != "" {
			http.Error(w, "Sign-in failed: "+e, http.StatusBadRequest)
			resultCh <- callbackResult{errDesc: e + ": " + q.Get("error_description")}
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, callbackHTML)
		resultCh <- callbackResult{code: q.Get("code"), state: q.Get("state")}
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	authURL := fmt.Sprintf("https://oidc.%s.amazonaws.com/authorize", inst.Region) + "?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {reg.ClientID},
		"redirect_uri":          {redirectURI},
		"state":                 {state},
		"scopes":                {ssoScope},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}.Encode()

	log.Printf("Opening browser for authorization (redirect_uri=%s)", redirectURI)
	cleanup, err := openBrowser(authURL, background)
	if err != nil {
		return nil, fmt.Errorf("open browser: %w", err)
	}
	defer cleanup()

	waitTimeout := interactiveWaitTimeout
	if background {
		waitTimeout = backgroundWaitTimeout
	}
	waitCtx, cancel := withWallClockTimeout(ctx, waitTimeout)
	defer cancel()

	var code string
	select {
	case <-waitCtx.Done():
		return nil, fmt.Errorf("waiting for sign-in: %w", context.Cause(waitCtx))
	case r := <-resultCh:
		if r.errDesc != "" {
			return nil, fmt.Errorf("authorize: %s", r.errDesc)
		}
		if r.state != state {
			return nil, fmt.Errorf("state mismatch")
		}
		code = r.code
	}

	tokenCtx, tokenCancel := context.WithTimeout(ctx, networkTimeout)
	defer tokenCancel()

	tokenResp, err := client.CreateToken(tokenCtx, &ssooidc.CreateTokenInput{
		ClientId:     &reg.ClientID,
		ClientSecret: &reg.ClientSecret,
		GrantType:    aws.String(grantType),
		Code:         aws.String(code),
		CodeVerifier: aws.String(verifier),
		RedirectUri:  aws.String(redirectURI),
	})
	if err != nil {
		return nil, fmt.Errorf("create token: %w", err)
	}
	token, err := saveTokenResponse(inst, tokenResp, reg, "")
	if err != nil {
		return nil, fmt.Errorf("create token: %w", err)
	}
	log.Printf("Token obtained via browser sign-in (expires in %s)",
		formatDuration(time.Duration(tokenResp.ExpiresIn)*time.Second))
	return token, nil
}

// withWallClockTimeout is like context.WithTimeout, except that time the
// machine spends asleep counts toward d.
func withWallClockTimeout(parent context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	deadline := time.Now().Add(d).Round(0)
	ctx, cancel := context.WithCancelCause(parent)
	go func() {
		ticker := time.NewTicker(max(min(d, time.Second), time.Millisecond))
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				if !now.Round(0).Before(deadline) {
					cancel(context.DeadlineExceeded)
					return
				}
			}
		}
	}()
	return ctx, func() { cancel(context.Canceled) }
}

func pkce() (verifier, challenge string) {
	verifier = randToken(32)
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge
}

func randToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand failure is unrecoverable
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

const callbackHTML = `<!doctype html><html><head><meta charset="utf-8"><title>Signed in</title></head>` +
	`<body style="font-family:-apple-system,BlinkMacSystemFont,sans-serif;text-align:center;margin-top:4rem;color:#1d1d1f">` +
	`<h2>&#10003; Signed in</h2><p>You can close this tab and return to the menu bar.</p></body></html>`

// RefreshToken attempts to refresh an existing token using its refresh token.
func RefreshToken(ctx context.Context, inst SSOInstance, token *SSOToken) (*SSOToken, error) {
	if token.RefreshToken == "" {
		return nil, fmt.Errorf("no refresh token available")
	}

	client, err := newOIDCClient(ctx, inst.Region)
	if err != nil {
		return nil, err
	}

	reg := token.client()
	if reg == nil {
		if reg, err = LoadClientRegistration(inst.Region); err != nil {
			return nil, fmt.Errorf("load client registration: %w", err)
		}
	}

	tokenResp, err := client.CreateToken(ctx, &ssooidc.CreateTokenInput{
		ClientId:     &reg.ClientID,
		ClientSecret: &reg.ClientSecret,
		GrantType:    aws.String(refreshGrantType),
		RefreshToken: &token.RefreshToken,
	})
	if err != nil {
		return nil, fmt.Errorf("refresh token: %w", err)
	}
	newToken, err := saveTokenResponse(inst, tokenResp, reg, token.RefreshToken)
	if err != nil {
		return nil, fmt.Errorf("refresh token: %w", err)
	}
	log.Printf("Token refreshed via refresh_token for %s (had %s remaining, expires in %s)",
		inst.CacheKey(), formatDuration(token.TimeRemaining()), formatDuration(time.Duration(tokenResp.ExpiresIn)*time.Second))
	return newToken, nil
}

// getOrRegisterClient loads a cached client registration for the region, or
// registers a new public client with the authorization_code + PKCE grant
// (plus refresh_token) against the instance's start URL.
func getOrRegisterClient(ctx context.Context,
	client *ssooidc.Client, inst SSOInstance,
) (*ClientRegistration, error) {
	if reg, err := LoadClientRegistration(inst.Region); err == nil {
		exp, _ := time.Parse(timeFormat, reg.ExpiresAt)
		if time.Now().UTC().Before(exp) {
			return reg, nil
		}
	}

	resp, err := client.RegisterClient(ctx, &ssooidc.RegisterClientInput{
		ClientName:   aws.String(clientName),
		ClientType:   aws.String(clientType),
		GrantTypes:   []string{grantType, refreshGrantType},
		RedirectUris: []string{"http://127.0.0.1" + redirectPath},
		IssuerUrl:    aws.String(inst.StartURL),
		Scopes:       []string{ssoScope},
	})
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	reg := &ClientRegistration{
		ClientID:     *resp.ClientId,
		ClientSecret: *resp.ClientSecret,
		ExpiresAt:    time.Unix(resp.ClientSecretExpiresAt, 0).UTC().Format(timeFormat),
		ReceivedAt:   now.Format(timeFormat),
	}
	if err := SaveClientRegistration(inst.Region, reg); err != nil {
		return nil, err
	}
	return reg, nil
}

func isNetworkError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	for _, s := range []string{"i/o timeout", "no such host", "connection refused",
		"network is unreachable", "no route to host"} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

// openBrowser opens rawURL in Chrome on the app's own profile — headless for
// a background renewal, in a visible window for a manual Login — and returns
// a cleanup func that closes that Chrome again.
func openBrowser(rawURL string, background bool) (func(), error) {
	if background && skipHeadlessOnce.Swap(false) {
		return nil, errors.New("headless Chrome skipped by the Token > Remove test option")
	}
	return openAppChrome(rawURL, background)
}

// skipHeadlessOnce forces the next background openBrowser call to decline,
// so a test can exercise the give-up path when headless isn't available. It
// is consumed (reset to false) by that one call.
var skipHeadlessOnce atomic.Bool

// appChromeDir is the Chrome user data directory the app signs in with, kept
// separate from the user's own Chrome so it can run at the same time.
func appChromeDir() string {
	return filepath.Join(homeDir(), "Library", "Application Support", BundleID, "chrome")
}

// openAppChrome launches Chrome on appChromeDir at rawURL, stopping any
// Chrome still using that directory first, since only one can at a time.
func openAppChrome(rawURL string, headless bool) (func(), error) {
	chromeBin := "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
	if _, err := os.Stat(chromeBin); err != nil {
		return nil, fmt.Errorf("find Google Chrome: %w", err)
	}
	dir := appChromeDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create app Chrome profile: %w", err)
	}
	stopChrome(dir)
	if err := clearChromeSessions(dir); err != nil {
		return nil, fmt.Errorf("clear app Chrome tabs: %w", err)
	}
	if err := nameChromeProfile(dir); err != nil {
		log.Printf("name app Chrome profile: %v", err)
	}
	if err := exec.Command("open", chromeOpenArgs(dir, rawURL, headless)...).Run(); err != nil {
		return nil, fmt.Errorf("launch Chrome: %w", err)
	}
	log.Printf("Chrome launched on the app profile (headless=%t)", headless)
	return func() { stopChrome(dir) }, nil
}

// clearChromeSessions deletes the tabs Chrome saved for userDataDir's
// profile, so the next launch opens only the URL it's given.
func clearChromeSessions(userDataDir string) error {
	for _, name := range []string{"Sessions", "Sessions_Encrypted"} {
		if err := os.RemoveAll(filepath.Join(userDataDir, "Default", name)); err != nil {
			return err
		}
	}
	return nil
}

// chromeOpenArgs returns the "open" arguments that launch Chrome on
// userDataDir at rawURL.
func chromeOpenArgs(userDataDir, rawURL string, headless bool) []string {
	// Launch via "open -a" (Launch Services) rather than exec'ing Chrome's
	// binary directly — a direct exec trips macOS's App Management privacy
	// prompt ("prevented from modifying apps"), since it looks like this
	// process is controlling Chrome's execution rather than a normal,
	// user-facing app launch. -n forces a new process even though Chrome
	// (with a different profile) is already running.
	args := []string{"-a", "Google Chrome", "-n", "--args"}
	if headless {
		args = append(args, "--headless=new")
	}
	return append(args,
		"--user-data-dir="+userDataDir,
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-extensions",
		rawURL,
	)
}

// stopChrome quits the Chrome using userDataDir with SIGINT and kills it if
// it doesn't exit in time.
func stopChrome(userDataDir string) {
	// The real Chrome process isn't a child of ours (open -a launched
	// it via Launch Services), so it's found by its --user-data-dir
	// rather than a held *os.Process.
	_ = exec.Command("pkill", "-INT", "-f", userDataDir).Run()
	if !waitForExit(userDataDir, chromeExitTimeout) {
		_ = exec.Command("pkill", "-KILL", "-f", userDataDir).Run()
		waitForExit(userDataDir, chromeExitTimeout)
	}
}

// removeChromeProfile stops the Chrome using userDataDir and deletes the
// directory.
func removeChromeProfile(userDataDir string) {
	stopChrome(userDataDir)
	os.RemoveAll(userDataDir)
}

// waitForExit reports whether every process whose command line contains
// pattern exited within timeout.
func waitForExit(pattern string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if exec.Command("pgrep", "-f", pattern).Run() != nil {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// removeStaleChromeProfiles deletes the temporary cookie-copy profiles that
// earlier versions of the app left behind.
func removeStaleChromeProfiles() {
	dirs, _ := filepath.Glob(filepath.Join(os.TempDir(), ExecName+"-chrome-*"))
	for _, dir := range dirs {
		removeChromeProfile(dir)
	}
}
