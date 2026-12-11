package app

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/ssooidc/types"
	"github.com/stretchr/testify/require"
)

// blockingAuth stubs Monitor.authenticate: each call reports its background
// flag on calls and blocks until its context is cancelled.
func blockingAuth(calls chan<- bool) func(context.Context, SSOInstance, bool) (*SSOToken, error) {
	return func(ctx context.Context, _ SSOInstance, background bool) (*SSOToken, error) {
		calls <- background
		<-ctx.Done()
		return nil, ctx.Err()
	}
}

func TestTriggerAuth_BackgroundSkippedWhileInFlight(t *testing.T) {
	mon := NewMonitor(nil)
	calls := make(chan bool, 2)
	mon.authenticate = blockingAuth(calls)
	mon.connected = func(context.Context) bool { return true }
	inst := SSOInstance{StartURL: "https://example.awsapps.com/start", Region: "us-east-1"}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go mon.TriggerAuth(ctx, inst, false)
	<-calls
	mon.TriggerAuth(ctx, inst, true)

	require.Empty(t, calls)
}

func TestTriggerAuth_ManualSupersedesInFlight(t *testing.T) {
	mon := NewMonitor(nil)
	calls := make(chan bool, 2)
	mon.authenticate = blockingAuth(calls)
	mon.connected = func(context.Context) bool { return true }
	inst := SSOInstance{StartURL: "https://example.awsapps.com/start", Region: "us-east-1"}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go mon.TriggerAuth(ctx, inst, true)
	<-calls
	go mon.TriggerAuth(ctx, inst, false)

	require.False(t, <-calls)
}

func TestTriggerAuth_SupersededAttemptKeepsSlot(t *testing.T) {
	mon := NewMonitor(nil)
	calls := make(chan bool, 2)
	mon.authenticate = blockingAuth(calls)
	mon.connected = func(context.Context) bool { return true }
	inst := SSOInstance{StartURL: "https://example.awsapps.com/start", Region: "us-east-1"}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go mon.TriggerAuth(ctx, inst, true)
	<-calls
	go mon.TriggerAuth(ctx, inst, false)
	<-calls

	require.True(t, mon.authInFlight(inst.CacheKey()))
}

// recordNotify stubs Monitor.notify, counting the notifications shown.
func recordNotify(count *int) func(string, string) {
	return func(string, string) { *count++ }
}

func failingAuth(context.Context, SSOInstance, bool) (*SSOToken, error) {
	return nil, errors.New("waiting for sign-in: context deadline exceeded")
}

func TestTriggerAuth_FailedBackgroundSignInNotifies(t *testing.T) {
	mon := NewMonitor(nil)
	mon.authenticate = failingAuth
	mon.connected = func(context.Context) bool { return true }
	var notified int
	mon.notify = recordNotify(&notified)
	inst := SSOInstance{StartURL: "https://example.awsapps.com/start", Region: "us-east-1"}

	mon.TriggerAuth(context.Background(), inst, true)

	require.Equal(t, 1, notified)
}

func TestTriggerAuth_FailedManualSignInDoesNotNotify(t *testing.T) {
	mon := NewMonitor(nil)
	mon.authenticate = failingAuth
	var notified int
	mon.notify = recordNotify(&notified)
	inst := SSOInstance{StartURL: "https://example.awsapps.com/start", Region: "us-east-1"}

	mon.TriggerAuth(context.Background(), inst, false)

	require.Zero(t, notified)
}

func TestTriggerAuth_CancelledBackgroundSignInDoesNotNotify(t *testing.T) {
	mon := NewMonitor(nil)
	calls := make(chan bool, 1)
	mon.authenticate = blockingAuth(calls)
	mon.connected = func(context.Context) bool { return true }
	var notified int
	mon.notify = recordNotify(&notified)
	inst := SSOInstance{StartURL: "https://example.awsapps.com/start", Region: "us-east-1"}
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan struct{})
	go func() {
		mon.TriggerAuth(ctx, inst, true)
		close(done)
	}()
	<-calls
	cancel()
	<-done

	require.Zero(t, notified)
}

func TestTriggerAuth_BackgroundWaitsForConnectivity(t *testing.T) {
	mon := NewMonitor(nil)
	calls := make(chan bool, 1)
	mon.authenticate = blockingAuth(calls)
	mon.connected = func(context.Context) bool { return false }
	inst := SSOInstance{StartURL: "https://example.awsapps.com/start", Region: "us-east-1"}
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan struct{})
	go func() {
		mon.TriggerAuth(ctx, inst, true)
		close(done)
	}()
	require.Equal(t, StateOffline, (<-mon.StatusCh()).State)
	cancel()
	<-done

	require.Empty(t, calls)
}

func TestCheckAll_ExpiredTokenShowsRenewingWhileAutoAuthRuns(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	inst := SSOInstance{StartURL: "https://example.awsapps.com/start", Region: "us-east-1"}
	require.NoError(t, SaveToken(inst.CacheKey(), &SSOToken{
		StartURL:  inst.StartURL,
		Region:    inst.Region,
		ExpiresAt: time.Now().UTC().Add(-time.Minute).Format(timeFormat),
	}))
	mon := NewMonitor([]SSOInstance{inst})
	calls := make(chan bool, 1)
	mon.authenticate = blockingAuth(calls)
	mon.connected = func(context.Context) bool { return true }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mon.checkAll(ctx)
	<-calls

	require.Equal(t, StateRenewing, (<-mon.StatusCh()).State)
}

// expiredSessionMonitor returns a monitor for one instance whose cached token
// has expired with no refresh token, reporting each sign-in on signIns and
// counting notifications in notified.
func expiredSessionMonitor(t *testing.T, signIns chan<- bool, notified *int) *Monitor {
	t.Setenv("HOME", t.TempDir())
	inst := SSOInstance{StartURL: "https://example.awsapps.com/start", Region: "us-east-1"}
	require.NoError(t, SaveToken(inst.CacheKey(), &SSOToken{
		StartURL:  inst.StartURL,
		Region:    inst.Region,
		ExpiresAt: time.Now().UTC().Add(-time.Minute).Format(timeFormat),
	}))
	mon := NewMonitor([]SSOInstance{inst})
	mon.authenticate = func(_ context.Context, _ SSOInstance, background bool) (*SSOToken, error) {
		signIns <- background
		return nil, errors.New("sign-in not completed")
	}
	mon.connected = func(context.Context) bool { return true }
	mon.notify = recordNotify(notified)
	return mon
}

func TestCheckAll_AutoSignInOffSkipsBrowserSignIn(t *testing.T) {
	signIns := make(chan bool, 1)
	var notified int
	mon := expiredSessionMonitor(t, signIns, &notified)
	mon.SetAutoSignIn(false)

	mon.checkAll(context.Background())

	// A sign-in would have been started by now if checkAll had triggered one.
	select {
	case <-signIns:
		require.Fail(t, "background sign-in started")
	case <-time.After(200 * time.Millisecond):
	}
}

func TestCheckAll_AutoSignInOffNotifiesOncePerExpiry(t *testing.T) {
	signIns := make(chan bool, 1)
	var notified int
	mon := expiredSessionMonitor(t, signIns, &notified)
	mon.SetAutoSignIn(false)

	mon.checkAll(context.Background())
	mon.checkAll(context.Background())

	require.Equal(t, 1, notified)
}

func TestSetAutoSignIn_TurningOnStartsBrowserSignIn(t *testing.T) {
	signIns := make(chan bool, 1)
	var notified int
	mon := expiredSessionMonitor(t, signIns, &notified)
	mon.SetAutoSignIn(false)
	mon.checkAll(context.Background())

	mon.SetAutoSignIn(true)
	mon.checkAll(context.Background())

	select {
	case background := <-signIns:
		require.True(t, background)
	case <-time.After(2 * time.Second):
		require.Fail(t, "no background sign-in started")
	}
}

func TestCheckAll_ActivitySignInWaitsWhileAway(t *testing.T) {
	signIns := make(chan bool, 1)
	var notified int
	mon := expiredSessionMonitor(t, signIns, &notified)
	mon.idle = func() time.Duration { return time.Hour }
	mon.SetAutoSignIn(false)
	mon.SetActivitySignIn(true)

	mon.checkAll(context.Background())

	// A sign-in would have been started by now if checkAll had triggered one.
	select {
	case <-signIns:
		require.Fail(t, "background sign-in started while the user was away")
	case <-time.After(200 * time.Millisecond):
	}
	require.Zero(t, notified)
}

func TestCheckAll_ActivitySignInStartsOnInput(t *testing.T) {
	signIns := make(chan bool, 1)
	var notified int
	mon := expiredSessionMonitor(t, signIns, &notified)
	mon.idle = func() time.Duration { return time.Second }
	mon.SetAutoSignIn(false)
	mon.SetActivitySignIn(true)

	mon.checkAll(context.Background())

	select {
	case background := <-signIns:
		require.True(t, background)
	case <-time.After(2 * time.Second):
		require.Fail(t, "no background sign-in after input")
	}
}

func TestCheckAll_AutomaticSignInIgnoresActivity(t *testing.T) {
	signIns := make(chan bool, 1)
	var notified int
	mon := expiredSessionMonitor(t, signIns, &notified)
	mon.idle = func() time.Duration { return time.Hour }
	mon.SetActivitySignIn(true)

	mon.checkAll(context.Background())

	select {
	case <-signIns:
	case <-time.After(2 * time.Second):
		require.Fail(t, "automatic sign-in waited for input")
	}
}

// awsRefreshMonitor returns a monitor for one instance whose cached token
// expires at expiresAt, with an AWS call stub that counts calls and, when
// succeed is set, writes a fresh token as the SDK would.
func awsRefreshMonitor(t *testing.T,
	inst SSOInstance, expiresAt time.Time, succeed bool, calls *int,
) *Monitor {
	t.Setenv("HOME", t.TempDir())
	require.NoError(t, SaveToken(inst.CacheKey(), &SSOToken{
		StartURL: inst.StartURL, Region: inst.Region, AccessToken: "old",
		ExpiresAt: expiresAt.UTC().Format(timeFormat),
	}))
	mon := NewMonitor([]SSOInstance{inst})
	mon.authenticate = blockingAuth(make(chan bool, 10))
	mon.connected = func(context.Context) bool { return true }
	mon.notify = func(string, string) {}
	mon.callAWS = func(context.Context, SSOInstance) (string, error) {
		*calls++
		if !succeed {
			return "", errors.New("refresh cached SSO token failed")
		}
		require.NoError(t, SaveToken(inst.CacheKey(), &SSOToken{
			StartURL: inst.StartURL, Region: inst.Region, AccessToken: "new",
			ExpiresAt: time.Now().UTC().Add(time.Hour).Format(timeFormat),
		}))
		return "Wires-SWE (profile test)", nil
	}
	return mon
}

var sessionInst = SSOInstance{StartURL: "https://example.awsapps.com/start", Region: "us-east-1",
	SessionName: "corp", Profile: "test"}

func TestCheckAll_ExpiredSessionTokenRenewedThroughAWS(t *testing.T) {
	var calls int
	mon := awsRefreshMonitor(t, sessionInst, time.Now().Add(-time.Minute), true, &calls)

	mon.checkAll(context.Background())

	status := <-mon.StatusCh()
	require.Equal(t, SessionStatus{State: StateValid, Instance: sessionInst, Identity: "Wires-SWE (profile test)"},
		SessionStatus{State: status.State, Instance: status.Instance, Identity: status.Identity})
}

func TestCheckAll_LegacyProfileNeverCallsAWS(t *testing.T) {
	var calls int
	legacy := SSOInstance{StartURL: "https://example.awsapps.com/start", Region: "us-east-1", Profile: "test"}
	mon := awsRefreshMonitor(t, legacy, time.Now().Add(-time.Minute), true, &calls)

	mon.checkAll(context.Background())

	require.Zero(t, calls)
}

func TestCheckAll_SelfRefreshSkipsAWSCall(t *testing.T) {
	var calls int
	mon := awsRefreshMonitor(t, sessionInst, time.Now().Add(-time.Minute), true, &calls)
	mon.SetSelfRefresh(true)

	mon.checkAll(context.Background())

	require.Zero(t, calls)
}

func TestCheckAll_ValidSessionTokenCallsAWSOncePerInterval(t *testing.T) {
	var calls int
	mon := awsRefreshMonitor(t, sessionInst, time.Now().Add(time.Hour), true, &calls)

	mon.checkAll(context.Background())
	mon.checkAll(context.Background())

	require.Equal(t, 1, calls)
}

func TestCheckAll_ExpiryRightAfterAWSCallStillRefreshes(t *testing.T) {
	var calls int
	mon := awsRefreshMonitor(t, sessionInst, time.Now().Add(time.Hour), true, &calls)
	mon.checkAll(context.Background())
	require.NoError(t, SaveToken(sessionInst.CacheKey(), &SSOToken{
		StartURL: sessionInst.StartURL, Region: sessionInst.Region,
		ExpiresAt: time.Now().Add(-time.Second).UTC().Format(timeFormat),
	}))

	mon.checkAll(context.Background())

	require.Equal(t, 2, calls)
}

func TestCheckAll_FailedAWSCallNotRetriedEveryCheck(t *testing.T) {
	var calls int
	mon := awsRefreshMonitor(t, sessionInst, time.Now().Add(-time.Minute), false, &calls)

	mon.checkAll(context.Background())
	mon.checkAll(context.Background())

	require.Equal(t, 1, calls)
}

func TestMonitorRun_ExitsOnContextCancel(t *testing.T) {
	mon := NewMonitor(nil)

	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan struct{})
	go func() {
		mon.Run(ctx)
		close(done)
	}()

	// Cancel immediately
	cancel()

	select {
	case <-done:
		// Exited promptly
	case <-time.After(2 * time.Second):
		t.Fatal("Monitor.Run did not exit on context cancel")
	}
}

func TestMonitorWait(t *testing.T) {
	mon := NewMonitor(nil)

	// Nothing in flight — should return immediately
	done := make(chan struct{})
	go func() {
		mon.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("Wait blocked with nothing in flight")
	}
}

func TestRefreshable_InvalidGrantMarksTokenDead(t *testing.T) {
	mon := NewMonitor(nil)
	const url = "https://example.awsapps.com/start"
	token := &SSOToken{RefreshToken: "rt-1"}

	mon.noteRefreshFailure(url, token, fmt.Errorf("refresh token: %w", &types.InvalidGrantException{}))

	require.False(t, mon.refreshable(url, token))
}

func TestRefreshable_NewRefreshTokenIsRetried(t *testing.T) {
	mon := NewMonitor(nil)
	const url = "https://example.awsapps.com/start"

	mon.noteRefreshFailure(url, &SSOToken{RefreshToken: "rt-1"}, &types.InvalidGrantException{})

	require.True(t, mon.refreshable(url, &SSOToken{RefreshToken: "rt-2"}))
}

func TestRefreshable_OtherErrorsStayRetryable(t *testing.T) {
	mon := NewMonitor(nil)
	const url = "https://example.awsapps.com/start"
	token := &SSOToken{RefreshToken: "rt-1"}

	mon.noteRefreshFailure(url, token, errors.New("dial tcp: i/o timeout"))

	require.True(t, mon.refreshable(url, token))
}

func TestShouldAutoAuth_RetriedAfterWake(t *testing.T) {
	mon := NewMonitor(nil)
	const url = "https://example.awsapps.com/start"
	mon.autoAuthGivenUp.Store(url, true)

	mon.ResetAutoAuth()

	require.True(t, mon.shouldAutoAuth(url))
}

func TestWaitForConnectivity_ContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.False(t, waitForConnectivity(ctx))
}
