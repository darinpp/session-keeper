package app

import (
	"context"
	"errors"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/ssooidc/types"
)

// SessionState represents the current state of the SSO session.
type SessionState int

const (
	StateValid    SessionState = iota // session active
	StateWarning                      // expiring within warningThreshold
	StateExpired                      // expired, needs re-auth
	StateRenewing                     // renewal in progress
	StateOffline                      // network unavailable, waiting for connectivity
)

const warningThreshold = 15 * time.Minute
const connectivityCheckInterval = 15 * time.Second
const networkTimeout = 30 * time.Second

// awsCallInterval is how often a session renewed through AWS is checked while
// its token is valid; awsRetryInterval spaces out retries after a failed call.
const (
	awsCallInterval  = 15 * time.Minute
	awsRetryInterval = time.Minute
)

// SessionStatus is broadcast by the monitor to the UI.
type SessionStatus struct {
	State           SessionState
	Remaining       time.Duration
	Fraction        float64 // fraction of the token's lifetime remaining, in [0, 1]
	Instance        SSOInstance
	HasRefreshToken bool
	Identity        string // role and profile from the last AWS call, if any
}

// tokenStatus derives the display status for a cached token.
func tokenStatus(token *SSOToken, inst SSOInstance) SessionStatus {
	remaining := token.TimeRemaining()
	state := StateValid
	switch {
	case remaining == 0:
		state = StateExpired
	case remaining < warningThreshold:
		state = StateWarning
	}
	return SessionStatus{
		State:           state,
		Remaining:       remaining,
		Fraction:        token.RemainingFraction(),
		Instance:        inst,
		HasRefreshToken: token.RefreshToken != "",
	}
}

// authAttempt is one in-flight sign-in.
type authAttempt struct {
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{} // closed once the attempt has finished
}

// Monitor watches SSO token expiry and attempts renewal.
type Monitor struct {
	instances        []SSOInstance
	statusCh         chan SessionStatus
	checkNowCh       chan struct{}
	authenticate     func(ctx context.Context, inst SSOInstance, background bool) (*SSOToken, error)
	connected        func(ctx context.Context) bool
	callAWS          func(ctx context.Context, inst SSOInstance) (string, error)
	notify           func(title, message string)
	idle             func() time.Duration
	mu               sync.Mutex
	attempts         map[string]*authAttempt // in-flight sign-in per instance key, guarded by mu
	lastRenewAttempt sync.Map                // per instance key: time.Time of last failed refresh
	autoAuthGivenUp  sync.Map                // per instance key: true once an automatic re-auth has been tried this expiry
	autoSignInOff    atomic.Bool             // true when expired sessions wait for Login instead of a background sign-in
	activitySignIn   atomic.Bool             // true when expired sessions sign in at the next keyboard or mouse input
	selfRefresh      atomic.Bool             // true when sso-session tokens are refreshed by the app instead of an AWS call
	lastAWSCall      sync.Map                // per instance key: time.Time of the last AWS call
	lastAWSFailure   sync.Map                // per instance key: time.Time of the last failed AWS call
	identity         sync.Map                // per instance key: identity from the last successful AWS call
	deadRefresh      sync.Map                // per instance key: refresh token string AWS rejected with invalid_grant
	wg               sync.WaitGroup          // tracks in-flight auth attempts for graceful shutdown
}

func NewMonitor(instances []SSOInstance) *Monitor {
	return &Monitor{
		instances:    instances,
		statusCh:     make(chan SessionStatus, 1),
		checkNowCh:   make(chan struct{}, 1),
		authenticate: Authenticate,
		connected:    checkConnectivity,
		callAWS:      callerIdentity,
		notify:       notifyUser,
		idle:         systemIdleTime,
		attempts:     make(map[string]*authAttempt),
	}
}

// Wait blocks until all in-flight auth attempts finish.
func (m *Monitor) Wait() {
	m.wg.Wait()
}

func (m *Monitor) StatusCh() <-chan SessionStatus {
	return m.statusCh
}

// send delivers s to the UI without blocking; a dropped update is superseded
// by the next one or by the UI's own ticker.
func (m *Monitor) send(s SessionStatus) {
	select {
	case m.statusCh <- s:
	default:
	}
}

func (m *Monitor) sendStatus(token *SSOToken, inst SSOInstance) {
	status := tokenStatus(token, inst)
	if id, ok := m.identity.Load(inst.CacheKey()); ok {
		status.Identity = id.(string)
	}
	m.send(status)
}

func checkConnectivity(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", "1.1.1.1:53")
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func waitForConnectivity(ctx context.Context) bool {
	log.Printf("waiting for connectivity (checking every %s)...", connectivityCheckInterval)
	ticker := time.NewTicker(connectivityCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
			if checkConnectivity(ctx) {
				return true
			}
		}
	}
}

func (m *Monitor) authenticateWithRetry(ctx context.Context, inst SSOInstance, background bool) (*SSOToken, error) {
	for {
		token, err := m.authenticate(ctx, inst, background)
		if err == nil {
			return token, nil
		}
		if !isNetworkError(err) {
			return nil, err
		}
		log.Printf("network error for %s, waiting for connectivity...", inst.CacheKey())
		m.send(SessionStatus{State: StateOffline, Instance: inst})
		if !waitForConnectivity(ctx) {
			return nil, ctx.Err()
		}
		log.Printf("connectivity restored, retrying auth for %s", inst.CacheKey())
		m.send(SessionStatus{State: StateRenewing, Instance: inst})
	}
}

// TriggerAuth runs one sign-in for inst — silent (background) when the
// monitor starts it, visible when the user clicks Login. A background sign-in
// is skipped if one is already in flight for that instance; a visible one
// cancels whatever is in flight and replaces it.
func (m *Monitor) TriggerAuth(ctx context.Context, inst SSOInstance, background bool) {
	key := inst.CacheKey()
	a, prev := m.beginAttempt(ctx, key, background)
	if a == nil {
		return
	}
	m.wg.Add(1)
	defer m.wg.Done()
	defer m.endAttempt(key, a)

	if prev != nil {
		<-prev.done
	}
	if a.ctx.Err() != nil {
		return
	}
	if background && !m.awaitConnectivity(a.ctx, inst) {
		return
	}

	m.send(SessionStatus{State: StateRenewing, Instance: inst})

	token, err := m.authenticateWithRetry(a.ctx, inst, background)
	if err != nil {
		log.Printf("authentication failed for %s: %v", key, err)
		if m.isCurrentAttempt(key, a) {
			m.send(SessionStatus{State: StateExpired, Instance: inst})
			if background && a.ctx.Err() == nil {
				m.notify(AppName, loginNeededMessage)
			}
		}
		return
	}

	m.autoAuthGivenUp.Delete(key)
	m.lastAWSCall.Delete(key)
	m.sendStatus(token, inst)
}

// awaitConnectivity blocks until the network is reachable, reporting false if
// ctx ends first.
func (m *Monitor) awaitConnectivity(ctx context.Context, inst SSOInstance) bool {
	if m.connected(ctx) {
		return true
	}
	log.Printf("offline, waiting for connectivity before signing in to %s", inst.CacheKey())
	m.send(SessionStatus{State: StateOffline, Instance: inst})
	return waitForConnectivity(ctx)
}

// beginAttempt registers a new sign-in for key and returns it along with
// the attempt it superseded, if any; it returns a nil attempt when background
// and one is already in flight.
func (m *Monitor) beginAttempt(ctx context.Context,
	key string, background bool,
) (a, prev *authAttempt) {
	m.mu.Lock()
	defer m.mu.Unlock()
	prev = m.attempts[key]
	if prev != nil {
		if background {
			return nil, nil
		}
		log.Printf("cancelling in-flight sign-in for %s in favour of a manual one", key)
		prev.cancel()
	}
	attemptCtx, cancel := context.WithCancel(ctx)
	a = &authAttempt{ctx: attemptCtx, cancel: cancel, done: make(chan struct{})}
	m.attempts[key] = a
	return a, prev
}

// endAttempt marks a finished and unregisters it unless it was superseded.
func (m *Monitor) endAttempt(key string, a *authAttempt) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a.cancel()
	close(a.done)
	if m.attempts[key] == a {
		delete(m.attempts, key)
	}
}

func (m *Monitor) isCurrentAttempt(key string, a *authAttempt) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.attempts[key] == a
}

func (m *Monitor) authInFlight(key string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.attempts[key]
	return ok
}

// CheckNow asks Run to check every instance without waiting for its next tick.
func (m *Monitor) CheckNow() {
	select {
	case m.checkNowCh <- struct{}{}:
	default:
	}
}

func (m *Monitor) Run(ctx context.Context) {
	m.checkAll(ctx)

	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.checkAll(ctx)
		case <-m.checkNowCh:
			m.checkAll(ctx)
		}
	}
}

func (m *Monitor) checkAll(ctx context.Context) {
	for _, inst := range m.instances {
		key := inst.CacheKey()
		if m.authInFlight(key) {
			continue
		}

		token, err := LoadToken(key)
		if err != nil || token.IsExpired() {
			if token != nil && m.tryRefresh(ctx, inst, token) {
				continue
			}
			if m.shouldAutoAuth(key) {
				if !m.autoSignInOff.Load() || (m.activitySignIn.Load() && m.activeSinceExpiry(token)) {
					m.autoAuthGivenUp.Store(key, true)
					go m.TriggerAuth(ctx, inst, true)
					continue
				}
				if !m.activitySignIn.Load() {
					m.autoAuthGivenUp.Store(key, true)
					m.notify(AppName, loginNeededMessage)
				}
			}
			m.send(SessionStatus{State: StateExpired, Instance: inst})
			continue
		}

		if m.refreshesThroughAWS(inst) {
			if !recentlyAt(&m.lastAWSCall, key, awsCallInterval) && m.tryAWSCall(ctx, inst) {
				continue
			}
		} else if m.shouldRenew(key, token) && m.tryRefresh(ctx, inst, token) {
			continue
		}
		m.sendStatus(token, inst)
	}
}

// tryRefresh renews token via its refresh token, if it has a usable one, and
// reports whether that succeeded.
func (m *Monitor) tryRefresh(ctx context.Context, inst SSOInstance, token *SSOToken) bool {
	key := inst.CacheKey()
	if m.refreshesThroughAWS(inst) {
		return !recentlyAt(&m.lastAWSFailure, key, awsRetryInterval) && m.tryAWSCall(ctx, inst)
	}
	if !m.refreshable(key, token) {
		return false
	}
	refreshCtx, cancel := context.WithTimeout(ctx, networkTimeout)
	defer cancel()
	refreshed, err := RefreshToken(refreshCtx, inst, token)
	if err != nil {
		log.Printf("refresh failed for %s: %v", key, err)
		m.lastRenewAttempt.Store(key, time.Now())
		m.noteRefreshFailure(key, token, err)
		return false
	}
	m.lastRenewAttempt.Delete(key)
	m.sendStatus(refreshed, inst)
	return true
}

// refreshesThroughAWS reports whether inst's token is renewed by an AWS call
// through the SDK instead of by the app's own refresh.
func (m *Monitor) refreshesThroughAWS(inst SSOInstance) bool {
	return inst.SessionName != "" && !m.selfRefresh.Load()
}

// recentlyAt reports whether times holds a time for key less than d ago.
func recentlyAt(times *sync.Map, key string, d time.Duration) bool {
	t, ok := times.Load(key)
	return ok && time.Since(t.(time.Time)) < d
}

// tryAWSCall makes the AWS call for inst, which refreshes its token if it has
// expired, and reports whether inst then has a valid token.
func (m *Monitor) tryAWSCall(ctx context.Context, inst SSOInstance) bool {
	key := inst.CacheKey()
	m.lastAWSCall.Store(key, time.Now())
	before, _ := LoadToken(key)

	callCtx, cancel := context.WithTimeout(ctx, networkTimeout)
	defer cancel()
	identity, err := m.callAWS(callCtx, inst)
	if err != nil {
		log.Printf("AWS call for %s failed: %v", key, err)
		m.lastAWSFailure.Store(key, time.Now())
		return false
	}
	m.identity.Store(key, identity)

	token, err := LoadToken(key)
	if err != nil || token.IsExpired() {
		log.Printf("AWS call for %s succeeded but its token is not valid: %v", key, err)
		m.lastAWSFailure.Store(key, time.Now())
		return false
	}
	m.lastAWSFailure.Delete(key)
	if before == nil || before.ExpiresAt != token.ExpiresAt {
		token.ReceivedAt = time.Now().UTC().Format(timeFormat)
		if err := SaveToken(key, token); err != nil {
			log.Printf("save refreshed token for %s: %v", key, err)
		}
		log.Printf("Token refreshed through AWS for %s as %s (expires in %s)",
			key, identity, formatDuration(token.TimeRemaining()))
	}
	m.sendStatus(token, inst)
	return true
}

// SetSelfRefresh chooses whether sso-session tokens are refreshed by the app
// itself rather than by an AWS call through the SDK.
func (m *Monitor) SetSelfRefresh(enabled bool) {
	m.selfRefresh.Store(enabled)
}

// shouldRenew reports whether a still-valid token has one third or less of
// its lifetime remaining, and the retry backoff (a quarter of the token's
// lifetime) has elapsed since the last failed refresh. A token issued with a
// TTL under minDisplayTTL is never due: it means the underlying session is
// already at its ceiling, so a refresh can only return the same remainder —
// it's left to expire and be re-authenticated instead.
func (m *Monitor) shouldRenew(key string, token *SSOToken) bool {
	received, exp, ok := token.times()
	if !ok {
		return false
	}
	span := exp.Sub(received)
	if span < minDisplayTTL {
		return false
	}
	if time.Now().Before(received.Add(span * 2 / 3)) {
		return false
	}
	lastAttempt, _ := m.lastRenewAttempt.Load(key)
	last, _ := lastAttempt.(time.Time)
	return time.Since(last) >= span/4
}

// refreshable reports whether token has a refresh token worth trying — one
// that AWS hasn't already rejected as invalid_grant. A new sign-in brings a
// different refresh token, so it's tried again automatically.
func (m *Monitor) refreshable(key string, token *SSOToken) bool {
	if token.RefreshToken == "" {
		return false
	}
	dead, _ := m.deadRefresh.Load(key)
	return dead != token.RefreshToken
}

// noteRefreshFailure remembers token's refresh token as dead if AWS rejected
// it with invalid_grant; other failures (e.g. network) leave it retryable.
func (m *Monitor) noteRefreshFailure(key string, token *SSOToken, err error) {
	if _, ok := errors.AsType[*types.InvalidGrantException](err); ok {
		m.deadRefresh.Store(key, token.RefreshToken)
	}
}

// shouldAutoAuth reports whether an expired token is still worth an automatic
// re-authentication attempt: it's tried at most once per expiry, then left
// alone until a TriggerAuth success or ResetAutoAuth.
func (m *Monitor) shouldAutoAuth(key string) bool {
	_, gaveUp := m.autoAuthGivenUp.Load(key)
	return !gaveUp
}

// SetAutoSignIn turns background browser sign-in on or off; turning it on
// retries any session that is already waiting for Login.
func (m *Monitor) SetAutoSignIn(enabled bool) {
	m.autoSignInOff.Store(!enabled)
	if enabled {
		m.ResetAutoAuth()
		m.CheckNow()
	}
}

// SetActivitySignIn turns on or off signing an expired session in again at
// the next keyboard or mouse input; turning it on retries any session that is
// already waiting for Login.
func (m *Monitor) SetActivitySignIn(enabled bool) {
	m.activitySignIn.Store(enabled)
	if enabled {
		m.ResetAutoAuth()
		m.CheckNow()
	}
}

// activeSinceExpiry reports whether there has been keyboard or mouse input
// since token expired, or since ever if there is no token.
func (m *Monitor) activeSinceExpiry(token *SSOToken) bool {
	var expired time.Time
	if token != nil {
		expired, _ = token.ExpiresTime()
	}
	idle := m.idle()
	if idle >= time.Since(expired) {
		return false
	}
	log.Printf("keyboard or mouse input %s ago, after the session expired; signing in", formatDuration(idle))
	return true
}

// ResetAutoAuth allows one more automatic re-authentication attempt for every
// instance whose previous attempt failed.
func (m *Monitor) ResetAutoAuth() {
	m.autoAuthGivenUp.Range(func(key, _ any) bool {
		log.Printf("re-enabling automatic sign-in for %s", key)
		m.autoAuthGivenUp.Delete(key)
		return true
	})
}
