package app

import (
	"context"
	"fmt"
	"log"
	"os/exec"
	"time"

	"github.com/getlantern/systray"
)

// Package-level shutdown state so onExit can clean up.
var (
	shutdownCancel context.CancelFunc
	shutdownMon    *Monitor
)

// Menu-bar title glyphs: moon phases show remaining TTL as a waning
// sequence; 🚫 marks no session / error, 📡 marks offline/retrying.
const (
	emojiFullMoon       = "\U0001F315" // 100%–80% remaining
	emojiWaxingGibbous  = "\U0001F314" // 80%–60% remaining
	emojiFirstQuarter   = "\U0001F313" // 60%–40% remaining
	emojiWaxingCrescent = "\U0001F312" // 40%–20% remaining
	emojiNewMoon        = "\U0001F311" // 20%–0% remaining
	emojiProhibited     = "\U0001F6AB" // no session / error
	emojiOffline        = "\U0001F4E1" // network unreachable, retrying
)

// moonPhase picks the moon-phase glyph for the fraction of the token's
// lifetime remaining, waning from full moon (fresh) to new moon (about to
// expire).
func moonPhase(remaining float64) string {
	switch {
	case remaining > 0.8:
		return emojiFullMoon
	case remaining > 0.6:
		return emojiWaxingGibbous
	case remaining > 0.4:
		return emojiFirstQuarter
	case remaining > 0.2:
		return emojiWaxingCrescent
	default:
		return emojiNewMoon
	}
}

func Run() {
	systray.Run(onReady, onExit)
}

// Quit triggers a graceful shutdown from outside the UI (e.g., signal handler).
func Quit() {
	systray.Quit()
}

func onReady() {
	systray.SetTitle(emojiProhibited)
	systray.SetTooltip("AWS SSO session")

	mSession := systray.AddMenuItem("AWS SSO", "AWS SSO session")
	mStatus := mSession.AddSubMenuItem("Loading...", "Session status")
	mStatus.Disable()
	mIdentity := mSession.AddSubMenuItem("", "Role used for the last AWS call")
	mIdentity.Disable()
	mIdentity.Hide()
	mLogin := mSession.AddSubMenuItem("Login", "Re-authenticate SSO")
	mTokenMenu := mSession.AddSubMenuItem("Token", "Token test helpers")
	mTokenRefresh := mTokenMenu.AddSubMenuItem("Refresh",
		"Expire access token; refresh token stays valid")
	mTokenFederation := mTokenMenu.AddSubMenuItem("Federation",
		"Expire token and invalidate refresh token; re-authenticates via the identity provider")
	mTokenRemove := mTokenMenu.AddSubMenuItem("Remove",
		"Expire token and invalidate refresh token")
	settings := LoadSettings()
	mSettings := mSession.AddSubMenuItem("Settings", "Session Keeper settings")
	mSessionEnds := mSettings.AddSubMenuItem("When the Session Ends",
		"What to do once the session can no longer be refreshed")
	modeItems := map[signInMode]*systray.MenuItem{}
	for _, o := range []struct {
		mode         signInMode
		title, about string
	}{
		{signInOnLogin, "Wait for Login", "Show a notification and wait for Login"},
		{signInWhenActive, "Sign In When Active", "Sign in again with headless Chrome at your next key press or mouse move"},
		{signInAutomatically, "Sign In Automatically", "Sign in again with headless Chrome straight away"},
	} {
		modeItems[o.mode] = mSessionEnds.AddSubMenuItemCheckbox(o.title, o.about, settings.signInMode() == o.mode)
	}
	modeClicks := make(chan signInMode)
	for mode, item := range modeItems {
		go func() {
			for range item.ClickedCh {
				modeClicks <- mode
			}
		}()
	}
	mAWSRefresh := mSettings.AddSubMenuItemCheckbox("Refresh Through AWS",
		"Renew sso-session tokens with an AWS call through the SDK, as the AWS CLI does, instead of refreshing them directly",
		!settings.SelfRefresh)
	mStartAtLogin := mSession.AddSubMenuItemCheckbox("Start at Login",
		"Open automatically when you log in", LoginItemEnabled())
	mOpenLog := mSession.AddSubMenuItem("Open Log", "Open the log file")
	systray.AddSeparator()
	mQuit := systray.AddMenuItem("Quit", "Quit "+AppName)

	instances, err := ParseSSOInstances()
	if err != nil {
		systray.SetTitle(emojiProhibited)
		mStatus.SetTitle(fmt.Sprintf("Error: %v", err))
		handleQuit(mQuit)
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	mon := NewMonitor(instances)

	// Store for onExit cleanup
	shutdownCancel = cancel
	shutdownMon = mon

	applySignInMode(mon, settings.signInMode())
	mon.SetSelfRefresh(settings.SelfRefresh)
	go mon.Run(ctx)
	OnScreensWake(mon.ResetAutoAuth)

	// UI update ticker for countdown
	uiTicker := time.NewTicker(500 * time.Millisecond)

	var lastStatus SessionStatus
	var cachedToken *SSOToken // last valid token, so the countdown ticker needn't read disk
	spinnerFrames := []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
	spinnerIdx := 0

	go func() {
		for {
			select {
			case status := <-mon.StatusCh():
				lastStatus = status
				cachedToken = nil
				if status.State == StateValid || status.State == StateWarning {
					if token, err := LoadToken(status.Instance.CacheKey()); err == nil {
						cachedToken = token
					}
				}
				updateUI(mStatus, &status)
				if status.Identity != "" {
					mIdentity.SetTitle("Role: " + status.Identity)
					mIdentity.Show()
				}
			case <-mLogin.ClickedCh:
				go func() {
					for _, inst := range instances {
						mon.TriggerAuth(ctx, inst, false)
					}
				}()
			case <-uiTicker.C:
				if lastStatus.State == StateRenewing {
					systray.SetTitle(spinnerFrames[spinnerIdx%len(spinnerFrames)])
					spinnerIdx++
				}
				if cachedToken != nil {
					lastStatus = tokenStatus(cachedToken, lastStatus.Instance)
					if lastStatus.State == StateExpired {
						cachedToken = nil
						lastStatus.State = StateRenewing
						mon.CheckNow()
					}
					updateUI(mStatus, &lastStatus)
				}
			case <-mTokenRefresh.ClickedCh:
				go forceExpire(instances, false)
			case <-mTokenFederation.ClickedCh:
				go forceExpire(instances, true)
			case <-mTokenRemove.ClickedCh:
				skipHeadlessOnce.Store(true)
				go forceExpire(instances, true)
			case mode := <-modeClicks:
				chooseSignInMode(mode, modeItems, mon)
			case <-mAWSRefresh.ClickedCh:
				if on, ok := toggleSetting(mAWSRefresh, "Refresh Through AWS",
					func(s *Settings, on bool) { s.SelfRefresh = !on }); ok {
					mon.SetSelfRefresh(!on)
				}
			case <-mStartAtLogin.ClickedCh:
				if mStartAtLogin.Checked() {
					_ = DisableLoginItem()
					mStartAtLogin.Uncheck()
				} else {
					_ = EnableLoginItem()
					mStartAtLogin.Check()
				}
			case <-mOpenLog.ClickedCh:
				exec.Command("open", LogFile()).Start()
			case <-mQuit.ClickedCh:
				systray.Quit()
				return
			}
		}
	}()
}

func onExit() {
	if shutdownCancel != nil {
		shutdownCancel()
	}
	if shutdownMon != nil {
		done := make(chan struct{})
		go func() { shutdownMon.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
		}
	}
}

func updateUI(mStatus *systray.MenuItem, status *SessionStatus) {
	remaining := status.Remaining.Round(time.Second)
	switch status.State {
	case StateValid:
		systray.SetTitle(moonPhase(status.Fraction))
		systray.SetTooltip(fmt.Sprintf("AWS SSO — %s left", formatDuration(remaining)))
		if status.HasRefreshToken {
			mStatus.SetTitle(fmt.Sprintf("%s left, has refresh token", formatDuration(remaining)))
		} else {
			mStatus.SetTitle(fmt.Sprintf("%s left", formatDuration(remaining)))
		}
	case StateWarning:
		systray.SetTitle(moonPhase(status.Fraction))
		systray.SetTooltip(fmt.Sprintf("Expiring soon — %s left", formatDuration(remaining)))
		mStatus.SetTitle(fmt.Sprintf("Expiring soon — %s remaining", formatDuration(remaining)))
	case StateRenewing:
		mStatus.SetTitle("Renewing session...")
	case StateExpired:
		systray.SetTitle(emojiProhibited)
		systray.SetTooltip("Session expired")
		mStatus.SetTitle("Session expired — click Login")
	case StateOffline:
		systray.SetTitle(emojiOffline)
		systray.SetTooltip("Network unavailable — retrying")
		mStatus.SetTitle("Network unavailable — waiting for connectivity")
	}
}

// forceExpire marks each instance's cached token expired — optionally also
// invalidating its refresh token — so the next monitor tick exercises
// renewal.
func forceExpire(instances []SSOInstance, invalidateRefresh bool) {
	for _, inst := range instances {
		token, err := LoadToken(inst.CacheKey())
		if err != nil {
			continue
		}
		token.ExpiresAt = time.Now().UTC().Add(-time.Second).Format(timeFormat)
		if invalidateRefresh {
			token.RefreshToken = "invalid"
		}
		SaveToken(inst.CacheKey(), token)
	}
}

func formatDuration(d time.Duration) string {
	h := int(d.Hours())
	m := int(d.Minutes()) % 60
	s := int(d.Seconds()) % 60
	if h > 0 {
		return fmt.Sprintf("%dh %dm", h, m)
	}
	if m > 0 {
		return fmt.Sprintf("%dm %ds", m, s)
	}
	return fmt.Sprintf("%ds", s)
}

func onOff(on bool) string {
	if on {
		return "on"
	}
	return "off"
}

// chooseSignInMode saves mode, checks its menu item alone and applies it.
func chooseSignInMode(mode signInMode, items map[signInMode]*systray.MenuItem, mon *Monitor) {
	s := LoadSettings()
	s.setSignInMode(mode)
	if err := SaveSettings(s); err != nil {
		log.Printf("save settings: %v", err)
		return
	}
	for m, item := range items {
		if m == mode {
			item.Check()
		} else {
			item.Uncheck()
		}
	}
	applySignInMode(mon, mode)
	log.Printf("When the Session Ends set to %s from the menu", mode)
}

func applySignInMode(mon *Monitor, mode signInMode) {
	mon.SetAutoSignIn(mode == signInAutomatically)
	mon.SetActivitySignIn(mode == signInWhenActive)
}

// toggleSetting flips item's checkmark and saves the new state through set,
// returning the new state and whether it was saved.
func toggleSetting(item *systray.MenuItem,
	name string, set func(s *Settings, on bool),
) (on, ok bool) {
	on = !item.Checked()
	s := LoadSettings()
	set(&s, on)
	if err := SaveSettings(s); err != nil {
		log.Printf("save settings: %v", err)
		return on, false
	}
	if on {
		item.Check()
	} else {
		item.Uncheck()
	}
	log.Printf("%s turned %s from the menu", name, onOff(on))
	return on, true
}

func handleQuit(mQuit *systray.MenuItem) {
	go func() {
		<-mQuit.ClickedCh
		systray.Quit()
	}()
}
