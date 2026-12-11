# Session Keeper

Session Keeper is a macOS menu-bar app that keeps an AWS IAM Identity Center (SSO) session alive: it signs in via the browser using an authorization_code + PKCE flow, caches the token in the same format the AWS CLI uses (`~/.aws/sso/cache/`), and silently renews it in the background before it expires.

## Requirements

- macOS on Apple Silicon (arm64)
- Profiles in `~/.aws/config` that use an `[sso-session]` (recommended) or set `sso_start_url` + `sso_region` directly
- Google Chrome in `/Applications`

## Install

1. Download the latest `session-keeper-macos-arm64.zip` from [Releases](../../releases) and unzip it to get `Session Keeper.app`.
2. Move `Session Keeper.app` to your `Applications` folder, then clear the quarantine flag macOS puts on downloaded apps (skipping this makes it refuse to open):
   ```
   xattr -dr com.apple.quarantine "/Applications/Session Keeper.app"
   ```
3. Open it. It runs as a menu-bar icon (no Dock icon). Logs go to `~/Library/Logs/session-keeper.log`. If you have no signed-in session yet, the icon shows 🚫 — click **Login** once and sign in in the Chrome window it opens.
4. To have it open automatically at login, enable **Start at Login** from its menu.

To remove it: disable **Start at Login**, drag `Session Keeper.app` to the Trash, and delete `~/Library/Application Support/com.darinpp.session-keeper`, which holds the app's Chrome profile.

## Usage

The menu-bar icon is a moon phase showing how much of the current token's lifetime is left (🌕 fresh → 🌑 about to expire), 🚫 for no session/error, 📡 for offline/retrying. Click it for:

- **Login** — re-authenticate now in a Chrome window on the app's own profile, replacing any renewal already in progress; the window closes once you're signed in
- **Token** — test helpers: **Refresh** (expire the access token, keep the refresh token), **Federation** (expire and invalidate the refresh token, forcing a fresh sign-in), **Remove** (same as Federation, but skips the silent browser method to test the fallback)
- **Role** — the role and profile the last AWS call ran as (see **Refresh Through AWS**)
- **Settings** → **When the Session Ends** — what to do once the session can no longer be refreshed: **Wait for Login** (show a notification), **Sign In When Active** (the default: sign in again in the background with headless Chrome at your next key press or mouse move), or **Sign In Automatically** (sign in again in the background straight away)
- **Settings** → **Refresh Through AWS** — on by default; see [Token refresh](#token-refresh)
- **Start at Login** — open automatically when you log in
- **Open Log** — open the log file
- **Quit**

## Token refresh

The app keeps one session per `[sso-session]` that a profile uses, in the token file the AWS CLI uses for it (named after the session), and one per start URL of legacy profiles. The token file records the OIDC client that issued it, so the AWS CLI and SDKs can refresh it too. With **Refresh Through AWS** on, the default, an `[sso-session]` token is not refreshed by the app itself: the app calls STS `GetCallerIdentity` through the AWS SDK with the first profile that uses the session, which makes the SDK refresh the token when it has expired, exactly as the AWS CLI does. The call runs every 15 minutes, and right after the token expires; its role shows in the menu. Legacy profiles, or the option turned off, use the app's own refresh. Either way, refreshing only lasts until the IAM Identity Center session ends; after that a new sign-in is needed.

## Silent renewal

The app keeps its own Chrome profile in `~/Library/Application Support/com.darinpp.session-keeper/chrome`, separate from your everyday Chrome, so both can run at once. **Login** signs in to the identity provider in a Chrome window on that profile. When a session later needs to re-authenticate and **When the Session Ends** is set to sign in, the app runs headless Chrome on the same profile, so the identity provider's session completes the sign-in without anything becoming visible, and Chrome is closed again afterwards. An automatic attempt waits until the network is reachable. If Chrome can't be launched, the attempt fails immediately and the log says why. If the identity provider wants you to sign in again (e.g. MFA or a passkey), the attempt times out after 90 seconds; the app shows a notification, tries once more the next time the screens wake (e.g. when you open the lid), and otherwise waits for a manual **Login** click. With **Sign In When Active**, the default, it does this at the first keyboard or mouse input after the session ends, so a session isn't renewed while you're away; with **Sign In Automatically**, straight away. With **Wait for Login**, the app still renews the session with its refresh token, but when the session ends it only shows the notification and waits for **Login**.

## Security Q&A

**What does the app talk to over the network?**
AWS IAM Identity Center OIDC (`oidc.<region>.amazonaws.com`), and with **Refresh Through AWS** the AWS SDK's calls for it: the IAM Identity Center portal (`portal.sso.<region>.amazonaws.com`) for role credentials and STS for `GetCallerIdentity`. Plus a TCP dial to `1.1.1.1:53` to detect connectivity. There is no telemetry.

**How is the sign-in protected?**
It uses the `authorization_code` grant with PKCE (S256) and a random `state` that is verified on the callback. The callback listener binds to `127.0.0.1` on a random port and is shut down as soon as the flow finishes.

**Where are tokens stored?**
In `~/.aws/sso/cache/`, the same place, file names and format the AWS CLI uses, so no new secret store is introduced. Files are written atomically with mode `0600` in a `0700` directory, and permissions are restricted before any token data is written. Tokens are never logged.

**Does the app read my Chrome profile or cookies?**
No. It never touches your everyday Chrome profile. It only starts Chrome on its own profile directory (mode `0700`), and Chrome itself encrypts that profile's cookies with its Keychain key. The app never reads the cookies or the Keychain.

**What does the app's Chrome profile hold?**
Only what you sign in to in the **Login** window, normally just the identity provider session. Deleting `~/Library/Application Support/com.darinpp.session-keeper/chrome` signs the app out; the next **Login** starts a fresh profile.

**Does silent renewal get around the identity provider's policies?**
No. The same sign-in completes without interaction in a visible browser whenever the IdP session is still valid; the headless path only avoids showing a window. If the IdP requires interactive sign-in or MFA, the headless attempt times out after 90 seconds and the app waits for a manual **Login**. Refresh tokens are bounded by the session duration configured in IAM Identity Center.

**Does the app watch my keyboard or mouse?**
Only with **When the Session Ends** set to **Sign In When Active**, the default, and only the time since the last input, which macOS reports through `CGEventSourceSecondsSinceLastEventType`. The app never sees which keys or where the pointer is.

**Could a crafted `sso_region` redirect the sign-in elsewhere?**
No. The AWS SDK rejects an invalid region ("invalid input region") while registering the client, before any browser is opened.

## Running from source

- `go build -o session-keeper . && ./session-keeper` — run in place, logs to the terminal
- `./session-keeper --install` — build `Session Keeper.app` into `~/Applications`, register it to open at login, and launch it
- `./session-keeper --uninstall` — remove the login item and the installed app
- `./session-keeper --test-auth` — one-shot CLI login test, no menu bar
