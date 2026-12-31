# TwoFactorAuth (2FA) Plugin for ILIAS

A Two-Factor Authentication (2FA) `UserInterfaceHook` (`uihk`) plugin for **ILIAS 8 – 13**. It works on top of any existing primary authentication method (local password, LDAP, SAML, OIDC) and provides user self-service, second-factor verification via TOTP authenticator apps or **Biometrics / WebAuthn (Passkeys)**, trusted device management, authentication-type filtering, whitelist exemptions, e-mail security/sign-in notifications, file logging, automatic database cleanup, and administrative helpdesk tools.

If you like it, buy me a coffee: https://buymeacoffee.com/KissDani

For more information visit: https://ilias.hu/go/to/2FA

---

## Key Features

* **Biometric / WebAuthn (FIDO2 / Passkey) authentication:** built-in support via `lbuchs/webauthn` allowing users to register and sign in with mobile **Fingerprint / Face ID**, **Windows Hello**, **macOS Touch ID**, or **FIDO2 hardware security keys** instead of or alongside an authenticator app (requires HTTPS).
* **RFC 6238 TOTP support** (Google Authenticator, Microsoft Authenticator, Aegis, FreeOTP, etc.) with a built-in pure PHP implementation and replay protection (`last_timestep`).
* **Local SVG QR code generation** (`chillerlan/php-qrcode`, with automatic `TCPDF2DBarcode` fallback) — the secret key **never leaves the ILIAS server**.
* **Single-use recovery codes & `.txt` download:** 8 codes per user (generated on first TOTP or WebAuthn activation), stored using `password_hash`, with regeneration support and a client-side **Download codes (.txt)** button (`ilias-2fa-recovery-codes.txt`).
* **TOTP confirmation for sensitive 2FA actions:** disabling TOTP 2FA or regenerating recovery codes requires entering a valid current 6-digit TOTP code.
* **Optional E-mail OTP fallback** sent via ILIAS's built-in `ilMimeMail` (5-minute expiration) with **rate limiting** (60-second resend cooldown and max 5 e-mails per hour).
* **Trusted Devices ("Remember this device"):** configurable trust period (`0`–`90` days, default `30`), backed by an `HttpOnly`, `SameSite=Lax` (`Secure` on HTTPS) `selector:validator` cookie and database storage (`ui_uihk_twofa_dev`). Users can view and revoke individual browsers or all trusted devices from their 2FA settings.
* **Original target URL (`redirect_uri`) preservation:** after passing the 2FA verification screen, users are redirected back to the originally requested ILIAS URL (`ilias.php` / `goto.php`, validated against open redirects) instead of always landing on the dashboard.
* **Authentication type (`auth_mode`) filtering & enforcement:** enable or disable 2FA per authentication mode (`local`, `LDAP`, `SAML / SSO`, `OIDC`, etc.) — e.g. disable ILIAS 2FA for SSO users while keeping it active for local/LDAP accounts — and enforce 2FA by global roles and/or authentication types.
* **Whitelist exemptions (usernames & global roles):** completely exempt specific accounts (e.g. technical, API, or exam kiosk users) or global roles from 2FA (no code prompt, no mandatory setup, and no 2FA menu entry).
* **Security notification e-mails (admin-controlled):** automatic e-mail alerts to users when 2FA is enabled or disabled, a recovery code is used or regenerated, an account is temporarily locked out, or an administrator resets their 2FA.
* **Per-user sign-in e-mail notifications (user-controlled):** users can opt in from their 2FA settings to receive e-mails on **every successful sign-in** (including IP and browser info) and/or **failed 2FA attempts** (when someone passed primary authentication but entered a wrong 2FA code; once per session).
* **Security event file logging:** optional server-side single-line logging of security events (`enabled`, `disabled`, `recovery_used`, `recovery_regenerated`, `locked_out`, `admin_reset`) to a configurable log file path outside the web root.
* **Flexible enforcement policies:**
  * *Optional* (users opt in/out themselves),
  * *Mandatory for selected global roles and/or authentication types*,
  * *Mandatory for all users (within allowed authentication types)*.
* **Brute-force protection:** configurable maximum failed attempts and temporary lockout duration.
* **Encrypted secret storage:** TOTP secrets are stored in the database encrypted with `AES-256-GCM`.
* **GlobalScreen Avatar menu integration:** places a **Two-Factor Auth (2FA)** link at the very top of the user **Avatar dropdown menu** (hidden when 2FA is disabled for the user's authentication type or the user is whitelisted), linking directly via `ilCtrl`.
* **Built-in Cancel & Logout:** safely terminates the ILIAS session and session cookie without relying on legacy `logout.php` entry points.
* **Automatic & on-demand database cleanup:** immediately deletes used recovery codes and empty user rows, runs a lightweight cleanup once every 24 hours (`last_cleanup`) on new logins to remove expired tokens and orphaned records of deleted ILIAS users (including WebAuthn keys), and provides a manual cleanup button in the admin UI.
* **Administration UI (`ilTwoFactorAuthConfigGUI`) with two tabs:**
  * *Settings:* global configuration, authentication type filtering, role/auth-type enforcement rules, whitelist settings, biometric (WebAuthn), e-mail OTP & security notification toggles, file logging path, lockout thresholds, and trusted device duration.
  * *User 2FA Management:* active 2FA user count (TOTP and/or WebAuthn users, excluding deleted ILIAS accounts), **Clean up expired & orphaned data** button, searchable user table (by username, name, e-mail, or authentication type) showing resolved `Authentication Type` and `Whitelist` badges, **Unlock**, **15-minute single-use Helpdesk Bypass code** generator, and **Reset 2FA** (with confirmation prompt).

---

## Requirements

* **ILIAS:** `8.0` – `13.999`
* **PHP:** `8.1+` (with `openssl` and `mbstring` extensions)
* **Composer** (for installing the local QR code and WebAuthn dependencies and updating the ILIAS classmap)
* **HTTPS (SSL):** required by browsers for **Biometric / WebAuthn** authentication (except `localhost` during local testing)

---

## Directory Structure

Place the plugin directory according to your ILIAS version:
* **ILIAS 8 / 9:** `Customizing/global/plugins/Services/UIComponent/UserInterfaceHook/TwoFactorAuth/`
* **ILIAS 10+:** `public/Customizing/global/plugins/Services/UIComponent/UserInterfaceHook/TwoFactorAuth/`

```text
TwoFactorAuth/
├── composer.json
├── composer.lock
├── plugin.php
├── README.md
├── sql/
│   └── dbupdate.php
├── lang/
│   ├── ilias_de.lang
│   ├── ilias_en.lang
│   └── ilias_hu.lang
└── classes/
    ├── class.ilTwoFactorAuthPlugin.php
    ├── class.ilTwoFactorAuthTotpService.php
    ├── class.ilTwoFactorAuthQrService.php
    ├── class.ilTwoFactorAuthWebAuthnService.php
    ├── class.ilTwoFactorAuthDeviceService.php
    ├── class.ilTwoFactorAuthNotificationService.php
    ├── class.ilTwoFactorAuthRepository.php
    ├── class.ilTwoFactorAuthUIHookGUI.php
    ├── class.ilTwoFactorAuthLayoutModificationProvider.php
    ├── class.ilTwoFactorAuthGUI.php
    └── class.ilTwoFactorAuthConfigGUI.php
```

---

## Installation & Updating

### 1. Install plugin dependencies inside the plugin folder
Navigate into the plugin directory and install `chillerlan/php-qrcode` and `lbuchs/webauthn`:

```bash
cd public/Customizing/global/plugins/Services/UIComponent/UserInterfaceHook/TwoFactorAuth
# (For ILIAS 8/9: cd Customizing/global/plugins/Services/UIComponent/UserInterfaceHook/TwoFactorAuth)
composer install --no-dev
```

### 2. Update the ILIAS autoloader and build artifacts
From the ILIAS root directory, run:

```bash
composer du
```

### 3. Security Hardening (Web Server)
Because this plugin serves no static assets directly over HTTP, block direct browser access to the plugin directory:

**Nginx:** place inside the `server { ... }` block (before the PHP `location`):
```nginx
location ~* ^/Customizing/global/plugins/Services/UIComponent/UserInterfaceHook/TwoFactorAuth/ {
    return 404;
}
```
*(Prepend your subfolder path if ILIAS is not served from `/`, e.g. `^/ilias/Customizing/...`.)*

**Apache:** create `TwoFactorAuth/.htaccess` (requires `AllowOverride All` or `Limit`):
```apache
<IfModule mod_authz_core.c>
    Require all denied
</IfModule>
<IfModule !mod_authz_core.c>
    Order allow,deny
    Deny from all
</IfModule>
```

### 4. Activate or Update in the ILIAS Web Administration
1. Log in as administrator and navigate to **Administration → Extending ILIAS → Plugins**.
2. In the **TwoFactorAuth** row, execute in order:
   * **Install / Update** — creates/updates the database tables (`<#1>`–`<#3>`),
   * **Configure**,
   * **Activate**,
   * **Refresh Languages** (after language file changes).

---

## Configuration

### Plugin Settings (*Settings* tab)
* **Enable 2FA globally:** master switch (while disabled, users do not see the 2FA Avatar menu item and are not prompted for 2FA).
* **Enable 2FA by authentication type (`auth_mode`):**
  * *Enabled for all authentication types:* 2FA is available for every authentication method.
  * *Enabled only for selected authentication types:* restrict 2FA to specific auth types (e.g. `local`, `ldap_1`). Any unselected authentication type (e.g. `saml_1`, `oidc`) will completely bypass 2FA and hide the 2FA menu entry.
* **Enforcement within allowed authentication types:**
  * *Optional:* users can enable/disable 2FA from their Avatar menu.
  * *Mandatory for selected roles and/or authentication types:* users matching any selected global role or any selected authentication type are required to set up 2FA upon login (unless whitelisted).
  * *Mandatory (for all users within allowed authentication types):* enforced for every authenticated (non-anonymous) user whose authentication type is enabled (unless whitelisted).
* **Whitelist (exempted usernames & global roles):** users matching any listed login name or selected global role are completely exempt from 2FA (no code prompt even if previously configured, and no 2FA Avatar menu item).
* **Issuer name:** label displayed above the account name in authenticator apps and as the WebAuthn Relying Party name.
* **Allow biometric authentication (Fingerprint / Face ID / Passkey):** enables or disables WebAuthn / FIDO2 device registration and sign-in (requires HTTPS).
* **Allow E-mail OTP as fallback:** allows users to request a 6-digit one-time code via e-mail on the 2FA verification screen (subject to 60s cooldown and 5/hour limit).
  * **Prerequisite for all e-mail features:** external mail sending (`mail_allow_external`) must be enabled under **Administration → Communication → Mail**, along with a valid System Sender e-mail and working SMTP/Sendmail configuration.
* **Send security notification e-mails:** sends automatic e-mails to users when 2FA is enabled/disabled, a recovery code is used or regenerated, an account is locked out, or an admin resets their 2FA.
* **Log security events to file / Full path to log file:** when enabled, writes single-line security event records to the specified path. Use an absolute path **outside** the web root (e.g. `/var/log/ilias/twofa.log`) writable by the web server/PHP process, and manage rotation via OS `logrotate`. The path and write permissions are validated on save.
* **Max failed attempts & lockout duration:** number of invalid attempts before temporary lockout and lockout duration in seconds.
* **Remember trusted device (days):** number of days a browser can be remembered (`0` disables trusted devices, max `90`).

> **Tip:** Before enforcing 2FA globally, test the setup in *Optional* mode or for a dedicated test role first to avoid locking out your administrator account.

### User 2FA Management (*User 2FA Management* tab)
Displays the number of existing ILIAS users with active 2FA (TOTP and/or WebAuthn, excluding deleted ILIAS accounts), a manual **Clean up expired & orphaned data** button, and a searchable table (by username, name, e-mail, or authentication type) showing each user's resolved `Authentication Type`, `Whitelist` badge (if applicable), lockout status, and per-user helpdesk actions:
* **Unlock:** clears brute-force lockout and failed attempt counters without deleting the user's TOTP secret or WebAuthn keys (and removes the row if no preferences/secrets remain).
* **Bypass code (15m):** generates a single-use `BYP-XXXX-XXXX` code valid for 15 minutes (e.g., if a user temporarily forgot their phone).
* **Reset 2FA:** deletes the user's TOTP secret, **biometric/WebAuthn keys**, recovery codes, trusted devices, and lockout status (asks for confirmation before deleting, logs the `admin_reset` event, and notifies the user if security e-mails are enabled).

---

## Database Cleanup & Maintenance

The plugin keeps its tables free of stale records through three layers:

1. **Immediate cleanup:**
   * Consumed recovery codes are deleted immediately upon use (`ui_uihk_twofa_rec`).
   * Empty `ui_uihk_twofa_usr` rows (no TOTP, no active notifications, no active lockout/OTP/bypass) are pruned automatically when disabling notifications or unlocking a user.
2. **Automatic daily cleanup (`24h` interval):**
   * Triggered at most once every `86400` seconds (tracked via `last_cleanup` in `settings`) when an unverified or non-2FA authenticated user loads a page. Already-verified browsing sessions incur zero overhead, and idle periods (such as weekends) do not trigger unnecessary queries until the next login.
   * Purges expired trusted devices (`ui_uihk_twofa_dev`), used recovery codes (`ui_uihk_twofa_rec`), orphaned records of deleted ILIAS users (`NOT EXISTS` in `usr_data`) across all plugin tables (including `ui_uihk_twofa_webauthn`), expired e-mail OTP / rate-limit / bypass / lockout fields, and empty ghost rows in `ui_uihk_twofa_usr`.
3. **Manual cleanup:**
   * Administrators can click **Clean up expired & orphaned data** on the *User 2FA Management* tab anytime to run the cleanup immediately and view a summary of removed/cleared entries.

---

## User Workflow

* **Settings / Management:** Top-right **Avatar menu → Two-Factor Auth (2FA)**.
* **Bookmarkable direct link (`goto.php`):**
  ```text
  https://<ilias-domain>/goto.php?target=uihk_twofa_settings
  ```
* **Initial setup:** Users can activate 2FA either by registering their **Fingerprint / Face ID / Passkey** directly (no app needed) or by scanning the **QR code** with an authenticator app (or both). Upon first activation, 8 single-use recovery codes are generated.
* **At login:** after primary authentication succeeds, users with 2FA enabled (or enforced) for their authentication type—unless whitelisted or holding a valid trusted-device cookie—are redirected to the 2FA verification page, where they can authenticate via:
  * **Biometrics / WebAuthn** (*Sign in with Fingerprint / Face ID* button, if a key is registered),
  * a 6-digit TOTP code from their authenticator app (if configured),
  * a 6-digit e-mail OTP code (if enabled),
  * a single-use recovery code (`XXXXX-XXXXX`),
  * or a single-use administrator bypass code (`BYP-XXXX-XXXX`).
  If enabled, they may also check **Remember this device for X days**. Clicking **Cancel and logout** clears the session and session cookie and returns to the login screen. Upon successful verification, users are redirected back to their originally requested ILIAS page.
* **Managing 2FA, Biometrics, Trusted Devices & Sign-In Notifications:** inside their 2FA settings, users:
  * can add multiple named biometric devices (e.g. phone + laptop) or delete individual devices,
  * can download newly generated or regenerated recovery codes as `ilias-2fa-recovery-codes.txt`,
  * must confirm with a current 6-digit TOTP code before disabling TOTP 2FA or regenerating recovery codes,
  * can view or revoke any remembered browsers,
  * and can enable/disable **Sign-In E-mail Notifications** (for every successful sign-in and/or failed 2FA attempts; note that wrong passwords entered on the ILIAS login page are not visible to `UserInterfaceHook` plugins and therefore cannot trigger notifications).

---

## Language Files (ILIAS 8–13)

* Included languages: **German (`lang/ilias_de.lang`)**, **English (`lang/ilias_en.lang`)**, and **Hungarian (`lang/ilias_hu.lang`)**.
* Plugins continue to use standard `lang/ilias_<lang>.lang` files (not `.po`/`.pot` files).
* Format rules for plugin `.lang` files:
  * Must start with the `// <!-- language file start -->` header line.
  * Each entry must use the **2-column** format (`key#:#value`) — do **not** include the plugin/module prefix (`ui_uihk_twofa#:#`) at the beginning of lines.
* Missing keys in the active language automatically fall back to English via `ilLanguageFactory::_getLanguage('en')` (and `lang/ilias_en.lang` if `'en'` is not installed in ILIAS), or finally to `ui_uihk_twofa_<key>`.
* To update languages, modify the `.lang` files and click **Administration → Extending ILIAS → Plugins → TwoFactorAuth → Refresh Languages**.

---

## Database Tables

| Table | Purpose |
|---|---|
| `ui_uihk_twofa_usr` | User TOTP status, encrypted TOTP secret, `last_timestep`, e-mail OTP hash/expiry & rate-limit counters, bypass code hash/expiry, failed attempts, lockout timestamp, and per-user `notify_login_success` / `notify_login_failed` flags |
| `ui_uihk_twofa_webauthn` / `_seq` | Registered WebAuthn / FIDO2 biometric credentials (`credential_id`, `credential_hash`, `public_key`, `sign_count`, `device_label`, `created_at`, `last_used_at`) and ID sequence table |
| `ui_uihk_twofa_rec` / `_seq` | Hashed single-use recovery codes per user and ID sequence table |
| `ui_uihk_twofa_dev` / `_seq` | Trusted browser/device tokens (`selector`, `token_hash`, `user_agent`, `ip_address`, `expires_at`) and ID sequence table |
| `settings` (`module = 'twofa'`) | Global plugin configuration, `last_cleanup` timestamp, and internal encryption key (`enc_key`) |

---

## Security Notes

* As a `UserInterfaceHook`, the plugin protects browser-based HTML sessions (`ilContext::hasHTML()`). If **WebDAV**, **SOAP**, or **REST** APIs are enabled on your instance, restrict or secure those endpoints separately as they do not pass through HTML UI sessions.
* Biometric data (fingerprints, Face ID) **never leaves the user's device**. The server only stores public keys (`public_key`) and signature counters (`sign_count`) to detect cloned authenticators. Browsers strictly require HTTPS for WebAuthn, and the Relying Party ID (`rpId`) is automatically bound to the ILIAS host (`ILIAS_HTTP_PATH`).
* `ui_uihk_twofa_usr.totp_secret` is encrypted with `AES-256-GCM` using `enc_key` stored in `settings` (`module = 'twofa'`). Make sure both tables are included in your backup strategy.
* Trusted device cookies use `HttpOnly`, `SameSite=Lax`, and `Secure` (on HTTPS) flags, storing only a hashed validator (`SHA-256`) server-side.
* Saved post-login redirect targets are strictly sanitized to local `ilias.php` / `goto.php` paths to prevent open-redirect vulnerabilities.

---

## Uninstallation

### Web Administration (Recommended)
1. Go to **Administration → Extending ILIAS → Plugins → TwoFactorAuth** and click **Deactivate**, then **Uninstall** (removes custom tables, sequences, and settings).
2. Delete the plugin directory from disk, then run:
   ```bash
   composer du
   ```

### Emergency Removal via CLI / SSH
1. Clean up the database:
   ```sql
   DELETE FROM il_plugin WHERE plugin_id = 'twofa';
   DELETE FROM settings WHERE module = 'twofa';
   DELETE FROM lng_modules WHERE module = 'ui_uihk_twofa';
   DELETE FROM lng_data WHERE module = 'ui_uihk_twofa';
   DROP TABLE IF EXISTS ui_uihk_twofa_webauthn;
   DROP TABLE IF EXISTS ui_uihk_twofa_webauthn_seq;
   DROP TABLE IF EXISTS ui_uihk_twofa_dev;
   DROP TABLE IF EXISTS ui_uihk_twofa_dev_seq;
   DROP TABLE IF EXISTS ui_uihk_twofa_rec;
   DROP TABLE IF EXISTS ui_uihk_twofa_rec_seq;
   DROP TABLE IF EXISTS ui_uihk_twofa_usr;
   ```
2. Remove the plugin directory and rebuild the system:
   ```bash
   rm -rf public/Customizing/global/plugins/Services/UIComponent/UserInterfaceHook/TwoFactorAuth
   composer du
   ```
