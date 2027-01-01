<?php

declare(strict_types=1);

class ilTwoFactorAuthRepository
{
    public const MODE_OPTIONAL = 'optional';
    public const MODE_ROLES = 'roles';
    public const MODE_ROLES_OR_AUTH_TYPES = 'roles_or_auth_types';
    public const MODE_ALL = 'all';

    public const AUTH_FILTER_ALL = 'all';
    public const AUTH_FILTER_SELECTED = 'selected';

    private ilDBInterface $db;
    private ilSetting $settings;
    private ilRbacReview $rbacReview;
    private ilTwoFactorAuthTotpService $totp;

    public function __construct(
        ilDBInterface $db,
        ilRbacReview $rbacReview,
        ilTwoFactorAuthTotpService $totp
    ) {
        $this->db = $db;
        $this->rbacReview = $rbacReview;
        $this->totp = $totp;
        $this->settings = new ilSetting(ilTwoFactorAuthPlugin::PLUGIN_ID);
    }

    public static function fromContainer(\ILIAS\DI\Container $dic): self
    {
        return new self(
            $dic->database(),
            $dic->rbac()->review(),
            new ilTwoFactorAuthTotpService()
        );
    }

    public function isGloballyEnabled(): bool
    {
        return (bool) $this->settings->get('enabled', '0');
    }

    public function getEnforcementMode(): string
    {
        $mode = (string) $this->settings->get('enforcement_mode', self::MODE_OPTIONAL);
        return $mode === self::MODE_ROLES ? self::MODE_ROLES_OR_AUTH_TYPES : $mode;
    }

    /**
     * @return int[]
     */
    public function getEnforcedRoleIds(): array
    {
        $raw = (string) $this->settings->get('enforced_roles', '');
        return $raw === '' ? [] : array_values(array_filter(array_map('intval', explode(',', $raw))));
    }

    /**
     * @return string[]
     */
    public function getEnforcedAuthTypes(): array
    {
        return $this->parseCsvStrings((string) $this->settings->get('enforced_auth_types', ''));
    }

    public function getAuthTypeFilterMode(): string
    {
        return (string) $this->settings->get('auth_type_filter_mode', self::AUTH_FILTER_ALL);
    }

    /**
     * @return string[]
     */
    public function getAllowedAuthTypes(): array
    {
        return $this->parseCsvStrings((string) $this->settings->get('allowed_auth_types', ''));
    }

    /**
     * @return string[]
     */
    public function getWhitelistedLogins(): array
    {
        return $this->parseCsvStrings((string) $this->settings->get('whitelist_logins', ''));
    }

    /**
     * @return int[]
     */
    public function getWhitelistedRoleIds(): array
    {
        $raw = (string) $this->settings->get('whitelist_roles', '');
        return $raw === '' ? [] : array_values(array_filter(array_map('intval', explode(',', $raw))));
    }

    public function getIssuer(): string
    {
        return (string) $this->settings->get('issuer', 'ILIAS LMS');
    }

    public function isWebAuthnAllowed(): bool
    {
        return (bool) $this->settings->get('allow_webauthn', '1');
    }

    public function isWebAuthnUserVerificationRequired(): bool
    {
        return (bool) $this->settings->get('webauthn_require_uv', '1');
    }

    public function isEmailOtpAllowed(): bool
    {
        return (bool) $this->settings->get('allow_email_otp', '0');
    }

    /**
     * @return int[]
     */
    public function getEmailOtpExcludedRoleIds(): array
    {
        $raw = (string) $this->settings->get('email_otp_excluded_roles', '');
        return $raw === '' ? [] : array_values(array_filter(array_map('intval', explode(',', $raw))));
    }

    public function isEmailOtpAllowedForUser(int $userId): bool
    {
        if (!$this->isEmailOtpAllowed()) {
            return false;
        }
        $excludedRoles = $this->getEmailOtpExcludedRoleIds();
        if ($excludedRoles !== [] && count(array_intersect($excludedRoles, $this->rbacReview->assignedGlobalRoles($userId))) > 0) {
            return false;
        }
        return true;
    }

    public function getMaxAttempts(): int
    {
        return max(3, (int) $this->settings->get('max_attempts', '5'));
    }

    public function getLockoutSeconds(): int
    {
        return max(60, (int) $this->settings->get('lockout_seconds', '300'));
    }

    public function getTrustedDeviceDays(): int
    {
        return max(0, min(90, (int) $this->settings->get('trusted_device_days', '30')));
    }

    public function isSecurityEmailsEnabled(): bool
    {
        return (bool) $this->settings->get('send_security_emails', '1');
    }

    public function isFileLoggingEnabled(): bool
    {
        return (bool) $this->settings->get('enable_file_logging', '0');
    }

    public function getLogFilePath(): string
    {
        return trim((string) $this->settings->get('log_file_path', ''));
    }

    public function saveConfig(
        bool $enabled,
        string $mode,
        array $roleIds,
        array $enforcedAuthTypes,
        string $authTypeFilterMode,
        array $allowedAuthTypes,
        array $whitelistedLogins,
        array $whitelistedRoleIds,
        string $issuer,
        bool $allowWebAuthn,
        bool $webauthnRequireUv,
        bool $allowEmailOtp,
        array $emailOtpExcludedRoleIds,
        bool $sendSecurityEmails,
        bool $enableFileLogging,
        string $logFilePath,
        int $maxAttempts,
        int $lockoutSeconds,
        int $trustedDeviceDays
    ): void {
        $this->settings->set('enabled', $enabled ? '1' : '0');
        $this->settings->set('enforcement_mode', $mode);
        $this->settings->set('enforced_roles', implode(',', array_map('intval', $roleIds)));
        $this->settings->set('enforced_auth_types', implode(',', $this->normalizeAuthModeList($enforcedAuthTypes)));
        $this->settings->set(
            'auth_type_filter_mode',
            $authTypeFilterMode === self::AUTH_FILTER_SELECTED ? self::AUTH_FILTER_SELECTED : self::AUTH_FILTER_ALL
        );
        $this->settings->set('allowed_auth_types', implode(',', $this->normalizeAuthModeList($allowedAuthTypes)));
        $this->settings->set('whitelist_logins', implode(',', $this->normalizeAuthModeList($whitelistedLogins)));
        $this->settings->set('whitelist_roles', implode(',', array_map('intval', $whitelistedRoleIds)));
        $this->settings->set('issuer', trim($issuer) !== '' ? trim($issuer) : 'ILIAS LMS');
        $this->settings->set('allow_webauthn', $allowWebAuthn ? '1' : '0');
        $this->settings->set('webauthn_require_uv', $webauthnRequireUv ? '1' : '0');
        $this->settings->set('allow_email_otp', $allowEmailOtp ? '1' : '0');
        $this->settings->set('email_otp_excluded_roles', implode(',', array_map('intval', $emailOtpExcludedRoleIds)));
        $this->settings->set('send_security_emails', $sendSecurityEmails ? '1' : '0');
        $this->settings->set('enable_file_logging', $enableFileLogging ? '1' : '0');
        $this->settings->set('log_file_path', trim($logFilePath));
        $this->settings->set('max_attempts', (string) max(3, $maxAttempts));
        $this->settings->set('lockout_seconds', (string) max(60, $lockoutSeconds));
        $this->settings->set('trusted_device_days', (string) max(0, min(90, $trustedDeviceDays)));
    }

    /**
     * @return array<string, string>
     */
    public function getAvailableAuthModes(string $localLabel = 'local (ILIAS)'): array
    {
        $modes = [];

        if (class_exists(ilAuthUtils::class)) {
            foreach (ilAuthUtils::_getActiveAuthModes() as $modeId) {
                $name = strtolower(trim((string) ilAuthUtils::_getAuthModeName((string) $modeId)));
                if ($name !== '' && $name !== 'default') {
                    $modes[$name] = $this->formatAuthModeLabel($name, $localLabel);
                }
            }
        }

        if (!isset($modes['local'])) {
            $modes = ['local' => $this->formatAuthModeLabel('local', $localLabel)] + $modes;
        }

        $res = $this->db->query(
            "SELECT DISTINCT auth_mode FROM usr_data WHERE auth_mode IS NOT NULL AND auth_mode <> '' AND auth_mode <> 'default'"
        );
        while ($row = $this->db->fetchAssoc($res)) {
            $name = strtolower(trim((string) $row['auth_mode']));
            if ($name !== '' && !isset($modes[$name])) {
                $modes[$name] = $this->formatAuthModeLabel($name, $localLabel);
            }
        }

        return $modes;
    }

    public function getUserAuthMode(int $userId, ?ilObjUser $user = null): string
    {
        $raw = $user !== null ? (string) $user->getAuthMode() : '';
        if ($raw === '') {
            $res = $this->db->queryF('SELECT auth_mode FROM usr_data WHERE usr_id = %s', ['integer'], [$userId]);
            $row = $this->db->fetchAssoc($res);
            $raw = (string) ($row['auth_mode'] ?? '');
        }
        return $this->resolveAuthMode($raw);
    }

    public function resolveAuthMode(string $rawAuthMode): string
    {
        $authMode = strtolower(trim($rawAuthMode));
        if ($authMode === '' || $authMode === 'default') {
            $defaultModeId = (string) (new ilSetting('common'))->get('auth_mode', '1');
            if (class_exists(ilAuthUtils::class)) {
                $resolved = strtolower(trim((string) ilAuthUtils::_getAuthModeName($defaultModeId)));
                if ($resolved !== '' && $resolved !== 'default') {
                    return $resolved;
                }
            }
            return 'local';
        }
        return $authMode;
    }

    public function isTwoFactorAllowedForUser(int $userId, ?ilObjUser $user = null): bool
    {
        if (!$this->isGloballyEnabled()) {
            return false;
        }
        if ($this->isWhitelistedUser($userId, $user)) {
            return false;
        }
        if ($this->getAuthTypeFilterMode() !== self::AUTH_FILTER_SELECTED) {
            return true;
        }
        $allowed = $this->getAllowedAuthTypes();
        return $allowed !== [] && in_array($this->getUserAuthMode($userId, $user), $allowed, true);
    }

    public function isWhitelistedUser(int $userId, ?ilObjUser $user = null, ?string $knownLogin = null): bool
    {
        $whitelistedLogins = $this->getWhitelistedLogins();
        if ($whitelistedLogins !== []) {
            $login = $knownLogin ?? ($user !== null ? (string) $user->getLogin() : (string) ilObjUser::_lookupLogin($userId));
            if (in_array(strtolower(trim($login)), $whitelistedLogins, true)) {
                return true;
            }
        }

        $whitelistedRoles = $this->getWhitelistedRoleIds();
        if ($whitelistedRoles !== []) {
            if (count(array_intersect($whitelistedRoles, $this->rbacReview->assignedGlobalRoles($userId))) > 0) {
                return true;
            }
        }

        return false;
    }

    public function isMandatoryForUser(int $userId, ?ilObjUser $user = null): bool
    {
        if (!$this->isTwoFactorAllowedForUser($userId, $user)) {
            return false;
        }

        $mode = $this->getEnforcementMode();
        if ($mode === self::MODE_ALL) {
            return true;
        }

        if ($mode === self::MODE_ROLES_OR_AUTH_TYPES) {
            $enforcedRoles = $this->getEnforcedRoleIds();
            if ($enforcedRoles !== [] && count(array_intersect($enforcedRoles, $this->rbacReview->assignedGlobalRoles($userId))) > 0) {
                return true;
            }
            $enforcedAuthTypes = $this->getEnforcedAuthTypes();
            if ($enforcedAuthTypes !== [] && in_array($this->getUserAuthMode($userId, $user), $enforcedAuthTypes, true)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function getUserRecord(int $userId): ?array
    {
        $res = $this->db->queryF('SELECT * FROM ui_uihk_twofa_usr WHERE usr_id = %s', ['integer'], [$userId]);
        $row = $this->db->fetchAssoc($res);
        return is_array($row) ? $row : null;
    }

    public function isTwoFactorEnabledForUser(int $userId): bool
    {
        $rec = $this->getUserRecord($userId);
        return $rec !== null && (int) $rec['enabled'] === 1 && !empty($rec['totp_secret']);
    }

    public function hasAnyTwoFactorForUser(int $userId): bool
    {
        if ($this->isTwoFactorEnabledForUser($userId)) {
            return true;
        }
        if ($this->isWebAuthnAllowed()) {
            $res = $this->db->queryF(
                'SELECT COUNT(*) AS cnt FROM ui_uihk_twofa_webauthn WHERE usr_id = %s',
                ['integer'],
                [$userId]
            );
            $row = $this->db->fetchAssoc($res);
            return ((int) ($row['cnt'] ?? 0)) > 0;
        }
        return false;
    }

    public function getDecryptedSecret(int $userId): ?string
    {
        $rec = $this->getUserRecord($userId);
        if ($rec === null || empty($rec['totp_secret'])) {
            return null;
        }
        return $this->totp->decryptSecret((string) $rec['totp_secret'], $this->getOrCreateEncryptionKey());
    }

    public function enableUserTotp(int $userId, string $plainSecret, int $initialTimestep = 0): void
    {
        $this->upsertUserFields($userId, [
            'enabled' => ['integer', 1],
            'totp_secret' => ['text', $this->totp->encryptSecret($plainSecret, $this->getOrCreateEncryptionKey())],
            'last_timestep' => ['integer', $initialTimestep],
            'failed_attempts' => ['integer', 0],
            'locked_until' => ['integer', 0],
        ]);
    }

    /**
     * @return array{notify_login_success: bool, notify_login_failed: bool}
     */
    public function getUserNotificationPrefs(int $userId): array
    {
        $rec = $this->getUserRecord($userId);
        return [
            'notify_login_success' => $rec !== null && (int) ($rec['notify_login_success'] ?? 0) === 1,
            'notify_login_failed' => $rec !== null && (int) ($rec['notify_login_failed'] ?? 0) === 1,
        ];
    }

    public function saveUserNotificationPrefs(int $userId, bool $onSuccess, bool $onFailure): void
    {
        $this->upsertUserFields($userId, [
            'notify_login_success' => ['integer', $onSuccess ? 1 : 0],
            'notify_login_failed' => ['integer', $onFailure ? 1 : 0],
        ]);
        $this->pruneUserRowIfEmpty($userId);
    }

    public function disableUserTotp(int $userId): void
    {
        $this->db->manipulateF('DELETE FROM ui_uihk_twofa_rec WHERE usr_id = %s', ['integer'], [$userId]);
        $this->db->manipulateF('DELETE FROM ui_uihk_twofa_dev WHERE usr_id = %s', ['integer'], [$userId]);

        $prefs = $this->getUserNotificationPrefs($userId);
        if ($prefs['notify_login_success'] || $prefs['notify_login_failed']) {
            $this->upsertUserFields($userId, [
                'enabled' => ['integer', 0],
                'totp_secret' => ['text', null],
                'last_timestep' => ['integer', 0],
                'email_otp_hash' => ['text', null],
                'email_otp_expires' => ['integer', 0],
                'bypass_hash' => ['text', null],
                'bypass_expires' => ['integer', 0],
                'failed_attempts' => ['integer', 0],
                'locked_until' => ['integer', 0],
            ]);
            return;
        }

        $this->db->manipulateF('DELETE FROM ui_uihk_twofa_usr WHERE usr_id = %s', ['integer'], [$userId]);
    }

    public function disableAllTwoFactorForUser(int $userId): void
    {
        $this->db->manipulateF('DELETE FROM ui_uihk_twofa_webauthn WHERE usr_id = %s', ['integer'], [$userId]);
        $this->db->manipulateF('DELETE FROM ui_uihk_twofa_rec WHERE usr_id = %s', ['integer'], [$userId]);
        $this->db->manipulateF('DELETE FROM ui_uihk_twofa_dev WHERE usr_id = %s', ['integer'], [$userId]);
        $this->db->manipulateF('DELETE FROM ui_uihk_twofa_usr WHERE usr_id = %s', ['integer'], [$userId]);
    }

    public function updateLastTimestepAndResetFailures(int $userId, int $timestep): void
    {
        $this->upsertUserFields($userId, [
            'last_timestep' => ['integer', $timestep],
            'failed_attempts' => ['integer', 0],
            'locked_until' => ['integer', 0],
        ]);
    }

    public function recordFailedAttempt(int $userId): bool
    {
        $rec = $this->getUserRecord($userId);
        $now = time();
        $maxAttempts = $this->getMaxAttempts();
        $attempts = ((int) ($rec['failed_attempts'] ?? 0)) + 1;
        $lockedUntil = (int) ($rec['locked_until'] ?? 0);
        $justLockedOut = false;

        if ($attempts >= $maxAttempts) {
            $exponent = min(4, $attempts - $maxAttempts);
            $lockedUntil = $now + ($this->getLockoutSeconds() * (2 ** $exponent));
            $justLockedOut = true;
        }

        $this->upsertUserFields($userId, [
            'failed_attempts' => ['integer', $attempts],
            'locked_until' => ['integer', $lockedUntil],
        ]);

        return $justLockedOut;
    }

    public function isLockedOut(int $userId): int
    {
        $rec = $this->getUserRecord($userId);
        $remaining = $rec !== null ? ((int) $rec['locked_until']) - time() : 0;
        return max(0, $remaining);
    }

    public function unlockUser(int $userId): void
    {
        $this->upsertUserFields($userId, [
            'failed_attempts' => ['integer', 0],
            'locked_until' => ['integer', 0],
        ]);
        $this->pruneUserRowIfEmpty($userId);
    }

    /**
     * @param string[] $plainCodes
     */
    public function replaceRecoveryCodes(int $userId, array $plainCodes): void
    {
        $this->db->manipulateF('DELETE FROM ui_uihk_twofa_rec WHERE usr_id = %s', ['integer'], [$userId]);
        foreach ($plainCodes as $code) {
            $this->db->insert('ui_uihk_twofa_rec', [
                'id' => ['integer', $this->db->nextId('ui_uihk_twofa_rec')],
                'usr_id' => ['integer', $userId],
                'code_hash' => ['text', password_hash(strtoupper(trim($code)), PASSWORD_DEFAULT)],
                'used_at' => ['integer', 0],
            ]);
        }
    }

    public function consumeRecoveryCode(int $userId, string $code): bool
    {
        $normalized = strtoupper(trim($code));
        $res = $this->db->queryF(
            'SELECT id, code_hash FROM ui_uihk_twofa_rec WHERE usr_id = %s AND used_at = 0',
            ['integer'],
            [$userId]
        );
        while ($row = $this->db->fetchAssoc($res)) {
            if (password_verify($normalized, (string) $row['code_hash'])) {
                $this->db->manipulateF(
                    'DELETE FROM ui_uihk_twofa_rec WHERE id = %s',
                    ['integer'],
                    [(int) $row['id']]
                );
                $this->unlockUser($userId);
                return true;
            }
        }
        return false;
    }

    public function countUnusedRecoveryCodes(int $userId): int
    {
        $res = $this->db->queryF(
            'SELECT COUNT(*) AS cnt FROM ui_uihk_twofa_rec WHERE usr_id = %s AND used_at = 0',
            ['integer'],
            [$userId]
        );
        $row = $this->db->fetchAssoc($res);
        return (int) ($row['cnt'] ?? 0);
    }

    /**
     * @return array{allowed: bool, wait_seconds: int, reason: string}
     */
    public function canSendEmailOtp(int $userId, int $cooldownSeconds = 60, int $maxPerHour = 5): array
    {
        $rec = $this->getUserRecord($userId);
        if ($rec === null) {
            return ['allowed' => true, 'wait_seconds' => 0, 'reason' => ''];
        }

        $now = time();
        $lastSent = (int) ($rec['email_otp_last_sent'] ?? 0);
        if ($lastSent > 0 && ($now - $lastSent) < $cooldownSeconds) {
            return ['allowed' => false, 'wait_seconds' => $cooldownSeconds - ($now - $lastSent), 'reason' => 'cooldown'];
        }

        $windowStart = (int) ($rec['email_otp_window_start'] ?? 0);
        $sentCount = (int) ($rec['email_otp_sent_count'] ?? 0);
        if ($windowStart > 0 && ($now - $windowStart) < 3600 && $sentCount >= $maxPerHour) {
            return ['allowed' => false, 'wait_seconds' => 3600 - ($now - $windowStart), 'reason' => 'hourly_limit'];
        }

        return ['allowed' => true, 'wait_seconds' => 0, 'reason' => ''];
    }

    public function storeEmailOtp(int $userId, string $otp, int $ttlSeconds = 300): void
    {
        $rec = $this->getUserRecord($userId);
        $now = time();
        $windowStart = (int) ($rec['email_otp_window_start'] ?? 0);
        $sentCount = (int) ($rec['email_otp_sent_count'] ?? 0);

        if ($windowStart === 0 || ($now - $windowStart) >= 3600) {
            $windowStart = $now;
            $sentCount = 1;
        } else {
            $sentCount++;
        }

        $this->upsertUserFields($userId, [
            'email_otp_hash' => ['text', password_hash($otp, PASSWORD_DEFAULT)],
            'email_otp_expires' => ['integer', $now + $ttlSeconds],
            'email_otp_last_sent' => ['integer', $now],
            'email_otp_window_start' => ['integer', $windowStart],
            'email_otp_sent_count' => ['integer', $sentCount],
        ]);
    }

    public function verifyEmailOtp(int $userId, string $otp): bool
    {
        $rec = $this->getUserRecord($userId);
        if ($rec === null || empty($rec['email_otp_hash']) || (int) $rec['email_otp_expires'] < time()) {
            return false;
        }
        if (!password_verify(trim($otp), (string) $rec['email_otp_hash'])) {
            return false;
        }
        $this->upsertUserFields($userId, [
            'email_otp_hash' => ['text', null],
            'email_otp_expires' => ['integer', 0],
            'failed_attempts' => ['integer', 0],
            'locked_until' => ['integer', 0],
        ]);
        return true;
    }

    public function generateBypassCode(int $userId, int $ttlSeconds = 900): string
    {
        $raw = strtoupper(bin2hex(random_bytes(4)));
        $code = 'BYP-' . substr($raw, 0, 4) . '-' . substr($raw, 4, 4);

        $this->upsertUserFields($userId, [
            'bypass_hash' => ['text', password_hash($code, PASSWORD_DEFAULT)],
            'bypass_expires' => ['integer', time() + $ttlSeconds],
            'failed_attempts' => ['integer', 0],
            'locked_until' => ['integer', 0],
        ]);

        return $code;
    }

    public function consumeBypassCode(int $userId, string $code): bool
    {
        $rec = $this->getUserRecord($userId);
        if ($rec === null || empty($rec['bypass_hash']) || (int) ($rec['bypass_expires'] ?? 0) < time()) {
            return false;
        }
        if (!password_verify(strtoupper(trim($code)), (string) $rec['bypass_hash'])) {
            return false;
        }
        $this->upsertUserFields($userId, [
            'bypass_hash' => ['text', null],
            'bypass_expires' => ['integer', 0],
            'failed_attempts' => ['integer', 0],
            'locked_until' => ['integer', 0],
        ]);
        return true;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function searchUsersForAdmin(string $search = '', int $limit = 100): array
    {
        $search = trim($search);
        $this->db->setLimit($limit, 0);

        if ($search === '') {
            $res = $this->db->query(
                'SELECT u.usr_id, u.login, u.firstname, u.lastname, u.email, u.auth_mode, '
                . 'COALESCE((SELECT COUNT(*) FROM ui_uihk_twofa_webauthn w WHERE w.usr_id = u.usr_id), 0) AS webauthn_cnt, '
                . 'COALESCE(t.enabled, 0) AS enabled, '
                . 'COALESCE(t.failed_attempts, 0) AS failed_attempts, '
                . 'COALESCE(t.locked_until, 0) AS locked_until, '
                . 'COALESCE(t.updated_at, 0) AS updated_at '
                . 'FROM usr_data u '
                . 'LEFT JOIN ui_uihk_twofa_usr t ON t.usr_id = u.usr_id '
                . 'WHERE t.usr_id IS NOT NULL OR EXISTS ('
                . 'SELECT 1 FROM ui_uihk_twofa_webauthn w2 WHERE w2.usr_id = u.usr_id'
                . ') '
                . 'ORDER BY locked_until DESC, enabled DESC, webauthn_cnt DESC, updated_at DESC'
            );
        } else {
            $pattern = '%' . $search . '%';
            $cond = '('
                . $this->db->like('u.login', 'text', $pattern) . ' OR '
                . $this->db->like('u.firstname', 'text', $pattern) . ' OR '
                . $this->db->like('u.lastname', 'text', $pattern) . ' OR '
                . $this->db->like('u.email', 'text', $pattern) . ' OR '
                . $this->db->like('u.auth_mode', 'text', $pattern)
                . ')';

            $res = $this->db->queryF(
                'SELECT u.usr_id, u.login, u.firstname, u.lastname, u.email, u.auth_mode, '
                . 'COALESCE((SELECT COUNT(*) FROM ui_uihk_twofa_webauthn w WHERE w.usr_id = u.usr_id), 0) AS webauthn_cnt, '
                . 'COALESCE(t.enabled, 0) AS enabled, '
                . 'COALESCE(t.failed_attempts, 0) AS failed_attempts, '
                . 'COALESCE(t.locked_until, 0) AS locked_until, '
                . 'COALESCE(t.updated_at, 0) AS updated_at '
                . 'FROM usr_data u '
                . 'LEFT JOIN ui_uihk_twofa_usr t ON t.usr_id = u.usr_id '
                . 'WHERE u.usr_id <> %s AND ' . $cond . ' '
                . 'ORDER BY u.login ASC',
                ['integer'],
                [ANONYMOUS_USER_ID]
            );
        }

        $rows = [];
        while ($row = $this->db->fetchAssoc($res)) {
            $rows[] = $row;
        }
        return $rows;
    }

    public function cleanupIfDue(int $intervalSeconds = 86400): void
    {
        $lastCleanup = (int) $this->settings->get('last_cleanup', '0');
        if ((time() - $lastCleanup) < $intervalSeconds) {
            return;
        }
        $this->cleanupExpiredData();
    }

    /**
     * @return array{deleted_devices: int, deleted_codes: int, deleted_users: int, cleared_fields: int}
     */
    public function cleanupExpiredData(): array
    {
        $now = time();
        $this->settings->set('last_cleanup', (string) $now);

        $deletedDevices = (int) $this->db->manipulateF(
            'DELETE FROM ui_uihk_twofa_dev WHERE expires_at < %s',
            ['integer'],
            [$now]
        );
        $deletedDevices += (int) $this->db->manipulate(
            'DELETE FROM ui_uihk_twofa_dev WHERE NOT EXISTS ('
            . 'SELECT 1 FROM usr_data u WHERE u.usr_id = ui_uihk_twofa_dev.usr_id'
            . ')'
        );
        $deletedDevices += (int) $this->db->manipulate(
            'DELETE FROM ui_uihk_twofa_webauthn WHERE NOT EXISTS ('
            . 'SELECT 1 FROM usr_data u WHERE u.usr_id = ui_uihk_twofa_webauthn.usr_id'
            . ')'
        );

        $deletedCodes = (int) $this->db->manipulate(
            'DELETE FROM ui_uihk_twofa_rec WHERE used_at > 0 OR NOT EXISTS ('
            . 'SELECT 1 FROM usr_data u WHERE u.usr_id = ui_uihk_twofa_rec.usr_id'
            . ')'
        );

        $deletedUsers = (int) $this->db->manipulate(
            'DELETE FROM ui_uihk_twofa_usr WHERE NOT EXISTS ('
            . 'SELECT 1 FROM usr_data u WHERE u.usr_id = ui_uihk_twofa_usr.usr_id'
            . ')'
        );

        $clearedFields = 0;
        $clearedFields += (int) $this->db->manipulateF(
            'UPDATE ui_uihk_twofa_usr SET email_otp_hash = NULL, email_otp_expires = 0 '
            . 'WHERE email_otp_expires > 0 AND email_otp_expires < %s',
            ['integer'],
            [$now]
        );
        $clearedFields += (int) $this->db->manipulateF(
            'UPDATE ui_uihk_twofa_usr SET email_otp_last_sent = 0, email_otp_window_start = 0, email_otp_sent_count = 0 '
            . 'WHERE email_otp_window_start > 0 AND email_otp_window_start < %s',
            ['integer'],
            [$now - 3600]
        );
        $clearedFields += (int) $this->db->manipulateF(
            'UPDATE ui_uihk_twofa_usr SET bypass_hash = NULL, bypass_expires = 0 '
            . 'WHERE bypass_expires > 0 AND bypass_expires < %s',
            ['integer'],
            [$now]
        );
        $clearedFields += (int) $this->db->manipulateF(
            'UPDATE ui_uihk_twofa_usr SET locked_until = 0, failed_attempts = 0 '
            . 'WHERE locked_until > 0 AND locked_until < %s',
            ['integer'],
            [$now]
        );

        $deletedUsers += (int) $this->db->manipulate(
            "DELETE FROM ui_uihk_twofa_usr "
            . "WHERE enabled = 0 "
            . "AND (totp_secret IS NULL OR totp_secret = '') "
            . "AND notify_login_success = 0 "
            . "AND notify_login_failed = 0 "
            . "AND failed_attempts = 0 "
            . "AND locked_until = 0 "
            . "AND email_otp_expires = 0 "
            . "AND email_otp_window_start = 0 "
            . "AND bypass_expires = 0"
        );

        return [
            'deleted_devices' => $deletedDevices,
            'deleted_codes' => $deletedCodes,
            'deleted_users' => $deletedUsers,
            'cleared_fields' => $clearedFields,
        ];
    }

    /**
     * @param array<string, array{0: string, 1: mixed}> $fields
     */
    private function upsertUserFields(int $userId, array $fields): void
    {
        $now = time();
        $fields['updated_at'] = ['integer', $now];

        if ($this->getUserRecord($userId) === null) {
            $defaults = [
                'usr_id' => ['integer', $userId],
                'enabled' => ['integer', 0],
                'totp_secret' => ['text', null],
                'last_timestep' => ['integer', 0],
                'email_otp_hash' => ['text', null],
                'email_otp_expires' => ['integer', 0],
                'email_otp_last_sent' => ['integer', 0],
                'email_otp_window_start' => ['integer', 0],
                'email_otp_sent_count' => ['integer', 0],
                'bypass_hash' => ['text', null],
                'bypass_expires' => ['integer', 0],
                'failed_attempts' => ['integer', 0],
                'locked_until' => ['integer', 0],
                'updated_at' => ['integer', $now],
                'notify_login_success' => ['integer', 0],
                'notify_login_failed' => ['integer', 0],
            ];
            $this->db->insert('ui_uihk_twofa_usr', array_merge($defaults, $fields));
            return;
        }

        $this->db->update('ui_uihk_twofa_usr', $fields, ['usr_id' => ['integer', $userId]]);
    }

    private function pruneUserRowIfEmpty(int $userId): void
    {
        $now = time();
        $this->db->manipulateF(
            "DELETE FROM ui_uihk_twofa_usr WHERE usr_id = %s "
            . "AND enabled = 0 "
            . "AND (totp_secret IS NULL OR totp_secret = '') "
            . "AND notify_login_success = 0 "
            . "AND notify_login_failed = 0 "
            . "AND failed_attempts = 0 "
            . "AND locked_until <= %s "
            . "AND email_otp_expires <= %s "
            . "AND bypass_expires <= %s",
            ['integer', 'integer', 'integer', 'integer'],
            [$userId, $now, $now, $now]
        );
    }

    /**
     * @return string[]
     */
    private function parseCsvStrings(string $raw): array
    {
        return trim($raw) === '' ? [] : $this->normalizeAuthModeList(explode(',', $raw));
    }

    /**
     * @param array<int|string, mixed> $values
     * @return string[]
     */
    private function normalizeAuthModeList(array $values): array
    {
        return array_values(array_unique(array_filter(array_map(
            static fn ($v): string => strtolower(trim((string) $v)),
            $values
        ))));
    }

    private function formatAuthModeLabel(string $name, string $localLabel): string
    {
        return match (true) {
            $name === 'local' => $localLabel,
            str_starts_with($name, 'ldap') => $name . ' (LDAP)',
            str_starts_with($name, 'saml') => $name . ' (SAML / SSO)',
            $name === 'oidc' => 'oidc (OpenID Connect / SSO)',
            $name === 'shibboleth' => 'shibboleth (Shibboleth / SSO)',
            $name === 'cas' => 'cas (CAS / SSO)',
            $name === 'lti' => 'lti (LTI)',
            $name === 'apache' => 'apache (Webserver / SSO)',
            default => $name,
        };
    }

    private function getOrCreateEncryptionKey(): string
    {
        $envKey = getenv('ILIAS_TWOFA_ENC_KEY');
        if (is_string($envKey) && strlen(trim($envKey)) >= 32) {
            return trim($envKey);
        }

        $key = (string) $this->settings->get('enc_key', '');
        if ($key === '') {
            $key = bin2hex(random_bytes(32));
            $this->settings->set('enc_key', $key);
        }
        return $key;
    }
}
