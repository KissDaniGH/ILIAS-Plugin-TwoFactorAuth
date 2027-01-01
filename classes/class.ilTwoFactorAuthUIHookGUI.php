<?php

declare(strict_types=1);

class ilTwoFactorAuthUIHookGUI extends ilUIHookPluginGUI
{
    public const SESSION_VERIFIED_UID = 'twofa_verified_uid';
    public const SESSION_VERIFIED_SID = 'twofa_verified_sid';
    public const SESSION_REDIRECT_TARGET = 'twofa_redirect_target';
    public const SESSION_LOGIN_NOTIFIED_UID = 'twofa_login_notified_uid';
    public const SESSION_LOGIN_NOTIFIED_SID = 'twofa_login_notified_sid';
    public const SESSION_FAILED_NOTIFIED = 'twofa_failed_notified';

    public function modifyGUI($a_comp, $a_part, $a_par = []): void
    {
        global $DIC;

        if (!$this->isPluginUsable($DIC)) {
            return;
        }

        $this->enforceTwoFactorIfNeeded($DIC);
    }

    public function gotoHook(): void
    {
        global $DIC;

        $target = '';
        if ($DIC->http()->wrapper()->query()->has('target')) {
            $target = $DIC->http()->wrapper()->query()->retrieve('target', $DIC->refinery()->kindlyTo()->string());
        }

        if ($target === 'uihk_twofa_settings') {
            $DIC->ctrl()->redirectByClass([ilUIPluginRouterGUI::class, ilTwoFactorAuthGUI::class], 'showSettings');
        }
    }

    private function isPluginUsable(\ILIAS\DI\Container $DIC): bool
    {
        if (!isset($DIC['ilUser'], $DIC['ilAuthSession'], $DIC['ilCtrl'])) {
            return false;
        }
        if (!ilContext::hasUser() || !ilContext::usesHTTP() || !ilContext::hasHTML()) {
            return false;
        }
        $user = $DIC->user();
        return !$user->isAnonymous()
            && (int) $user->getId() !== ANONYMOUS_USER_ID
            && $DIC['ilAuthSession']->isAuthenticated();
    }

    private function notifyLoginSuccessOnce(\ILIAS\DI\Container $DIC, int $userId, ilTwoFactorAuthRepository $repo): void
    {
        $notifiedSid = (string) ilSession::get(self::SESSION_LOGIN_NOTIFIED_SID);
        if ((int) ilSession::get(self::SESSION_LOGIN_NOTIFIED_UID) === $userId
            && $notifiedSid !== ''
            && hash_equals($notifiedSid, session_id())) {
            return;
        }

        ilSession::set(self::SESSION_LOGIN_NOTIFIED_UID, $userId);
        ilSession::set(self::SESSION_LOGIN_NOTIFIED_SID, session_id());

        $prefs = $repo->getUserNotificationPrefs($userId);
        if ($prefs['notify_login_success']) {
            /** @var ilPlugin $plugin */
            $plugin = $DIC['component.factory']->getPlugin(ilTwoFactorAuthPlugin::PLUGIN_ID);
            ilTwoFactorAuthNotificationService::fromContainer($DIC, $plugin, $repo)
                ->sendUserLoginAlert($userId, 'login_success');
        }
    }

    private function enforceTwoFactorIfNeeded(\ILIAS\DI\Container $DIC): void
    {
        if ($this->isAllowedWithoutTwoFactor($DIC)) {
            return;
        }

        $user = $DIC->user();
        $userId = (int) $user->getId();
        if ($this->isSessionVerified($userId)) {
            return;
        }

        $repo = ilTwoFactorAuthRepository::fromContainer($DIC);

        try {
            $repo->cleanupIfDue();
        } catch (Throwable $e) {
            // Login even if background cleaner causes error
        }

        if (!$repo->isTwoFactorAllowedForUser($userId, $user)) {
            return;
        }

        $hasUser2FA = $repo->hasAnyTwoFactorForUser($userId);
        if (!$hasUser2FA && !$repo->isMandatoryForUser($userId, $user)) {
            $this->notifyLoginSuccessOnce($DIC, $userId, $repo);
            return;
        }

        if ($hasUser2FA && $repo->getTrustedDeviceDays() > 0) {
            $deviceService = new ilTwoFactorAuthDeviceService($DIC->database());
            if ($deviceService->verifyCurrentRequest($userId)) {
                ilSession::set(self::SESSION_VERIFIED_UID, $userId);
                ilSession::set(self::SESSION_VERIFIED_SID, session_id());
                $this->notifyLoginSuccessOnce($DIC, $userId, $repo);
                return;
            }
        }

        $isAsync = $DIC->http()->wrapper()->query()->has('cmdMode')
            && $DIC->http()->wrapper()->query()->retrieve('cmdMode', $DIC->refinery()->kindlyTo()->string()) === 'asynch';

        if ($isAsync) {
            while (ob_get_level() > 0) {
                ob_end_clean();
            }
            http_response_code(403);
            header('Content-Type: application/json; charset=utf-8');
            echo json_encode(['error' => '2FA verification required'], JSON_THROW_ON_ERROR);
            exit;
        }

        if (empty(ilSession::get(self::SESSION_REDIRECT_TARGET))) {
            $safeTarget = $this->sanitizeLocalRedirect($DIC->http()->request()->getRequestTarget());
            if ($safeTarget !== null) {
                ilSession::set(self::SESSION_REDIRECT_TARGET, $safeTarget);
            }
        }

        $DIC->ctrl()->redirectByClass(
            [ilUIPluginRouterGUI::class, ilTwoFactorAuthGUI::class],
            $hasUser2FA ? 'showChallenge' : 'showSetup'
        );
        exit;
    }

    private function isAllowedWithoutTwoFactor(\ILIAS\DI\Container $DIC): bool
    {
        $ctrl = $DIC->ctrl();
        $cmdClass = strtolower((string) $ctrl->getCmdClass());
        $cmd = strtolower((string) $ctrl->getCmd());
        $baseClass = '';
        if ($DIC->http()->wrapper()->query()->has('baseClass')) {
            $baseClass = strtolower($DIC->http()->wrapper()->query()->retrieve(
                'baseClass',
                $DIC->refinery()->kindlyTo()->string()
            ));
        }

        $allowedClasses = [
            strtolower(ilTwoFactorAuthGUI::class),
            'illogoutgui',
            'ilauthlogoutbehaviourgui',
        ];
        if (in_array($cmdClass, $allowedClasses, true) || in_array($baseClass, $allowedClasses, true)) {
            return true;
        }

        if (($baseClass === 'ilstartupgui' || $cmdClass === 'ilstartupgui')
            && in_array($cmd, ['dologout', 'showlogout'], true)
        ) {
            return true;
        }

        $script = strtolower(basename((string) ($_SERVER['SCRIPT_NAME'] ?? '')));
        if (in_array($script, ['logout.php', 'login.php', 'error.php'], true)) {
            return true;
        }

        $path = strtolower((string) parse_url((string) ($_SERVER['REQUEST_URI'] ?? ''), PHP_URL_PATH));
        if (str_ends_with($path, '/logout') || str_ends_with($path, '/logout.php')) {
            return true;
        }

        if ($script === 'goto.php' && $DIC->http()->wrapper()->query()->has('target')) {
            $target = strtolower($DIC->http()->wrapper()->query()->retrieve(
                'target',
                $DIC->refinery()->kindlyTo()->string()
            ));
            if ($target === 'logout') {
                return true;
            }
        }

        return false;
    }

    private function sanitizeLocalRedirect(string $target): ?string
    {
        $target = trim($target);
        if ($target === '' || str_starts_with($target, '//') || str_contains($target, "\r") || str_contains($target, "\n")) {
            return null;
        }

        $parts = parse_url($target);
        if (!is_array($parts) || isset($parts['scheme']) || isset($parts['host'])) {
            return null;
        }

        $file = basename((string) ($parts['path'] ?? ''));
        $query = (string) ($parts['query'] ?? '');
        if (!in_array($file, ['ilias.php', 'goto.php'], true) || stripos($query, 'iltwofactorauthgui') !== false) {
            return null;
        }

        return $file . ($query !== '' ? '?' . $query : '');
    }

    private function isSessionVerified(int $userId): bool
    {
        $verifiedSid = (string) ilSession::get(self::SESSION_VERIFIED_SID);
        return (int) ilSession::get(self::SESSION_VERIFIED_UID) === $userId
            && $verifiedSid !== ''
            && hash_equals($verifiedSid, session_id());
    }
}