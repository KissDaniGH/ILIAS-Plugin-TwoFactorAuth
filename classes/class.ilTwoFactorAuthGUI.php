<?php

declare(strict_types=1);

/**
 * @ilCtrl_IsCalledBy ilTwoFactorAuthGUI: ilUIPluginRouterGUI
 */
class ilTwoFactorAuthGUI
{
    private ilCtrl $ctrl;
    private ilGlobalTemplateInterface $tpl;
    private ilObjUser $user;
    private ilTwoFactorAuthPlugin $plugin;
    private ilTwoFactorAuthTotpService $totp;
    private ilTwoFactorAuthNotificationService $notificationService;
    private ilTwoFactorAuthRepository $repo;
    private ilTwoFactorAuthWebAuthnService $webAuthnService;
    private ilTwoFactorAuthDeviceService $deviceService;

    public function __construct()
    {
        global $DIC;

        $this->ctrl = $DIC->ctrl();
        $this->tpl = $DIC->ui()->mainTemplate();
        $this->user = $DIC->user();
        $this->plugin = $DIC['component.factory']->getPlugin(ilTwoFactorAuthPlugin::PLUGIN_ID);
        $this->totp = new ilTwoFactorAuthTotpService();
        $this->repo = ilTwoFactorAuthRepository::fromContainer($DIC);
        $this->notificationService = ilTwoFactorAuthNotificationService::fromContainer($DIC, $this->plugin, $this->repo);
        $this->webAuthnService = new ilTwoFactorAuthWebAuthnService($DIC->database(), $this->repo);
        $this->deviceService = new ilTwoFactorAuthDeviceService($DIC->database());
    }

    public function cancelAndLogout(): void
    {
        global $DIC;

        if (!ilTwoFactorAuthPlugin::verifyPostCsrfToken()) {
            $this->ctrl->redirect($this, 'showChallenge');
            return;
        }

        $oldSid = session_id();

        ilSession::clear(ilTwoFactorAuthUIHookGUI::SESSION_VERIFIED_UID);
        ilSession::clear(ilTwoFactorAuthUIHookGUI::SESSION_VERIFIED_SID);
        ilSession::clear(ilTwoFactorAuthUIHookGUI::SESSION_REDIRECT_TARGET);
        ilSession::clear(ilTwoFactorAuthUIHookGUI::SESSION_LOGIN_NOTIFIED_UID);
        ilSession::clear(ilTwoFactorAuthUIHookGUI::SESSION_LOGIN_NOTIFIED_SID);
        ilSession::clear(ilTwoFactorAuthUIHookGUI::SESSION_FAILED_NOTIFIED);
        ilSession::clear('twofa_pending_secret');
        ilSession::clear('twofa_csrf_token');

        if (defined(ilSession::class . '::SESSION_CLOSE_USER')) {
            ilSession::setClosingContext(ilSession::SESSION_CLOSE_USER);
        }

        if (isset($DIC['ilAuthSession'])) {
            $DIC['ilAuthSession']->logout();
        }

        $currentSid = session_id();
        if ($oldSid !== '') {
            ilSession::_destroy($oldSid);
        }
        if ($currentSid !== '' && $currentSid !== $oldSid) {
            ilSession::_destroy($currentSid);
        }

        if (session_status() === PHP_SESSION_ACTIVE) {
            $_SESSION = [];
            @session_unset();
            @session_destroy();
        }

        if (ini_get('session.use_cookies')) {
            $params = session_get_cookie_params();
            $cookieOptions = [
                'expires' => time() - 42000,
                'path' => !empty($params['path']) ? $params['path'] : '/',
                'domain' => $params['domain'] ?? '',
                'secure' => (bool) ($params['secure'] ?? false),
                'httponly' => (bool) ($params['httponly'] ?? true),
            ];
            if (!empty($params['samesite'])) {
                $cookieOptions['samesite'] = $params['samesite'];
            }
            setcookie(session_name(), '', $cookieOptions);
        }

        $this->ctrl->redirectToURL('ilias.php?baseClass=ilStartUpGUI');
        exit;
    }

    public function executeCommand(): void
    {
        if ($this->user->isAnonymous() || (int) $this->user->getId() === ANONYMOUS_USER_ID) {
            $this->ctrl->redirectToURL('ilias.php?baseClass=ilStartUpGUI');
            return;
        }

        $userId = (int) $this->user->getId();
        if (!$this->repo->isTwoFactorAllowedForUser($userId, $this->user)) {
            $this->tpl->loadStandardTemplate();
            $this->tpl->setTitle($this->txt('settings_title'));
            $msg = $this->repo->isWhitelistedUser($userId, $this->user)
                ? $this->txt('err_whitelisted_disabled')
                : sprintf($this->txt('err_auth_type_disabled'), $this->repo->getUserAuthMode($userId, $this->user));
            $this->tpl->setContent(sprintf('<div class="alert alert-info">%s</div>', htmlspecialchars($msg, ENT_QUOTES, 'UTF-8')));
            $this->tpl->printToStdout();
            return;
        }

        $cmd = $this->ctrl->getCmd('showSettings');
        $hasAny2FA = $this->repo->hasAnyTwoFactorForUser($userId);
        $isVerified = $this->isSessionVerified($userId);
        $isMandatory = $this->repo->isMandatoryForUser($userId, $this->user);

        if ($hasAny2FA && !$isVerified) {
            $challengeAllowed = [
                'showChallenge',
                'verifyChallenge',
                'webauthnAuthOptions',
                'webauthnAuthVerify',
                'sendEmailOtp',
                'cancelAndLogout',
            ];
            if (!in_array($cmd, $challengeAllowed, true)) {
                if (str_starts_with($cmd, 'webauthn')) {
                    $this->sendJson(['ok' => false, 'error' => $this->txt('err_invalid_code')], 403);
                    return;
                }
                $this->ctrl->redirect($this, 'showChallenge');
                return;
            }
        } elseif (!$hasAny2FA && $isMandatory && !$isVerified) {
            $setupAllowed = [
                'showSetup',
                'confirmSetup',
                'webauthnRegOptions',
                'webauthnRegVerify',
                'cancelAndLogout',
            ];
            if (!in_array($cmd, $setupAllowed, true)) {
                if (str_starts_with($cmd, 'webauthn')) {
                    $this->sendJson(['ok' => false, 'error' => $this->txt('err_invalid_code')], 403);
                    return;
                }
                $this->ctrl->redirect($this, 'showSetup');
                return;
            }
        }

        $allowed = [
            'showChallenge',
            'verifyChallenge',
            'webauthnRegOptions',
            'webauthnRegVerify',
            'webauthnAuthOptions',
            'webauthnAuthVerify',
            'deleteWebAuthnKey',
            'sendEmailOtp',
            'showSetup',
            'confirmSetup',
            'showSettings',
            'cancelAndLogout',
            'confirmRegenerateForm',
            'regenerateRecoveryCodes',
            'confirmDisableForm',
            'disableTwoFactor',
            'revokeDevice',
            'revokeAllDevices',
            'saveNotificationSettings',
        ];

        if (!in_array($cmd, $allowed, true)) {
            $cmd = ($hasAny2FA && !$isVerified) ? 'showChallenge' : 'showSettings';
        }

        $this->$cmd();
    }

    public function showChallenge(): void
    {
        $userId = (int) $this->user->getId();
        if (!$this->repo->hasAnyTwoFactorForUser($userId)) {
            $this->ctrl->redirect($this, 'showSetup');
            return;
        }

        $this->tpl->loadStandardTemplate();
        $this->tpl->setTitle($this->txt('challenge_title'));
        $this->tpl->setDescription($this->txt('challenge_desc'));

        $html = '';
        if ($this->repo->isWebAuthnAllowed() && $this->webAuthnService->countCredentialsForUser($userId) > 0) {
            $html .= $this->renderWebAuthnAuthBlock();
        }

        $html .= $this->buildChallengeForm()->getHTML();

        if ($this->repo->isEmailOtpAllowedForUser($userId) && $this->user->getEmail() !== '') {
            $limit = $this->repo->canSendEmailOtp($userId);
            if ($limit['allowed']) {
                $html .= '<div class="ilFormFooter">' . ilTwoFactorAuthPlugin::renderPostActionButton(
                    $this->ctrl->getFormAction($this, 'sendEmailOtp'),
                    $this->txt('send_email_otp_btn'),
                    'btn btn-default'
                ) . '</div>';
            } else {
                $msgKey = $limit['reason'] === 'hourly_limit' ? 'err_email_otp_hourly_limit' : 'err_email_otp_cooldown';
                $html .= sprintf(
                    '<div class="alert alert-info" style="margin-top:12px;">%s</div>',
                    htmlspecialchars(sprintf($this->txt($msgKey), $limit['wait_seconds']), ENT_QUOTES, 'UTF-8')
                );
            }
        }

        $html .= '<div style="margin-top:16px;">' . ilTwoFactorAuthPlugin::renderPostActionButton(
            $this->ctrl->getFormAction($this, 'cancelAndLogout'),
            $this->txt('cancel_and_logout'),
            'btn btn-link'
        ) . '</div>';

        $this->tpl->setContent($html);
        $this->tpl->printToStdout();
    }

    public function verifyChallenge(): void
    {
        $userId = (int) $this->user->getId();
        $lockRemaining = $this->repo->isLockedOut($userId);
        if ($lockRemaining > 0) {
            $this->tpl->setOnScreenMessage('failure', sprintf($this->txt('err_locked_out'), $lockRemaining), true);
            $this->ctrl->redirect($this, 'showChallenge');
            return;
        }

        $form = $this->buildChallengeForm();
        if (!$form->checkInput()) {
            $form->setValuesByPost();
            $this->tpl->loadStandardTemplate();
            $this->tpl->setTitle($this->txt('challenge_title'));
            $this->tpl->setContent($form->getHTML());
            $this->tpl->printToStdout();
            return;
        }

        $code = trim((string) $form->getInput('otp_code'));
        $rememberDevice = (bool) $form->getInput('remember_device');

        if ($this->verifyCurrentUserTotp($userId, $code)) {
            $this->completeVerification($userId, $rememberDevice);
            return;
        }

        if ($this->repo->isEmailOtpAllowedForUser($userId) && $this->repo->verifyEmailOtp($userId, $code)) {
            $this->completeVerification($userId, $rememberDevice);
            return;
        }

        if ($this->repo->consumeRecoveryCode($userId, $code)) {
            $this->notificationService->handleSecurityEvent($userId, 'recovery_used', [
                'remaining' => $this->repo->countUnusedRecoveryCodes($userId),
            ]);
            $this->tpl->setOnScreenMessage('info', $this->txt('msg_recovery_used'), true);
            $this->completeVerification($userId, false);
            return;
        }

        if ($this->repo->consumeBypassCode($userId, $code)) {
            $this->notificationService->handleSecurityEvent($userId, 'bypass_used');
            $this->tpl->setOnScreenMessage('info', $this->txt('msg_bypass_used'), true);
            $this->completeVerification($userId, false);
            return;
        }

        if (!ilSession::get(ilTwoFactorAuthUIHookGUI::SESSION_FAILED_NOTIFIED)) {
            ilSession::set(ilTwoFactorAuthUIHookGUI::SESSION_FAILED_NOTIFIED, true);
            $this->notificationService->sendUserLoginAlert($userId, 'login_failed_2fa');
        }

        if ($this->repo->recordFailedAttempt($userId)) {
            $this->notificationService->handleSecurityEvent($userId, 'locked_out', [
                'seconds' => $this->repo->getLockoutSeconds(),
            ]);
        }
        $this->tpl->setOnScreenMessage('failure', $this->txt('err_invalid_code'), true);
        $this->ctrl->redirect($this, 'showChallenge');
    }

    public function sendEmailOtp(): void
    {
        if (!ilTwoFactorAuthPlugin::verifyPostCsrfToken()) {
            $this->tpl->setOnScreenMessage('failure', $this->txt('err_invalid_code'), true);
            $this->ctrl->redirect($this, 'showChallenge');
            return;
        }

        $userId = (int) $this->user->getId();
        $lockRemaining = $this->repo->isLockedOut($userId);
        if ($lockRemaining > 0) {
            $this->tpl->setOnScreenMessage('failure', sprintf($this->txt('err_locked_out'), $lockRemaining), true);
            $this->ctrl->redirect($this, 'showChallenge');
            return;
        }

        $recipient = trim((string) $this->user->getEmail());
        if (!$this->repo->isEmailOtpAllowedForUser($userId) || $recipient === '') {
            $this->tpl->setOnScreenMessage('failure', $this->txt('err_email_otp_disabled'), true);
            $this->ctrl->redirect($this, 'showChallenge');
            return;
        }

        if (!$this->notificationService->canSendExternalMail()) {
            $this->tpl->setOnScreenMessage('failure', $this->txt('err_mail_external_disabled'), true);
            $this->ctrl->redirect($this, 'showChallenge');
            return;
        }

        $limit = $this->repo->canSendEmailOtp($userId);
        if (!$limit['allowed']) {
            $msgKey = $limit['reason'] === 'hourly_limit' ? 'err_email_otp_hourly_limit' : 'err_email_otp_cooldown';
            $this->tpl->setOnScreenMessage('failure', sprintf($this->txt($msgKey), $limit['wait_seconds']), true);
            $this->ctrl->redirect($this, 'showChallenge');
            return;
        }

        $otp = str_pad((string) random_int(0, 999999), 6, '0', STR_PAD_LEFT);
        $this->repo->storeEmailOtp($userId, $otp, 300);

        $subject = $this->txt('email_otp_subject');
        $bodyTemplate = $this->txt('email_otp_body');
        $body = str_contains($bodyTemplate, '%s') ? sprintf($bodyTemplate, $otp) : $bodyTemplate . ' ' . $otp;

        $mailError = null;
        if (!$this->notificationService->sendRawMail($recipient, $subject, $body, $mailError)) {
            $msg = $this->txt('err_mail_send_failed');
            if ($mailError !== null && $mailError !== '') {
                $msg .= ' (' . $mailError . ')';
            }
            $this->tpl->setOnScreenMessage('failure', $msg, true);
            $this->ctrl->redirect($this, 'showChallenge');
            return;
        }

        $this->tpl->setOnScreenMessage('success', $this->txt('msg_email_otp_sent'), true);
        $this->ctrl->redirect($this, 'showChallenge');
    }

    public function showSetup(): void
    {
        $userId = (int) $this->user->getId();
        if ($this->repo->isTwoFactorEnabledForUser($userId)) {
            $this->ctrl->redirect($this, 'showSettings');
            return;
        }

        $secret = (string) ilSession::get('twofa_pending_secret');
        if ($secret === '') {
            $secret = $this->totp->generateSecret();
            ilSession::set('twofa_pending_secret', $secret);
        }

        $otpAuthUri = $this->totp->buildOtpAuthUri($this->repo->getIssuer(), $this->user->getLogin(), $secret);
        $qrHtml = (new ilTwoFactorAuthQrService())->renderQrImageTag($otpAuthUri, 220);

        $qrBlock = $qrHtml !== null
            ? sprintf(
                '<p><strong>%s</strong></p><div style="margin:12px 0 18px 0;">%s</div>',
                htmlspecialchars($this->txt('setup_qr_hint'), ENT_QUOTES, 'UTF-8'),
                $qrHtml
            )
            : sprintf(
                '<div class="alert alert-info">%s</div>',
                htmlspecialchars($this->txt('setup_qr_missing'), ENT_QUOTES, 'UTF-8')
            );

        $this->tpl->loadStandardTemplate();
        $this->tpl->setTitle($this->txt('setup_title'));
        $this->tpl->setDescription($this->txt('setup_desc'));

        $webAuthnHtml = $this->renderWebAuthnSection($userId, false);

        $totpInfoHtml = sprintf(
            '<div class="panel panel-default"><div class="panel-body">%s<p>%s</p><p><strong>%s:</strong> <code>%s</code></p></div></div>',
            $qrBlock,
            htmlspecialchars($this->txt('setup_manual_hint'), ENT_QUOTES, 'UTF-8'),
            htmlspecialchars($this->txt('setup_secret_label'), ENT_QUOTES, 'UTF-8'),
            htmlspecialchars($secret, ENT_QUOTES, 'UTF-8')
        );

        $cancelHtml = '<div style="margin-top:16px;">' . ilTwoFactorAuthPlugin::renderPostActionButton(
            $this->ctrl->getFormAction($this, 'cancelAndLogout'),
            $this->txt('cancel_and_logout'),
            'btn btn-link'
        ) . '</div>';

        $this->tpl->setContent($webAuthnHtml . $totpInfoHtml . $this->buildSetupForm()->getHTML() . $cancelHtml);
        $this->tpl->printToStdout();
    }

    public function confirmSetup(): void
    {
        $userId = (int) $this->user->getId();
        if ($this->repo->isTwoFactorEnabledForUser($userId)) {
            $this->ctrl->redirect($this, 'showSettings');
            return;
        }

        $lockRemaining = $this->repo->isLockedOut($userId);
        if ($lockRemaining > 0) {
            $this->tpl->setOnScreenMessage('failure', sprintf($this->txt('err_locked_out'), $lockRemaining), true);
            $this->ctrl->redirect($this, 'showSetup');
            return;
        }

        $secret = (string) ilSession::get('twofa_pending_secret');
        if ($secret === '') {
            $this->ctrl->redirect($this, 'showSetup');
            return;
        }

        $form = $this->buildSetupForm();
        if (!$form->checkInput()) {
            $this->ctrl->redirect($this, 'showSetup');
            return;
        }

        $timestep = $this->totp->verifyCode($secret, trim((string) $form->getInput('totp_code')), 0);
        if ($timestep === null) {
            if ($this->repo->recordFailedAttempt($userId)) {
                $this->notificationService->handleSecurityEvent($userId, 'locked_out', [
                    'seconds' => $this->repo->getLockoutSeconds(),
                ]);
            }
            $this->tpl->setOnScreenMessage('failure', $this->txt('err_invalid_code'), true);
            $this->ctrl->redirect($this, 'showSetup');
            return;
        }

        $this->repo->enableUserTotp($userId, $secret, $timestep);
        $this->notificationService->handleSecurityEvent($userId, 'enabled');
        ilSession::clear('twofa_pending_secret');

        if ($this->repo->countUnusedRecoveryCodes($userId) === 0) {
            $recoveryCodes = $this->totp->generateRecoveryCodes(8);
            $this->repo->replaceRecoveryCodes($userId, $recoveryCodes);
            ilSession::set('twofa_fresh_recovery', $recoveryCodes);
        }

        $this->markSessionVerified($userId);
        $this->tpl->setOnScreenMessage('success', $this->txt('msg_setup_success'), true);
        $this->ctrl->redirect($this, 'showSettings');
    }

    public function showSettings(): void
    {
        $userId = (int) $this->user->getId();
        $totpEnabled = $this->repo->isTwoFactorEnabledForUser($userId);
        $webAuthnCount = $this->repo->isWebAuthnAllowed() ? $this->webAuthnService->countCredentialsForUser($userId) : 0;
        $anyActive = $totpEnabled || $webAuthnCount > 0;
        $mandatory = $this->repo->isMandatoryForUser($userId, $this->user);

        $this->tpl->loadStandardTemplate();
        $this->tpl->setTitle($this->txt('settings_title'));

        $html = '';
        $freshRecovery = ilSession::get('twofa_fresh_recovery');
        if (is_array($freshRecovery) && $freshRecovery !== []) {
            ilSession::clear('twofa_fresh_recovery');
            $list = implode('</li><li>', array_map(
                static fn (string $c): string => '<code>' . htmlspecialchars($c, ENT_QUOTES, 'UTF-8') . '</code>',
                $freshRecovery
            ));
            $payload = (string) json_encode([
                'header' => sprintf($this->txt('recovery_txt_header'), $this->user->getLogin()),
                'date' => date('Y-m-d H:i'),
                'codes' => array_values($freshRecovery),
            ], JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP | JSON_UNESCAPED_UNICODE);

            $downloadBtn = sprintf(
                '<div style="margin-top:10px;"><button type="button" id="twofa-download-codes" class="btn btn-default btn-sm" data-payload="%s">%s</button></div>',
                htmlspecialchars($payload, ENT_QUOTES, 'UTF-8'),
                htmlspecialchars($this->txt('recovery_download_txt_btn'), ENT_QUOTES, 'UTF-8')
            );

            $html .= '<div class="alert alert-warning"><strong>'
                . htmlspecialchars($this->txt('recovery_save_warning'), ENT_QUOTES, 'UTF-8')
                . '</strong><ul><li>' . $list . '</li></ul>' . $downloadBtn . '</div>';

            $this->tpl->addOnLoadCode(<<<'JS'
(function () {
    var btn = document.getElementById('twofa-download-codes');
    if (!btn) {
        return;
    }
    btn.addEventListener('click', function () {
        var data = JSON.parse(btn.getAttribute('data-payload') || '{}');
        var codes = Array.isArray(data.codes) ? data.codes : [];
        var lines = [data.header || 'ILIAS 2FA Recovery Codes', data.date || '', ''];
        codes.forEach(function (c, i) {
            lines.push((i + 1) + '. ' + c);
        });
        var blob = new Blob([lines.join('\n') + '\n'], { type: 'text/plain;charset=utf-8' });
        var url = URL.createObjectURL(blob);
        var a = document.createElement('a');
        a.href = url;
        a.download = 'ilias-2fa-recovery-codes.txt';
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        setTimeout(function () {
            URL.revokeObjectURL(url);
        }, 1000);
    });
})();
JS);
        }

        if ($anyActive) {
            $html .= sprintf(
                '<p>%s: <strong>%s</strong></p><p>%s: <strong>%d</strong></p>',
                htmlspecialchars($this->txt('status_label'), ENT_QUOTES, 'UTF-8'),
                htmlspecialchars($this->txt('status_enabled'), ENT_QUOTES, 'UTF-8'),
                htmlspecialchars($this->txt('unused_recovery_label'), ENT_QUOTES, 'UTF-8'),
                $this->repo->countUnusedRecoveryCodes($userId)
            );

            if ($totpEnabled) {
                $html .= sprintf(
                    '<p><a class="btn btn-default" href="%s">%s</a></p>',
                    htmlspecialchars($this->ctrl->getLinkTarget($this, 'confirmRegenerateForm'), ENT_QUOTES, 'UTF-8'),
                    htmlspecialchars($this->txt('regen_recovery_btn'), ENT_QUOTES, 'UTF-8')
                );
                if (!$mandatory) {
                    $html .= sprintf(
                        '<p><a class="btn btn-danger" href="%s">%s</a></p>',
                        htmlspecialchars($this->ctrl->getLinkTarget($this, 'confirmDisableForm'), ENT_QUOTES, 'UTF-8'),
                        htmlspecialchars($this->txt('disable_btn'), ENT_QUOTES, 'UTF-8')
                    );
                }
            } else {
                $html .= sprintf(
                    '<p><a class="btn btn-default" href="%s">%s</a></p>',
                    htmlspecialchars($this->ctrl->getLinkTarget($this, 'showSetup'), ENT_QUOTES, 'UTF-8'),
                    htmlspecialchars($this->txt('enable_btn'), ENT_QUOTES, 'UTF-8')
                );
            }

            $html .= $this->renderWebAuthnSection($userId, true);
            $html .= $this->renderTrustedDevicesSection($userId);
        } else {
            $html .= sprintf(
                '<p>%s: <strong>%s</strong></p><p><a class="btn btn-primary" href="%s">%s</a></p>',
                htmlspecialchars($this->txt('status_label'), ENT_QUOTES, 'UTF-8'),
                htmlspecialchars($this->txt('status_disabled'), ENT_QUOTES, 'UTF-8'),
                htmlspecialchars($this->ctrl->getLinkTarget($this, 'showSetup'), ENT_QUOTES, 'UTF-8'),
                htmlspecialchars($this->txt('enable_btn'), ENT_QUOTES, 'UTF-8')
            );
            $html .= $this->renderWebAuthnSection($userId, true);
        }

        if (!$this->notificationService->canSendExternalMail() || trim((string) $this->user->getEmail()) === '') {
            $html .= '<hr /><div class="alert alert-info">'
                . htmlspecialchars($this->txt('notify_no_email_hint'), ENT_QUOTES, 'UTF-8')
                . '</div>';
        } else {
            $html .= '<hr />' . $this->buildNotificationForm($userId)->getHTML();
        }

        $this->tpl->setContent($html);
        $this->tpl->printToStdout();
    }

    public function confirmRegenerateForm(): void
    {
        if (!$this->repo->isTwoFactorEnabledForUser((int) $this->user->getId())) {
            $this->ctrl->redirect($this, 'showSettings');
            return;
        }

        $this->tpl->loadStandardTemplate();
        $this->tpl->setTitle($this->txt('regen_recovery_btn'));
        $form = $this->buildTotpConfirmForm('regenerateRecoveryCodes', $this->txt('regen_recovery_btn'));
        $backUrl = $this->ctrl->getLinkTarget($this, 'showSettings');
        $this->tpl->setContent(
            $form->getHTML() . sprintf(
                '<p style="margin-top:12px;"><a href="%s">&larr; %s</a></p>',
                htmlspecialchars($backUrl, ENT_QUOTES, 'UTF-8'),
                htmlspecialchars($this->txt('back_to_settings'), ENT_QUOTES, 'UTF-8')
            )
        );
        $this->tpl->printToStdout();
    }

    public function regenerateRecoveryCodes(): void
    {
        $userId = (int) $this->user->getId();
        if (!$this->repo->isTwoFactorEnabledForUser($userId)) {
            $this->ctrl->redirect($this, 'showSettings');
            return;
        }

        $lockRemaining = $this->repo->isLockedOut($userId);
        if ($lockRemaining > 0) {
            $this->tpl->setOnScreenMessage('failure', sprintf($this->txt('err_locked_out'), $lockRemaining), true);
            $this->ctrl->redirect($this, 'confirmRegenerateForm');
            return;
        }

        $form = $this->buildTotpConfirmForm('regenerateRecoveryCodes', $this->txt('regen_recovery_btn'));
        if (!$form->checkInput() || !$this->verifyCurrentUserTotp($userId, (string) $form->getInput('totp_code'))) {
            if ($this->repo->recordFailedAttempt($userId)) {
                $this->notificationService->handleSecurityEvent($userId, 'locked_out', [
                    'seconds' => $this->repo->getLockoutSeconds(),
                ]);
            }
            $this->tpl->setOnScreenMessage('failure', $this->txt('err_invalid_code'), true);
            $this->ctrl->redirect($this, 'confirmRegenerateForm');
            return;
        }

        $codes = $this->totp->generateRecoveryCodes(8);
        $this->repo->replaceRecoveryCodes($userId, $codes);
        $this->notificationService->handleSecurityEvent($userId, 'recovery_regenerated', ['count' => count($codes)]);
        ilSession::set('twofa_fresh_recovery', $codes);

        $this->tpl->setOnScreenMessage('success', $this->txt('msg_recovery_regenerated'), true);
        $this->ctrl->redirect($this, 'showSettings');
    }

    public function confirmDisableForm(): void
    {
        if ($this->repo->isMandatoryForUser((int) $this->user->getId(), $this->user)) {
            $this->tpl->setOnScreenMessage('failure', $this->txt('err_mandatory_cannot_disable'), true);
            $this->ctrl->redirect($this, 'showSettings');
            return;
        }

        $this->tpl->loadStandardTemplate();
        $this->tpl->setTitle($this->txt('disable_btn'));
        $form = $this->buildTotpConfirmForm('disableTwoFactor', $this->txt('disable_btn'));
        $backUrl = $this->ctrl->getLinkTarget($this, 'showSettings');
        $this->tpl->setContent(
            $form->getHTML() . sprintf(
                '<p style="margin-top:12px;"><a href="%s">&larr; %s</a></p>',
                htmlspecialchars($backUrl, ENT_QUOTES, 'UTF-8'),
                htmlspecialchars($this->txt('back_to_settings'), ENT_QUOTES, 'UTF-8')
            )
        );
        $this->tpl->printToStdout();
    }

    public function saveNotificationSettings(): void
    {
        $userId = (int) $this->user->getId();
        $form = $this->buildNotificationForm($userId);
        if (!$form->checkInput()) {
            $this->ctrl->redirect($this, 'showSettings');
            return;
        }

        $this->repo->saveUserNotificationPrefs(
            $userId,
            (bool) $form->getInput('notify_login_success'),
            (bool) $form->getInput('notify_login_failed')
        );

        $this->tpl->setOnScreenMessage('success', $this->txt('notify_saved_msg'), true);
        $this->ctrl->redirect($this, 'showSettings');
    }

    public function disableTwoFactor(): void
    {
        $userId = (int) $this->user->getId();
        if ($this->repo->isMandatoryForUser($userId, $this->user)) {
            $this->tpl->setOnScreenMessage('failure', $this->txt('err_mandatory_cannot_disable'), true);
            $this->ctrl->redirect($this, 'showSettings');
            return;
        }

        $lockRemaining = $this->repo->isLockedOut($userId);
        if ($lockRemaining > 0) {
            $this->tpl->setOnScreenMessage('failure', sprintf($this->txt('err_locked_out'), $lockRemaining), true);
            $this->ctrl->redirect($this, 'confirmDisableForm');
            return;
        }

        $form = $this->buildTotpConfirmForm('disableTwoFactor', $this->txt('disable_btn'));
        if (!$form->checkInput() || !$this->verifyCurrentUserTotp($userId, (string) $form->getInput('totp_code'))) {
            if ($this->repo->recordFailedAttempt($userId)) {
                $this->notificationService->handleSecurityEvent($userId, 'locked_out', [
                    'seconds' => $this->repo->getLockoutSeconds(),
                ]);
            }
            $this->tpl->setOnScreenMessage('failure', $this->txt('err_invalid_code'), true);
            $this->ctrl->redirect($this, 'confirmDisableForm');
            return;
        }

        $this->repo->disableUserTotp($userId);
        $this->notificationService->handleSecurityEvent($userId, 'disabled');
        $this->deviceService->revokeAllForUser($userId);

        if (!$this->repo->hasAnyTwoFactorForUser($userId)) {
            ilSession::clear(ilTwoFactorAuthUIHookGUI::SESSION_VERIFIED_UID);
            ilSession::clear(ilTwoFactorAuthUIHookGUI::SESSION_VERIFIED_SID);
        }

        $this->tpl->setOnScreenMessage('success', $this->txt('msg_disabled'), true);
        $this->ctrl->redirect($this, 'showSettings');
    }

    public function revokeDevice(): void
    {
        if (!ilTwoFactorAuthPlugin::verifyPostCsrfToken()) {
            $this->tpl->setOnScreenMessage('failure', $this->txt('err_invalid_code'), true);
            $this->ctrl->redirect($this, 'showSettings');
            return;
        }

        global $DIC;
        $userId = (int) $this->user->getId();
        $devId = 0;
        if ($DIC->http()->wrapper()->post()->has('dev_id')) {
            $devId = $DIC->http()->wrapper()->post()->retrieve('dev_id', $DIC->refinery()->kindlyTo()->int());
        } elseif ($DIC->http()->wrapper()->query()->has('dev_id')) {
            $devId = $DIC->http()->wrapper()->query()->retrieve('dev_id', $DIC->refinery()->kindlyTo()->int());
        }

        if ($devId > 0) {
            $this->deviceService->revokeDevice($userId, $devId);
            $this->tpl->setOnScreenMessage('success', $this->txt('msg_device_revoked'), true);
        }
        $this->ctrl->redirect($this, 'showSettings');
    }

    public function revokeAllDevices(): void
    {
        if (!ilTwoFactorAuthPlugin::verifyPostCsrfToken()) {
            $this->tpl->setOnScreenMessage('failure', $this->txt('err_invalid_code'), true);
            $this->ctrl->redirect($this, 'showSettings');
            return;
        }

        $this->deviceService->revokeAllForUser((int) $this->user->getId());
        $this->tpl->setOnScreenMessage('success', $this->txt('msg_all_devices_revoked'), true);
        $this->ctrl->redirect($this, 'showSettings');
    }

    public function webauthnRegOptions(): void
    {
        $csrfHeader = (string) ($_SERVER['HTTP_X_TWOFA_CSRF'] ?? '');
        if (!ilTwoFactorAuthPlugin::verifyPostCsrfToken($csrfHeader)) {
            $this->sendJson(['ok' => false, 'error' => $this->txt('err_invalid_code')], 403);
            return;
        }

        try {
            if (!$this->repo->isWebAuthnAllowed() || !$this->webAuthnService->isLibraryAvailable()) {
                $this->sendJson(['ok' => false, 'error' => $this->txt('webauthn_unavailable')], 403);
                return;
            }
            $args = $this->webAuthnService->createRegistrationOptions($this->user);
            $this->sendJson(['ok' => true, 'publicKey' => $args->publicKey]);
        } catch (Throwable $e) {
            global $DIC;
            $DIC->logger()->root()->warning('2FA WebAuthn regOptions error: ' . $e->getMessage());
            $this->sendJson(['ok' => false, 'error' => $this->txt('webauthn_unavailable')], 400);
        }
    }

    public function webauthnRegVerify(): void
    {
        $csrfHeader = (string) ($_SERVER['HTTP_X_TWOFA_CSRF'] ?? '');
        if (!ilTwoFactorAuthPlugin::verifyPostCsrfToken($csrfHeader)) {
            $this->sendJson(['ok' => false, 'error' => $this->txt('err_invalid_code')], 403);
            return;
        }

        if (!$this->repo->isWebAuthnAllowed() || !$this->webAuthnService->isLibraryAvailable()) {
            $this->sendJson(['ok' => false, 'error' => $this->txt('webauthn_unavailable')], 403);
            return;
        }

        try {
            $userId = (int) $this->user->getId();
            $payload = $this->readJsonBody();
            $wasActiveBefore = $this->repo->hasAnyTwoFactorForUser($userId);

            $deviceLabel = $this->webAuthnService->finishRegistration(
                $userId,
                $payload,
                (string) ($payload['deviceLabel'] ?? '')
            );

            if ($this->repo->countUnusedRecoveryCodes($userId) === 0) {
                $codes = $this->totp->generateRecoveryCodes(8);
                $this->repo->replaceRecoveryCodes($userId, $codes);
                ilSession::set('twofa_fresh_recovery', $codes);
            }

            if (!$wasActiveBefore) {
                $this->notificationService->writeSecurityLog($userId, 'webauthn_added', ['device' => $deviceLabel]);
                $this->notificationService->handleSecurityEvent($userId, 'enabled');
            } else {
                $this->notificationService->handleSecurityEvent($userId, 'webauthn_added', ['device' => $deviceLabel]);
            }

            $this->markSessionVerified($userId);
            $this->sendJson([
                'ok' => true,
                'redirect' => $this->ctrl->getLinkTarget($this, 'showSettings', '', false, false),
            ]);
        } catch (Throwable $e) {
            global $DIC;
            $DIC->logger()->root()->warning('2FA WebAuthn regVerify error: ' . $e->getMessage());
            $this->sendJson(['ok' => false, 'error' => $this->txt('err_invalid_code')], 400);
        }
    }

    public function webauthnAuthOptions(): void
    {
        $csrfHeader = (string) ($_SERVER['HTTP_X_TWOFA_CSRF'] ?? '');
        if (!ilTwoFactorAuthPlugin::verifyPostCsrfToken($csrfHeader)) {
            $this->sendJson(['ok' => false, 'error' => $this->txt('err_invalid_code')], 403);
            return;
        }

        if (!$this->repo->isWebAuthnAllowed() || !$this->webAuthnService->isLibraryAvailable()) {
            $this->sendJson(['ok' => false, 'error' => $this->txt('webauthn_unavailable')], 403);
            return;
        }

        try {
            $userId = (int) $this->user->getId();
            $lockRemaining = $this->repo->isLockedOut($userId);
            if ($lockRemaining > 0) {
                $this->sendJson(['ok' => false, 'error' => sprintf($this->txt('err_locked_out'), $lockRemaining)], 429);
                return;
            }
            $args = $this->webAuthnService->createAuthenticationOptions($userId);
            $this->sendJson(['ok' => true, 'publicKey' => $args->publicKey]);
        } catch (Throwable $e) {
            global $DIC;
            $DIC->logger()->root()->warning('2FA WebAuthn authOptions error: ' . $e->getMessage());
            $this->sendJson(['ok' => false, 'error' => $this->txt('webauthn_unavailable')], 400);
        }
    }

    public function webauthnAuthVerify(): void
    {
        $csrfHeader = (string) ($_SERVER['HTTP_X_TWOFA_CSRF'] ?? '');
        if (!ilTwoFactorAuthPlugin::verifyPostCsrfToken($csrfHeader)) {
            $this->sendJson(['ok' => false, 'error' => $this->txt('err_invalid_code')], 403);
            return;
        }

        if (!$this->repo->isWebAuthnAllowed() || !$this->webAuthnService->isLibraryAvailable()) {
            $this->sendJson(['ok' => false, 'error' => $this->txt('webauthn_unavailable')], 403);
            return;
        }

        $userId = (int) $this->user->getId();
        $lockRemaining = $this->repo->isLockedOut($userId);
        if ($lockRemaining > 0) {
            $this->sendJson(['ok' => false, 'error' => sprintf($this->txt('err_locked_out'), $lockRemaining)], 429);
            return;
        }

        try {
            $payload = $this->readJsonBody();
            $ok = $this->webAuthnService->verifyAuthentication($userId, $payload);
            if ($ok) {
                $this->repo->unlockUser($userId);
                $remember = (bool) ($payload['rememberDevice'] ?? false);

                ilSession::clear(ilTwoFactorAuthUIHookGUI::SESSION_FAILED_NOTIFIED);
                ilSession::set(ilTwoFactorAuthUIHookGUI::SESSION_LOGIN_NOTIFIED_UID, $userId);
                ilSession::set(ilTwoFactorAuthUIHookGUI::SESSION_LOGIN_NOTIFIED_SID, session_id());
                $this->notificationService->sendUserLoginAlert($userId, 'login_success');

                $this->markSessionVerified($userId);
                $days = $this->repo->getTrustedDeviceDays();
                if ($remember && $days > 0) {
                    $this->deviceService->trustCurrentDevice($userId, $days);
                }

                $target = (string) ilSession::get(ilTwoFactorAuthUIHookGUI::SESSION_REDIRECT_TARGET);
                ilSession::clear(ilTwoFactorAuthUIHookGUI::SESSION_REDIRECT_TARGET);
                $redirectUrl = ($target !== '' && !str_starts_with($target, '//') && !str_contains($target, '://'))
                    ? $target
                    : 'ilias.php?baseClass=ilDashboardGUI';

                $this->sendJson(['ok' => true, 'redirect' => $redirectUrl]);
                return;
            }
        } catch (Throwable $e) {
            global $DIC;
            $DIC->logger()->root()->warning('2FA WebAuthn authVerify error: ' . $e->getMessage());
        }

        if (!ilSession::get(ilTwoFactorAuthUIHookGUI::SESSION_FAILED_NOTIFIED)) {
            ilSession::set(ilTwoFactorAuthUIHookGUI::SESSION_FAILED_NOTIFIED, true);
            $this->notificationService->sendUserLoginAlert($userId, 'login_failed_2fa');
        }
        if ($this->repo->recordFailedAttempt($userId)) {
            $this->notificationService->handleSecurityEvent($userId, 'locked_out', [
                'seconds' => $this->repo->getLockoutSeconds(),
            ]);
        }
        $this->sendJson(['ok' => false, 'error' => $this->txt('err_invalid_code')], 401);
    }

    public function deleteWebAuthnKey(): void
    {
        if (!ilTwoFactorAuthPlugin::verifyPostCsrfToken()) {
            $this->tpl->setOnScreenMessage('failure', $this->txt('err_invalid_code'), true);
            $this->ctrl->redirect($this, 'showSettings');
            return;
        }

        global $DIC;
        $userId = (int) $this->user->getId();
        $keyId = 0;
        if ($DIC->http()->wrapper()->post()->has('wkey_id')) {
            $keyId = $DIC->http()->wrapper()->post()->retrieve('wkey_id', $DIC->refinery()->kindlyTo()->int());
        } elseif ($DIC->http()->wrapper()->query()->has('wkey_id')) {
            $keyId = $DIC->http()->wrapper()->query()->retrieve('wkey_id', $DIC->refinery()->kindlyTo()->int());
        }

        if ($keyId > 0) {
            $totpEnabled = $this->repo->isTwoFactorEnabledForUser($userId);
            $count = $this->webAuthnService->countCredentialsForUser($userId);

            if (!$totpEnabled && $count <= 1 && $this->repo->isMandatoryForUser($userId, $this->user)) {
                $this->tpl->setOnScreenMessage('failure', $this->txt('err_mandatory_cannot_disable'), true);
                $this->ctrl->redirect($this, 'showSettings');
                return;
            }

            if ($totpEnabled) {
                $lockRemaining = $this->repo->isLockedOut($userId);
                if ($lockRemaining > 0) {
                    $this->tpl->setOnScreenMessage('failure', sprintf($this->txt('err_locked_out'), $lockRemaining), true);
                    $this->ctrl->redirect($this, 'showSettings');
                    return;
                }

                if (!$DIC->http()->wrapper()->post()->has('totp_code')) {
                    $this->tpl->loadStandardTemplate();
                    $this->tpl->setTitle($this->txt('webauthn_delete_btn'));
                    $form = $this->buildTotpConfirmForm(
                        'deleteWebAuthnKey',
                        $this->txt('webauthn_delete_btn'),
                        [
                            'wkey_id' => (string) $keyId,
                            'twofa_csrf' => ilTwoFactorAuthPlugin::getCsrfToken(),
                        ]
                    );
                    $backUrl = $this->ctrl->getLinkTarget($this, 'showSettings');
                    $this->tpl->setContent(
                        $form->getHTML() . sprintf(
                            '<p style="margin-top:12px;"><a href="%s">&larr; %s</a></p>',
                            htmlspecialchars($backUrl, ENT_QUOTES, 'UTF-8'),
                            htmlspecialchars($this->txt('back_to_settings'), ENT_QUOTES, 'UTF-8')
                        )
                    );
                    $this->tpl->printToStdout();
                    return;
                }

                $form = $this->buildTotpConfirmForm(
                    'deleteWebAuthnKey',
                    $this->txt('webauthn_delete_btn'),
                    [
                        'wkey_id' => (string) $keyId,
                        'twofa_csrf' => ilTwoFactorAuthPlugin::getCsrfToken(),
                    ]
                );
                if (!$form->checkInput() || !$this->verifyCurrentUserTotp($userId, (string) $form->getInput('totp_code'))) {
                    if ($this->repo->recordFailedAttempt($userId)) {
                        $this->notificationService->handleSecurityEvent($userId, 'locked_out', [
                            'seconds' => $this->repo->getLockoutSeconds(),
                        ]);
                    }
                    $this->tpl->setOnScreenMessage('failure', $this->txt('err_invalid_code'), true);
                    $this->ctrl->redirect($this, 'showSettings');
                    return;
                }
            }

            $deviceLabel = $this->webAuthnService->getCredentialLabel($userId, $keyId);
            $this->webAuthnService->deleteCredential($userId, $keyId);
            if (!$totpEnabled && $count <= 1) {
                $this->repo->disableUserTotp($userId);
                $this->deviceService->revokeAllForUser($userId);
                $this->notificationService->writeSecurityLog($userId, 'webauthn_deleted', ['device' => $deviceLabel]);
                $this->notificationService->handleSecurityEvent($userId, 'disabled');
                ilSession::clear(ilTwoFactorAuthUIHookGUI::SESSION_VERIFIED_UID);
                ilSession::clear(ilTwoFactorAuthUIHookGUI::SESSION_VERIFIED_SID);
            } else {
                $this->notificationService->handleSecurityEvent($userId, 'webauthn_deleted', ['device' => $deviceLabel]);
            }
            $this->tpl->setOnScreenMessage('success', $this->txt('msg_webauthn_deleted'), true);
        }

        $this->ctrl->redirect($this, 'showSettings');
    }

    private function buildNotificationForm(int $userId): ilPropertyFormGUI
    {
        $prefs = $this->repo->getUserNotificationPrefs($userId);

        $form = new ilPropertyFormGUI();
        $form->setFormAction($this->ctrl->getFormAction($this, 'saveNotificationSettings'));
        $form->setTitle($this->txt('notify_form_title'));

        $onSuccess = new ilCheckboxInputGUI($this->txt('notify_login_success_label'), 'notify_login_success');
        $onSuccess->setInfo($this->txt('notify_login_success_info'));
        $onSuccess->setChecked($prefs['notify_login_success']);
        $form->addItem($onSuccess);

        $onFailed = new ilCheckboxInputGUI($this->txt('notify_login_failed_label'), 'notify_login_failed');
        $onFailed->setInfo($this->txt('notify_login_failed_info'));
        $onFailed->setChecked($prefs['notify_login_failed']);
        $form->addItem($onFailed);

        $form->addCommandButton('saveNotificationSettings', $this->txt('notify_save_btn'));
        return $form;
    }

    private function renderTrustedDevicesSection(int $userId): string
    {
        $days = $this->repo->getTrustedDeviceDays();
        $devices = $this->deviceService->getActiveDevicesForUser($userId);
        if ($days <= 0 && $devices === []) {
            return '';
        }

        $html = '<hr /><h4>' . htmlspecialchars($this->txt('trusted_devices_title'), ENT_QUOTES, 'UTF-8') . '</h4>';
        if ($devices === []) {
            return $html . '<p>' . htmlspecialchars($this->txt('trusted_devices_empty'), ENT_QUOTES, 'UTF-8') . '</p>';
        }

        $html .= '<table class="table table-striped table-bordered"><thead><tr>'
            . '<th>' . htmlspecialchars($this->txt('dev_col_browser'), ENT_QUOTES, 'UTF-8') . '</th>'
            . '<th>' . htmlspecialchars($this->txt('dev_col_ip'), ENT_QUOTES, 'UTF-8') . '</th>'
            . '<th>' . htmlspecialchars($this->txt('dev_col_expires'), ENT_QUOTES, 'UTF-8') . '</th>'
            . '<th>' . htmlspecialchars($this->txt('dev_col_action'), ENT_QUOTES, 'UTF-8') . '</th>'
            . '</tr></thead><tbody>';

        $revokeActionUrl = $this->ctrl->getFormAction($this, 'revokeDevice');
        foreach ($devices as $dev) {
            $badge = $this->deviceService->isCurrentBrowserDevice((string) $dev['selector'])
                ? ' <span class="label label-info">' . htmlspecialchars($this->txt('dev_current_badge'), ENT_QUOTES, 'UTF-8') . '</span>'
                : '';

            $revokeBtn = ilTwoFactorAuthPlugin::renderPostActionButton(
                $revokeActionUrl,
                $this->txt('dev_revoke_btn'),
                'btn btn-default btn-xs',
                null,
                ['dev_id' => (string) (int) $dev['id']]
            );

            $html .= sprintf(
                '<tr><td>%s%s</td><td>%s</td><td>%s</td><td>%s</td></tr>',
                htmlspecialchars(substr((string) $dev['user_agent'], 0, 90), ENT_QUOTES, 'UTF-8'),
                $badge,
                htmlspecialchars((string) $dev['ip_address'], ENT_QUOTES, 'UTF-8'),
                date('Y-m-d H:i', (int) $dev['expires_at']),
                $revokeBtn
            );
        }

        $revokeAllBtn = ilTwoFactorAuthPlugin::renderPostActionButton(
            $this->ctrl->getFormAction($this, 'revokeAllDevices'),
            $this->txt('dev_revoke_all_btn'),
            'btn btn-warning btn-sm'
        );

        return $html . '</tbody></table><p>' . $revokeAllBtn . '</p>';
    }

    private function buildChallengeForm(): ilPropertyFormGUI
    {
        $form = new ilPropertyFormGUI();
        $form->setFormAction($this->ctrl->getFormAction($this, 'verifyChallenge'));
        $form->setTitle($this->txt('challenge_form_title'));

        $codeInput = new ilTextInputGUI($this->txt('otp_code_label'), 'otp_code');
        $codeInput->setRequired(true);
        $codeInput->setInfo($this->txt('otp_code_info'));
        $form->addItem($codeInput);

        $days = $this->repo->getTrustedDeviceDays();
        if ($days > 0) {
            $form->addItem(new ilCheckboxInputGUI(sprintf($this->txt('remember_device_label'), $days), 'remember_device'));
        }

        $form->addCommandButton('verifyChallenge', $this->txt('verify_btn'));
        return $form;
    }

    private function buildSetupForm(): ilPropertyFormGUI
    {
        $form = new ilPropertyFormGUI();
        $form->setFormAction($this->ctrl->getFormAction($this, 'confirmSetup'));
        $form->setTitle($this->txt('setup_confirm_title'));

        $codeInput = new ilTextInputGUI($this->txt('totp_code_label'), 'totp_code');
        $codeInput->setRequired(true);
        $codeInput->setMaxLength(6);
        $form->addItem($codeInput);

        $form->addCommandButton('confirmSetup', $this->txt('confirm_setup_btn'));
        return $form;
    }

    /**
     * @param array<string, string> $hiddenFields
     */
    private function buildTotpConfirmForm(string $cmd, string $btnLabel, array $hiddenFields = []): ilPropertyFormGUI
    {
        $form = new ilPropertyFormGUI();
        $form->setFormAction($this->ctrl->getFormAction($this, $cmd));
        $form->setTitle($this->txt('totp_confirm_title'));

        foreach ($hiddenFields as $name => $value) {
            $hidden = new ilHiddenInputGUI((string) $name);
            $hidden->setValue((string) $value);
            $form->addItem($hidden);
        }

        $codeInput = new ilTextInputGUI($this->txt('totp_code_label'), 'totp_code');
        $codeInput->setRequired(true);
        $codeInput->setMaxLength(6);
        $form->addItem($codeInput);

        $form->addCommandButton($cmd, $btnLabel);
        return $form;
    }

    private function sendJson(array $data, int $statusCode = 200): void
    {
        while (ob_get_level() > 0) {
            ob_end_clean();
        }
        http_response_code($statusCode);
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode($data, JSON_THROW_ON_ERROR);
        exit;
    }

    /**
     * @return array<string, mixed>
     */
    private function readJsonBody(): array
    {
        $raw = (string) file_get_contents('php://input', false, null, 0, 65536);
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? $decoded : [];
    }

    private function renderWebAuthnAuthBlock(): string
    {
        if (!$this->webAuthnService->isSecureOrigin() || !$this->webAuthnService->isLibraryAvailable()) {
            return '';
        }

        $optUrl = $this->ctrl->getLinkTarget($this, 'webauthnAuthOptions', '', false, false);
        $verUrl = $this->ctrl->getLinkTarget($this, 'webauthnAuthVerify', '', false, false);
        $jsonFlags = JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP | JSON_THROW_ON_ERROR;

        $this->tpl->addOnLoadCode(sprintf(<<<'JS'
(function () {
    var btn = document.getElementById('twofa-webauthn-login-btn');
    var status = document.getElementById('twofa-webauthn-login-status');
    var csrfToken = %s;
    if (!btn || !window.PublicKeyCredential || !navigator.credentials) {
        if (btn) { btn.style.display = 'none'; }
        return;
    }
    function b64urlToBuf(b64url) {
        var pad = b64url.length %% 4 === 0 ? '' : '='.repeat(4 - (b64url.length %% 4));
        var b64 = (b64url + pad).replace(/-/g, '+').replace(/_/g, '/');
        var bin = atob(b64);
        var bytes = new Uint8Array(bin.length);
        for (var i = 0; i < bin.length; i++) { bytes[i] = bin.charCodeAt(i); }
        return bytes.buffer;
    }
    function bufToB64url(buf) {
        var bytes = new Uint8Array(buf);
        var bin = '';
        for (var i = 0; i < bytes.byteLength; i++) { bin += String.fromCharCode(bytes[i]); }
        return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }
    btn.addEventListener('click', function () {
        btn.disabled = true;
        status.textContent = '';
        fetch(%s, {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'X-TwoFA-CSRF': csrfToken }
        })
            .then(function (r) { return r.json(); })
            .then(function (res) {
                if (!res.ok) { throw new Error(res.error || 'Error'); }
                var pk = res.publicKey;
                pk.challenge = b64urlToBuf(pk.challenge);
                if (Array.isArray(pk.allowCredentials)) {
                    pk.allowCredentials = pk.allowCredentials.map(function (c) {
                        c.id = b64urlToBuf(c.id);
                        return c;
                    });
                }
                return navigator.credentials.get({ publicKey: pk });
            })
            .then(function (cred) {
                var remBox = document.querySelector('input[name="remember_device"]');
                return fetch(%s, {
                    method: 'POST',
                    credentials: 'same-origin',
                    headers: {
                        'Content-Type': 'application/json',
                        'X-TwoFA-CSRF': csrfToken
                    },
                    body: JSON.stringify({
                        id: bufToB64url(cred.rawId),
                        clientDataJSON: bufToB64url(cred.response.clientDataJSON),
                        authenticatorData: bufToB64url(cred.response.authenticatorData),
                        signature: bufToB64url(cred.response.signature),
                        rememberDevice: remBox ? !!remBox.checked : false
                    })
                });
            })
            .then(function (r) { return r.json(); })
            .then(function (res) {
                if (!res.ok) { throw new Error(res.error || 'Verification failed'); }
                window.location.href = res.redirect;
            })
            .catch(function (err) {
                btn.disabled = false;
                status.textContent = err && err.message ? err.message : 'WebAuthn error';
            });
    });
})();
JS,
            json_encode(ilTwoFactorAuthPlugin::getCsrfToken(), $jsonFlags),
            json_encode($optUrl, $jsonFlags),
            json_encode($verUrl, $jsonFlags)
        ));

        return sprintf(
            '<div class="panel panel-primary"><div class="panel-heading"><h3 class="panel-title">%s</h3></div>'
            . '<div class="panel-body">'
            . '<p>%s</p>'
            . '<button type="button" id="twofa-webauthn-login-btn" class="btn btn-primary">%s</button>'
            . '<div id="twofa-webauthn-login-status" class="text-danger" style="margin-top:8px;"></div>'
            . '</div></div>',
            htmlspecialchars($this->txt('webauthn_login_title'), ENT_QUOTES, 'UTF-8'),
            htmlspecialchars($this->txt('webauthn_login_desc'), ENT_QUOTES, 'UTF-8'),
            htmlspecialchars($this->txt('webauthn_login_btn'), ENT_QUOTES, 'UTF-8')
        );
    }

    private function renderWebAuthnSection(int $userId, bool $showList = true): string
    {
        if (!$this->repo->isWebAuthnAllowed() || !$this->webAuthnService->isLibraryAvailable()) {
            return '';
        }

        $html = '<div class="panel panel-default"><div class="panel-heading"><h3 class="panel-title">'
            . htmlspecialchars($this->txt('webauthn_section_title'), ENT_QUOTES, 'UTF-8')
            . '</h3></div><div class="panel-body">';

        if (!$this->webAuthnService->isSecureOrigin()) {
            return $html . '<div class="alert alert-warning">'
                . htmlspecialchars($this->txt('webauthn_https_required'), ENT_QUOTES, 'UTF-8')
                . '</div></div></div>';
        }

        if ($showList) {
            $creds = $this->webAuthnService->getCredentialsForUser($userId);
            if ($creds !== []) {
                $html .= '<table class="table table-striped table-bordered"><thead><tr>'
                    . '<th>' . htmlspecialchars($this->txt('webauthn_col_device'), ENT_QUOTES, 'UTF-8') . '</th>'
                    . '<th>' . htmlspecialchars($this->txt('webauthn_col_created'), ENT_QUOTES, 'UTF-8') . '</th>'
                    . '<th>' . htmlspecialchars($this->txt('dev_col_action'), ENT_QUOTES, 'UTF-8') . '</th>'
                    . '</tr></thead><tbody>';

                $delActionUrl = $this->ctrl->getFormAction($this, 'deleteWebAuthnKey');
                foreach ($creds as $c) {
                    $delBtn = ilTwoFactorAuthPlugin::renderPostActionButton(
                        $delActionUrl,
                        $this->txt('webauthn_delete_btn'),
                        'btn btn-danger btn-xs',
                        null,
                        ['wkey_id' => (string) (int) $c['id']]
                    );

                    $html .= sprintf(
                        '<tr><td>%s</td><td>%s</td><td>%s</td></tr>',
                        htmlspecialchars((string) $c['device_label'], ENT_QUOTES, 'UTF-8'),
                        date('Y-m-d H:i', (int) $c['created_at']),
                        $delBtn
                    );
                }
                $html .= '</tbody></table>';
            }
        }

        $optUrl = $this->ctrl->getLinkTarget($this, 'webauthnRegOptions', '', false, false);
        $verUrl = $this->ctrl->getLinkTarget($this, 'webauthnRegVerify', '', false, false);
        $jsonFlags = JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP | JSON_THROW_ON_ERROR;

        $html .= sprintf(
            '<p>%s</p>'
            . '<div class="form-inline">'
            . '<input type="text" id="twofa-webauthn-label" class="form-control" style="margin-right:8px;" placeholder="%s" maxlength="100" />'
            . '<button type="button" id="twofa-webauthn-reg-btn" class="btn btn-primary">%s</button>'
            . '</div>'
            . '<div id="twofa-webauthn-reg-status" class="text-danger" style="margin-top:8px;"></div>'
            . '</div></div>',
            htmlspecialchars($this->txt('webauthn_reg_desc'), ENT_QUOTES, 'UTF-8'),
            htmlspecialchars($this->txt('webauthn_label_placeholder'), ENT_QUOTES, 'UTF-8'),
            htmlspecialchars($this->txt('webauthn_reg_btn'), ENT_QUOTES, 'UTF-8')
        );

        $this->tpl->addOnLoadCode(sprintf(<<<'JS'
(function () {
    var btn = document.getElementById('twofa-webauthn-reg-btn');
    var labelInput = document.getElementById('twofa-webauthn-label');
    var status = document.getElementById('twofa-webauthn-reg-status');
    var csrfToken = %s;
    if (!btn || !window.PublicKeyCredential || !navigator.credentials) {
        if (btn) { btn.disabled = true; }
        return;
    }
    function b64urlToBuf(b64url) {
        var pad = b64url.length %% 4 === 0 ? '' : '='.repeat(4 - (b64url.length %% 4));
        var b64 = (b64url + pad).replace(/-/g, '+').replace(/_/g, '/');
        var bin = atob(b64);
        var bytes = new Uint8Array(bin.length);
        for (var i = 0; i < bin.length; i++) { bytes[i] = bin.charCodeAt(i); }
        return bytes.buffer;
    }
    function bufToB64url(buf) {
        var bytes = new Uint8Array(buf);
        var bin = '';
        for (var i = 0; i < bytes.byteLength; i++) { bin += String.fromCharCode(bytes[i]); }
        return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }
    btn.addEventListener('click', function () {
        btn.disabled = true;
        status.textContent = '';
        fetch(%s, {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'X-TwoFA-CSRF': csrfToken }
        })
            .then(function (r) { return r.json(); })
            .then(function (res) {
                if (!res.ok) { throw new Error(res.error || 'Error'); }
                var pk = res.publicKey;
                pk.challenge = b64urlToBuf(pk.challenge);
                pk.user.id = b64urlToBuf(pk.user.id);
                if (Array.isArray(pk.excludeCredentials)) {
                    pk.excludeCredentials = pk.excludeCredentials.map(function (c) {
                        c.id = b64urlToBuf(c.id);
                        return c;
                    });
                }
                return navigator.credentials.create({ publicKey: pk });
            })
            .then(function (cred) {
                return fetch(%s, {
                    method: 'POST',
                    credentials: 'same-origin',
                    headers: {
                        'Content-Type': 'application/json',
                        'X-TwoFA-CSRF': csrfToken
                    },
                    body: JSON.stringify({
                        id: cred.id,
                        clientDataJSON: bufToB64url(cred.response.clientDataJSON),
                        attestationObject: bufToB64url(cred.response.attestationObject),
                        deviceLabel: labelInput ? labelInput.value : ''
                    })
                });
            })
            .then(function (r) { return r.json(); })
            .then(function (res) {
                if (!res.ok) { throw new Error(res.error || 'Registration failed'); }
                window.location.href = res.redirect;
            })
            .catch(function (err) {
                btn.disabled = false;
                status.textContent = err && err.message ? err.message : 'WebAuthn error';
            });
    });
})();
JS,
            json_encode(ilTwoFactorAuthPlugin::getCsrfToken(), $jsonFlags),
            json_encode($optUrl, $jsonFlags),
            json_encode($verUrl, $jsonFlags)
        ));

        return $html;
    }

    private function verifyCurrentUserTotp(int $userId, string $code): bool
    {
        $rec = $this->repo->getUserRecord($userId);
        $secret = $this->repo->getDecryptedSecret($userId);
        if ($rec === null || $secret === null) {
            return false;
        }
        $timestep = $this->totp->verifyCode($secret, $code, (int) $rec['last_timestep']);
        if ($timestep === null) {
            return false;
        }
        $this->repo->updateLastTimestepAndResetFailures($userId, $timestep);
        return true;
    }

    private function completeVerification(int $userId, bool $rememberDevice): void
    {
        ilSession::clear(ilTwoFactorAuthUIHookGUI::SESSION_FAILED_NOTIFIED);
        ilSession::set(ilTwoFactorAuthUIHookGUI::SESSION_LOGIN_NOTIFIED_UID, $userId);
        ilSession::set(ilTwoFactorAuthUIHookGUI::SESSION_LOGIN_NOTIFIED_SID, session_id());
        $this->notificationService->sendUserLoginAlert($userId, 'login_success');

        $this->markSessionVerified($userId);
        $days = $this->repo->getTrustedDeviceDays();
        if ($rememberDevice && $days > 0) {
            $this->deviceService->trustCurrentDevice($userId, $days);
        }

        $target = (string) ilSession::get(ilTwoFactorAuthUIHookGUI::SESSION_REDIRECT_TARGET);
        ilSession::clear(ilTwoFactorAuthUIHookGUI::SESSION_REDIRECT_TARGET);
        if ($target !== '' && !str_starts_with($target, '//') && !str_contains($target, '://')) {
            $this->ctrl->redirectToURL($target);
            return;
        }

        $this->ctrl->redirectToURL('ilias.php?baseClass=ilDashboardGUI');
    }

    private function markSessionVerified(int $userId): void
    {
        ilSession::set(ilTwoFactorAuthUIHookGUI::SESSION_VERIFIED_UID, $userId);
        ilSession::set(ilTwoFactorAuthUIHookGUI::SESSION_VERIFIED_SID, session_id());
    }

    private function isSessionVerified(int $userId): bool
    {
        $verifiedSid = (string) ilSession::get(ilTwoFactorAuthUIHookGUI::SESSION_VERIFIED_SID);
        return (int) ilSession::get(ilTwoFactorAuthUIHookGUI::SESSION_VERIFIED_UID) === $userId
            && $verifiedSid !== ''
            && hash_equals($verifiedSid, session_id());
    }

    private function txt(string $key): string
    {
        return ilTwoFactorAuthPlugin::translate($this->plugin, $key);
    }
}