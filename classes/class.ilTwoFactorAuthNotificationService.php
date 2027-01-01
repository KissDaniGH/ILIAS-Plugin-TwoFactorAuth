<?php

declare(strict_types=1);

class ilTwoFactorAuthNotificationService
{
    private \ILIAS\DI\Container $dic;
    private ilPlugin $plugin;
    private ilTwoFactorAuthRepository $repo;

    public function __construct(\ILIAS\DI\Container $dic, ilPlugin $plugin, ilTwoFactorAuthRepository $repo)
    {
        $this->dic = $dic;
        $this->plugin = $plugin;
        $this->repo = $repo;
    }

    public static function fromContainer(\ILIAS\DI\Container $dic, ilPlugin $plugin, ilTwoFactorAuthRepository $repo): self
    {
        return new self($dic, $plugin, $repo);
    }

    public function canSendExternalMail(): bool
    {
        return (bool) $this->dic->settings()->get('mail_allow_external', '0');
    }

    public function sendRawMail(string $recipient, string $subject, string $body, ?string &$error = null): bool
    {
        $recipient = trim($recipient);
        if ($recipient === '' || !$this->canSendExternalMail()) {
            return false;
        }

        $body = str_replace(['\r\n', '\n'], ["\n", "\n"], $body);

        try {
            $senderFactory = $this->dic->offsetExists('mail.mime.sender.factory')
                ? $this->dic['mail.mime.sender.factory']
                : new ilMailMimeSenderFactory($this->dic->settings());

            $mmail = new ilMimeMail();
            $mmail->From($senderFactory->system());
            $mmail->To($recipient);
            $mmail->Subject($subject);
            $mmail->Body($body);

            return $mmail->Send() !== false;
        } catch (Throwable $e) {
            $error = $e->getMessage();
            $this->dic->logger()->root()->error('2FA Mail send failed: ' . $e->getMessage());
            return false;
        }
    }

    /**
     * @param array<string, scalar> $context
     */
    public function handleSecurityEvent(int $userId, string $eventType, array $context = []): void
    {
        $this->writeSecurityLog($userId, $eventType, $context);
        $this->sendSecurityAlert($userId, $eventType, $context);
    }

    /**
     * @param array<string, scalar> $context
     */
    public function writeSecurityLog(int $userId, string $eventType, array $context = []): void
    {
        if (!$this->repo->isFileLoggingEnabled()) {
            return;
        }

        $logPath = $this->repo->getLogFilePath();
        if ($logPath === '' || str_contains($logPath, "\0") || is_dir($logPath)) {
            return;
        }

        $login = $this->sanitizeLogValue((string) ilObjUser::_lookupLogin($userId));
        $ip = $this->sanitizeLogValue((string) ($_SERVER['REMOTE_ADDR'] ?? '-'));
        $event = $this->sanitizeLogValue($eventType);
        $actorId = isset($this->dic['ilUser']) ? (int) $this->dic->user()->getId() : 0;

        $parts = [
            '[' . date('c') . ']',
            '[twofa]',
            'event=' . $event,
            'usr_id=' . $userId,
            'login="' . $login . '"',
            'ip="' . $ip . '"',
        ];

        if ($eventType === 'recovery_used' && isset($context['remaining'])) {
            $parts[] = 'remaining=' . (int) $context['remaining'];
        } elseif ($eventType === 'recovery_regenerated' && isset($context['count'])) {
            $parts[] = 'count=' . (int) $context['count'];
        } elseif ($eventType === 'locked_out' && isset($context['seconds'])) {
            $parts[] = 'seconds=' . (int) $context['seconds'];
        } elseif (in_array($eventType, ['admin_reset', 'admin_unlocked'], true) && $actorId > 0) {
            $parts[] = 'actor_usr_id=' . $actorId;
        } elseif ($eventType === 'bypass_generated') {
            if ($actorId > 0) {
                $parts[] = 'actor_usr_id=' . $actorId;
            }
            if (isset($context['ttl'])) {
                $parts[] = 'ttl=' . (int) $context['ttl'];
            }
        } elseif ($eventType === 'config_changed') {
            if (isset($context['enabled'])) {
                $parts[] = 'enabled=' . (int) $context['enabled'];
            }
            if (isset($context['mode'])) {
                $parts[] = 'mode="' . $this->sanitizeLogValue((string) $context['mode']) . '"';
            }
        } elseif (in_array($eventType, ['webauthn_added', 'webauthn_deleted'], true) && isset($context['device'])) {
            $parts[] = 'device="' . $this->sanitizeLogValue((string) $context['device']) . '"';
        }

        $line = implode(' ', $parts) . PHP_EOL;

        try {
            $written = @file_put_contents($logPath, $line, FILE_APPEND | LOCK_EX);
            if ($written === false) {
                $this->dic->logger()->root()->warning('2FA failed to write security log file: ' . $logPath);
            }
        } catch (Throwable $e) {
            $this->dic->logger()->root()->warning('2FA security log exception: ' . $e->getMessage());
        }
    }

    /**
     * @param array<string, scalar> $context
     */
    public function sendSecurityAlert(int $userId, string $eventType, array $context = []): void
    {
        if (!$this->repo->isSecurityEmailsEnabled() || !$this->canSendExternalMail()) {
            return;
        }

        $recipient = trim((string) ilObjUser::_lookupEmail($userId));
        if ($recipient === '') {
            return;
        }

        $replacements = [
            '{login}' => (string) ilObjUser::_lookupLogin($userId),
            '{time}' => date('Y-m-d H:i:s'),
            '{ip}' => (string) ($_SERVER['REMOTE_ADDR'] ?? '-'),
            '{remaining}' => (string) ($context['remaining'] ?? '0'),
            '{count}' => (string) ($context['count'] ?? '8'),
            '{seconds}' => (string) ($context['seconds'] ?? '0'),
            '{device}' => (string) ($context['device'] ?? '-'),
        ];

        [$subjectKey, $bodyKey] = match ($eventType) {
            'enabled' => ['sec_mail_enabled_subject', 'sec_mail_enabled_body'],
            'disabled' => ['sec_mail_disabled_subject', 'sec_mail_disabled_body'],
            'recovery_used' => ['sec_mail_recovery_subject', 'sec_mail_recovery_body'],
            'recovery_regenerated' => ['sec_mail_recovery_regen_subject', 'sec_mail_recovery_regen_body'],
            'locked_out' => ['sec_mail_locked_subject', 'sec_mail_locked_body'],
            'admin_reset' => ['sec_mail_admin_reset_subject', 'sec_mail_admin_reset_body'],
            'webauthn_added' => ['sec_mail_webauthn_added_subject', 'sec_mail_webauthn_added_body'],
            'webauthn_deleted' => ['sec_mail_webauthn_deleted_subject', 'sec_mail_webauthn_deleted_body'],
            'bypass_used' => ['sec_mail_bypass_used_subject', 'sec_mail_bypass_used_body'],
            default => ['', ''],
        };

        if ($subjectKey === '') {
            return;
        }

        $this->sendRawMail($recipient, $this->txt($subjectKey), strtr($this->txt($bodyKey), $replacements));
    }

    public function sendUserLoginAlert(int $userId, string $eventType): void
    {
        if (!$this->canSendExternalMail()) {
            return;
        }

        $prefs = $this->repo->getUserNotificationPrefs($userId);
        if ($eventType === 'login_success' && !$prefs['notify_login_success']) {
            return;
        }
        if ($eventType === 'login_failed_2fa' && !$prefs['notify_login_failed']) {
            return;
        }

        $recipient = trim((string) ilObjUser::_lookupEmail($userId));
        if ($recipient === '') {
            return;
        }

        $replacements = [
            '{login}' => (string) ilObjUser::_lookupLogin($userId),
            '{time}' => date('Y-m-d H:i:s'),
            '{ip}' => (string) ($_SERVER['REMOTE_ADDR'] ?? '-'),
            '{browser}' => substr((string) ($_SERVER['HTTP_USER_AGENT'] ?? '-'), 0, 120),
        ];

        [$subjectKey, $bodyKey] = match ($eventType) {
            'login_success' => ['login_mail_success_subject', 'login_mail_success_body'],
            'login_failed_2fa' => ['login_mail_failed_subject', 'login_mail_failed_body'],
            default => ['', ''],
        };

        if ($subjectKey === '') {
            return;
        }

        $this->sendRawMail($recipient, $this->txt($subjectKey), strtr($this->txt($bodyKey), $replacements));
    }

    private function sanitizeLogValue(string $value): string
    {
        return str_replace(["\r", "\n", "\t", "\0", '"', '<', '>'], [' ', ' ', ' ', '', "'", '', ''], trim($value));
    }

    private function txt(string $key): string
    {
        return ilTwoFactorAuthPlugin::translate($this->plugin, $key);
    }
}
