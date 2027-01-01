<?php

declare(strict_types=1);

class ilTwoFactorAuthDeviceService
{
    public const COOKIE_NAME = 'ilias_twofa_trust';

    private ilDBInterface $db;

    public function __construct(ilDBInterface $db)
    {
        $this->db = $db;
    }

    public function trustCurrentDevice(int $userId, int $days): void
    {
        if ($days <= 0) {
            return;
        }

        $selector = bin2hex(random_bytes(12));
        $validator = bin2hex(random_bytes(32));
        $tokenHash = hash('sha256', $validator);

        $now = time();
        $expiresAt = $now + ($days * 86400);
        $ua = substr((string) ($_SERVER['HTTP_USER_AGENT'] ?? 'Unknown browser'), 0, 250);
        $ip = substr((string) ($_SERVER['REMOTE_ADDR'] ?? ''), 0, 64);

        $id = $this->db->nextId('ui_uihk_twofa_dev');
        $this->db->insert('ui_uihk_twofa_dev', [
            'id' => ['integer', $id],
            'usr_id' => ['integer', $userId],
            'selector' => ['text', $selector],
            'token_hash' => ['text', $tokenHash],
            'user_agent' => ['text', $ua],
            'ip_address' => ['text', $ip],
            'expires_at' => ['integer', $expiresAt],
            'created_at' => ['integer', $now],
        ]);

        $this->setCookieValue($selector . ':' . $validator, $expiresAt);
    }

    public function verifyCurrentRequest(int $userId): bool
    {
        $rawCookie = (string) ($_COOKIE[self::COOKIE_NAME] ?? '');
        if ($rawCookie === '' || !str_contains($rawCookie, ':')) {
            return false;
        }

        [$selector, $validator] = explode(':', $rawCookie, 2);
        if (!preg_match('/^[a-f0-9]{24}$/', $selector) || !preg_match('/^[a-f0-9]{64}$/', $validator)) {
            $this->clearCookie();
            return false;
        }

        $res = $this->db->queryF(
            'SELECT id, usr_id, token_hash, expires_at FROM ui_uihk_twofa_dev WHERE selector = %s',
            ['text'],
            [$selector]
        );
        $row = $this->db->fetchAssoc($res);
        if (!is_array($row)) {
            $this->clearCookie();
            return false;
        }

        if ((int) $row['usr_id'] !== $userId || (int) $row['expires_at'] < time()) {
            if ((int) $row['expires_at'] < time()) {
                $this->revokeDevice($userId, (int) $row['id']);
            }
            $this->clearCookie();
            return false;
        }

        $calcHash = hash('sha256', $validator);
        if (!hash_equals((string) $row['token_hash'], $calcHash)) {
            $this->revokeDevice($userId, (int) $row['id']);
            $this->clearCookie();
            return false;
        }

					   
        $newValidator = bin2hex(random_bytes(32));
        $this->db->update(
            'ui_uihk_twofa_dev',
            ['token_hash' => ['text', hash('sha256', $newValidator)]],
            ['id' => ['integer', (int) $row['id']]]
        );
        $this->setCookieValue($selector . ':' . $newValidator, (int) $row['expires_at']);

        return true;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function getActiveDevicesForUser(int $userId): array
    {
        $this->db->manipulateF(
            'DELETE FROM ui_uihk_twofa_dev WHERE usr_id = %s AND expires_at < %s',
            ['integer', 'integer'],
            [$userId, time()]
        );

        $res = $this->db->queryF(
            'SELECT id, selector, user_agent, ip_address, expires_at, created_at '
            . 'FROM ui_uihk_twofa_dev WHERE usr_id = %s ORDER BY created_at DESC',
            ['integer'],
            [$userId]
        );

        $devices = [];
        while ($row = $this->db->fetchAssoc($res)) {
            $devices[] = $row;
        }
        return $devices;
    }

    public function revokeDevice(int $userId, int $deviceId): void
    {
        $this->db->manipulateF(
            'DELETE FROM ui_uihk_twofa_dev WHERE id = %s AND usr_id = %s',
            ['integer', 'integer'],
            [$deviceId, $userId]
        );
    }

    public function revokeAllForUser(int $userId): void
    {
        $this->db->manipulateF(
            'DELETE FROM ui_uihk_twofa_dev WHERE usr_id = %s',
            ['integer'],
            [$userId]
        );
        $this->clearCookie();
    }

    public function isCurrentBrowserDevice(string $selector): bool
    {
        $rawCookie = (string) ($_COOKIE[self::COOKIE_NAME] ?? '');
        if ($rawCookie === '' || !str_contains($rawCookie, ':')) {
            return false;
        }
        [$cookieSelector] = explode(':', $rawCookie, 2);
        return hash_equals($selector, $cookieSelector);
    }

    private function setCookieValue(string $value, int $expiresAt): void
    {
        $isHttps = (defined('ILIAS_HTTP_PATH') && str_starts_with(strtolower((string) ILIAS_HTTP_PATH), 'https://'))
            || (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
            || ((int) ($_SERVER['SERVER_PORT'] ?? 0) === 443);

        setcookie(self::COOKIE_NAME, $value, [
            'expires' => $expiresAt,
            'path' => '/',
            'secure' => $isHttps,
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
    }

    private function clearCookie(): void
    {
        $this->setCookieValue('', time() - 3600);
        unset($_COOKIE[self::COOKIE_NAME]);
    }
}