<?php

declare(strict_types=1);

use lbuchs\WebAuthn\WebAuthn;

class ilTwoFactorAuthWebAuthnService
{
    private const SESSION_REG_CHALLENGE = 'twofa_webauthn_reg_challenge';
    private const SESSION_AUTH_CHALLENGE = 'twofa_webauthn_auth_challenge';

    private ilDBInterface $db;
    private ilTwoFactorAuthRepository $repo;

    public function __construct(ilDBInterface $db, ilTwoFactorAuthRepository $repo)
    {
        $this->db = $db;
        $this->repo = $repo;
    }

    public function isLibraryAvailable(): bool
    {
        $pluginAutoload = dirname(__DIR__) . '/vendor/autoload.php';
        if (is_file($pluginAutoload)) {
            require_once $pluginAutoload;
        }
        return class_exists(WebAuthn::class);
    }

    public function isSecureOrigin(): bool
    {
        if (defined('ILIAS_HTTP_PATH') && str_starts_with(strtolower((string) ILIAS_HTTP_PATH), 'https://')) {
            return true;
        }

        $https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
            || ((int) ($_SERVER['SERVER_PORT'] ?? 0) === 443);
        if ($https) {
            return true;
        }

        try {
            $host = $this->getRpId();
            return in_array($host, ['localhost', '127.0.0.1'], true);
        } catch (Throwable $e) {
            return false;
        }
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function getCredentialsForUser(int $userId): array
    {
        $res = $this->db->queryF(
            'SELECT id, credential_id, device_label, sign_count, created_at, last_used_at '
            . 'FROM ui_uihk_twofa_webauthn WHERE usr_id = %s ORDER BY created_at DESC',
            ['integer'],
            [$userId]
        );
        $rows = [];
        while ($row = $this->db->fetchAssoc($res)) {
            $rows[] = $row;
        }
        return $rows;
    }

    public function getCredentialLabel(int $userId, int $credDbId): string
    {
        $res = $this->db->queryF(
            'SELECT device_label FROM ui_uihk_twofa_webauthn WHERE id = %s AND usr_id = %s',
            ['integer', 'integer'],
            [$credDbId, $userId]
        );
        $row = $this->db->fetchAssoc($res);
        return is_array($row) ? (string) ($row['device_label'] ?? '') : '';
    }

    public function countCredentialsForUser(int $userId): int
    {
        $res = $this->db->queryF(
            'SELECT COUNT(*) AS cnt FROM ui_uihk_twofa_webauthn WHERE usr_id = %s',
            ['integer'],
            [$userId]
        );
        $row = $this->db->fetchAssoc($res);
        return (int) ($row['cnt'] ?? 0);
    }

    public function deleteCredential(int $userId, int $credDbId): void
    {
        $this->db->manipulateF(
            'DELETE FROM ui_uihk_twofa_webauthn WHERE id = %s AND usr_id = %s',
            ['integer', 'integer'],
            [$credDbId, $userId]
        );
    }

    public function deleteAllForUser(int $userId): void
    {
        $this->db->manipulateF(
            'DELETE FROM ui_uihk_twofa_webauthn WHERE usr_id = %s',
            ['integer'],
            [$userId]
        );
    }

    public function createRegistrationOptions(ilObjUser $user): stdClass
    {
        $webauthn = $this->createServer();
        $userId = (int) $user->getId();
        $displayName = trim($user->getFirstname() . ' ' . $user->getLastname());
        if ($displayName === '') {
            $displayName = $user->getLogin();
        }

        $excludeIds = [];
        foreach ($this->getCredentialsForUser($userId) as $cred) {
            $bin = base64_decode((string) $cred['credential_id'], true);
            if ($bin !== false) {
                $excludeIds[] = $bin;
            }
        }

        $requireUv = $this->repo->isWebAuthnUserVerificationRequired();
        $args = $webauthn->getCreateArgs(
            pack('N', $userId),
            $user->getLogin(),
            $displayName,
            60,
            false,
            $requireUv ? 'required' : 'preferred',
            null,
            $excludeIds
        );

        ilSession::set(self::SESSION_REG_CHALLENGE, bin2hex($webauthn->getChallenge()->getBinaryString()));
        return $args;
    }

    public function finishRegistration(int $userId, array $payload, string $deviceLabel = ''): string
    {
        $challengeHex = (string) ilSession::get(self::SESSION_REG_CHALLENGE);
        ilSession::clear(self::SESSION_REG_CHALLENGE);
        if ($challengeHex === '' || !ctype_xdigit($challengeHex)) {
            throw new RuntimeException('Missing or expired WebAuthn challenge.');
        }

        $clientDataJSON = $this->base64UrlDecode((string) ($payload['clientDataJSON'] ?? ''));
        $attestationObject = $this->base64UrlDecode((string) ($payload['attestationObject'] ?? ''));
        $requireUv = $this->repo->isWebAuthnUserVerificationRequired();

        $webauthn = $this->createServer();
        $data = $webauthn->processCreate(
            $clientDataJSON,
            $attestationObject,
            hex2bin($challengeHex),
            $requireUv,
            true,
            false,
            false
        );

        $rawCredId = (string) $data->credentialId;
        $credHash = hash('sha256', $rawCredId);
        $label = trim(mb_substr($deviceLabel, 0, 100, 'UTF-8'));
        if ($label === '') {
            $label = 'Biometria / Passkey (' . date('Y-m-d') . ')';
        }

        $id = $this->db->nextId('ui_uihk_twofa_webauthn');
        $this->db->insert('ui_uihk_twofa_webauthn', [
            'id' => ['integer', $id],
            'usr_id' => ['integer', $userId],
            'credential_id' => ['text', base64_encode($rawCredId)],
            'credential_hash' => ['text', $credHash],
            'public_key' => ['clob', (string) $data->credentialPublicKey],
            'sign_count' => ['integer', (int) ($data->signatureCounter ?? 0)],
            'device_label' => ['text', $label],
            'created_at' => ['integer', time()],
            'last_used_at' => ['integer', 0],
        ]);

        return $label;
    }

    public function createAuthenticationOptions(int $userId): stdClass
    {
        $webauthn = $this->createServer();
        $credIds = [];
        foreach ($this->getCredentialsForUser($userId) as $cred) {
            $bin = base64_decode((string) $cred['credential_id'], true);
            if ($bin !== false) {
                $credIds[] = $bin;
            }
        }
        if ($credIds === []) {
            throw new RuntimeException('No WebAuthn credentials registered.');
        }

        $requireUv = $this->repo->isWebAuthnUserVerificationRequired();
        $args = $webauthn->getGetArgs(
            $credIds,
            60,
            true,
            true,
            true,
            true,
            true,
            $requireUv ? 'required' : 'preferred'
        );
        ilSession::set(self::SESSION_AUTH_CHALLENGE, bin2hex($webauthn->getChallenge()->getBinaryString()));
        return $args;
    }

    public function verifyAuthentication(int $userId, array $payload): bool
    {
        $challengeHex = (string) ilSession::get(self::SESSION_AUTH_CHALLENGE);
        ilSession::clear(self::SESSION_AUTH_CHALLENGE);
        if ($challengeHex === '' || !ctype_xdigit($challengeHex)) {
            return false;
        }

        $rawCredId = $this->base64UrlDecode((string) ($payload['id'] ?? ''));
        $credHash = hash('sha256', $rawCredId);

        $res = $this->db->queryF(
            'SELECT id, public_key, sign_count FROM ui_uihk_twofa_webauthn WHERE usr_id = %s AND credential_hash = %s',
            ['integer', 'text'],
            [$userId, $credHash]
        );
        $row = $this->db->fetchAssoc($res);
        if (!is_array($row)) {
            return false;
        }

        $clientDataJSON = $this->base64UrlDecode((string) ($payload['clientDataJSON'] ?? ''));
        $authenticatorData = $this->base64UrlDecode((string) ($payload['authenticatorData'] ?? ''));
        $signature = $this->base64UrlDecode((string) ($payload['signature'] ?? ''));
        $requireUv = $this->repo->isWebAuthnUserVerificationRequired();

        $webauthn = $this->createServer();
        $ok = $webauthn->processGet(
            $clientDataJSON,
            $authenticatorData,
            $signature,
            (string) $row['public_key'],
            hex2bin($challengeHex),
            (int) $row['sign_count'],
            $requireUv,
            true
        );

        if ($ok) {
            $newCounter = $webauthn->getSignatureCounter();
            $this->db->update(
                'ui_uihk_twofa_webauthn',
                [
                    'sign_count' => ['integer', $newCounter !== null ? $newCounter : (int) $row['sign_count']],
                    'last_used_at' => ['integer', time()],
                ],
                ['id' => ['integer', (int) $row['id']]]
            );
        }

        return (bool) $ok;
    }

    private function createServer(): WebAuthn
    {
        if (!$this->isLibraryAvailable()) {
            throw new RuntimeException('lbuchs/webauthn library is not installed.');
        }
        return new WebAuthn($this->repo->getIssuer(), $this->getRpId(), null, true);
    }

    private function getRpId(): string
    {
        if (defined('ILIAS_HTTP_PATH') && ILIAS_HTTP_PATH !== '') {
            $host = parse_url(ILIAS_HTTP_PATH, PHP_URL_HOST);
            if (is_string($host) && $host !== '') {
                return strtolower($host);
            }
        }
        throw new RuntimeException('ILIAS_HTTP_PATH is not configured with a valid host for WebAuthn.');
    }

    private function base64UrlDecode(string $data): string
    {
        $pad = strlen($data) % 4;
        if ($pad > 0) {
            $data .= str_repeat('=', 4 - $pad);
        }
        $decoded = base64_decode(strtr($data, '-_', '+/'), true);
        if ($decoded === false) {
            throw new RuntimeException('Invalid base64url payload.');
        }
        return $decoded;
    }
}
