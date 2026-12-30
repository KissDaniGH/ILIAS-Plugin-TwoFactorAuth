<?php

declare(strict_types=1);

class ilTwoFactorAuthTotpService
{
    private const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    private const PERIOD = 30;
    private const DIGITS = 6;
    private const WINDOW = 1; // +- 30 mp tolerancia

    public function generateSecret(int $byteLength = 20): string
    {
        $bytes = random_bytes($byteLength);
        return $this->base32Encode($bytes);
    }

    /**
     * Ellenőrzi a TOTP kódot, és visszaadja az elfogadott időablakot (timestep) a replay elleni védelemhez,
     * vagy null-t, ha a kód érvénytelen.
     */
    public function verifyCode(string $base32Secret, string $code, int $lastUsedTimestep = 0): ?int
    {
        $normalized = preg_replace('/\s+/', '', trim($code)) ?? '';
        if (!preg_match('/^\d{' . self::DIGITS . '}$/', $normalized)) {
            return null;
        }

        $currentTimestep = (int) floor(time() / self::PERIOD);
        for ($offset = -self::WINDOW; $offset <= self::WINDOW; $offset++) {
            $step = $currentTimestep + $offset;
            if ($step <= $lastUsedTimestep) {
                continue; // Megakadályozza ugyanannak a kódnak az újrafelhasználását
            }
            $expected = $this->generateTotpAtStep($base32Secret, $step);
            if (hash_equals($expected, $normalized)) {
                return $step;
            }
        }

        return null;
    }

    public function buildOtpAuthUri(string $issuer, string $accountName, string $base32Secret): string
    {
        $label = rawurlencode($issuer . ':' . $accountName);
        return sprintf(
            'otpauth://totp/%s?secret=%s&issuer=%s&algorithm=SHA1&digits=%d&period=%d',
            $label,
            rawurlencode($base32Secret),
            rawurlencode($issuer),
            self::DIGITS,
            self::PERIOD
        );
    }

    /**
     * @return string[]
     */
    public function generateRecoveryCodes(int $count = 8): array
    {
        $codes = [];
        for ($i = 0; $i < $count; $i++) {
            $raw = strtoupper(bin2hex(random_bytes(5)));
            $codes[] = substr($raw, 0, 5) . '-' . substr($raw, 5, 5);
        }
        return $codes;
    }

    public function encryptSecret(string $plaintext, string $encryptionKey): string
    {
        $key = hash('sha256', $encryptionKey, true);
        $iv = random_bytes(12);
        $tag = '';
        $ciphertext = openssl_encrypt($plaintext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
        if ($ciphertext === false) {
            throw new RuntimeException('Failed to encrypt TOTP secret.');
        }
        return base64_encode($iv . $tag . $ciphertext);
    }

    public function decryptSecret(string $encoded, string $encryptionKey): string
    {
        $raw = base64_decode($encoded, true);
        if ($raw === false || strlen($raw) < 28) {
            throw new RuntimeException('Invalid encrypted TOTP secret.');
        }
        $iv = substr($raw, 0, 12);
        $tag = substr($raw, 12, 16);
        $ciphertext = substr($raw, 28);
        $key = hash('sha256', $encryptionKey, true);
        $plaintext = openssl_decrypt($ciphertext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
        if ($plaintext === false) {
            throw new RuntimeException('Failed to decrypt TOTP secret.');
        }
        return $plaintext;
    }

    private function generateTotpAtStep(string $base32Secret, int $timestep): string
    {
        $key = $this->base32Decode($base32Secret);
        $timeBinary = pack('N*', 0) . pack('N*', $timestep);
        $hmac = hash_hmac('sha1', $timeBinary, $key, true);
        $offset = ord(substr($hmac, -1)) & 0x0F;
        $part = substr($hmac, $offset, 4);
        $value = unpack('N', $part)[1] & 0x7FFFFFFF;
        $mod = 10 ** self::DIGITS;

        return str_pad((string) ($value % $mod), self::DIGITS, '0', STR_PAD_LEFT);
    }

    private function base32Encode(string $data): string
    {
        $binary = '';
        foreach (str_split($data) as $char) {
            $binary .= str_pad(decbin(ord($char)), 8, '0', STR_PAD_LEFT);
        }

        $result = '';
        foreach (str_split($binary, 5) as $chunk) {
            $chunk = str_pad($chunk, 5, '0', STR_PAD_RIGHT);
            $result .= self::BASE32_ALPHABET[bindec($chunk)];
        }
        return $result;
    }

    private function base32Decode(string $base32): string
    {
        $clean = strtoupper(preg_replace('/[^A-Z2-7]/', '', $base32) ?? '');
        $binary = '';
        foreach (str_split($clean) as $char) {
            $pos = strpos(self::BASE32_ALPHABET, $char);
            if ($pos !== false) {
                $binary .= str_pad(decbin($pos), 5, '0', STR_PAD_LEFT);
            }
        }

        $output = '';
        foreach (str_split($binary, 8) as $byte) {
            if (strlen($byte) === 8) {
                $output .= chr(bindec($byte));
            }
        }
        return $output;
    }
}