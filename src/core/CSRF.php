<?php

declare(strict_types=1);

require_once __DIR__ . '/Session.php';

/**
 * CSRF — anti-CSRF token management.
 *
 * Globally governed by transfer.g5:
 *   level 0  -> generateToken() returns '' and validateToken() always true
 *               (no protection at all).
 *   level 3  -> per-session random token, constant-time validation.
 *
 * Requires the session to be started (Session::start()).
 */
final class CSRF
{
    private const SESSION_KEY = '_csrf_token';

    private static function isSecure(): bool
    {
        if (!class_exists('TrainingEngine')) {
            return false;
        }
        return !TrainingEngine::getInstance()->isVulnerable('transfer', 'g5');
    }

    /**
     * Return the current token, creating one if needed. At level 0 returns ''.
     */
    public static function generateToken(): string
    {
        if (!self::isSecure()) {
            return '';
        }
        $existing = Session::get(self::SESSION_KEY);
        if (is_string($existing) && $existing !== '') {
            return $existing;
        }
        $token = bin2hex(random_bytes(32));
        Session::set(self::SESSION_KEY, $token);
        return $token;
    }

    /**
     * Validate a submitted token. At level 0 always true (no protection).
     */
    public static function validateToken(?string $token): bool
    {
        // @vuln-start: CSRF — validation is a no-op at vuln levels (transfer.g5)
        if (!self::isSecure()) {
            return true;
        }
        // @vuln-end
        // @fix-start: CSRF — constant-time token comparison (transfer.g5)
        $expected = Session::get(self::SESSION_KEY);
        return is_string($expected)
            && $expected !== ''
            && is_string($token)
            && hash_equals($expected, $token);
        // @fix-end
    }

    /**
     * Hidden form field carrying the token. Empty string at level 0 so the
     * vulnerable form genuinely has no token.
     */
    public static function getHiddenField(): string
    {
        $token = self::generateToken();
        if ($token === '') {
            return '';
        }
        return '<input type="hidden" name="csrf_token" value="'
            . htmlspecialchars($token, ENT_QUOTES) . '">';
    }
}
