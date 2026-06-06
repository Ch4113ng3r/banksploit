<?php

declare(strict_types=1);

/**
 * VULNERABLE login credential check (levels 0-2).
 *
 * Returns a structured result; the OTP second factor and session handling are
 * done by the caller (login.php / api.php) so HTML and API share this logic.
 *
 * @return array{ok:bool,user:?array<string,mixed>,error:?string}
 *
 * ============================================================================
 *  VULNERABILITIES DEMONSTRATED (for the code-viewer feature)
 * ----------------------------------------------------------------------------
 *  auth.g1  SQL injection  (CWE-89)  — string-concatenated query
 *  auth.g1  Weak hashing   (CWE-327) — MD5 password comparison
 *  auth.l16 Account enum    (CWE-203) — distinct "not found" vs "wrong password"
 *  (OTP-in-response auth.l11 and no-rate-limit auth.l10 are added by the caller
 *   via _shared.php once credentials pass.)
 * ============================================================================
 */

require_once __DIR__ . '/_shared.php';

if (!function_exists('auth_login_vuln')) {

    function auth_login_vuln(PDO $pdo, TrainingEngine $engine, string $customerId, string $password): array
    {
        $level = $engine->getVulnLevel('auth', 'g1');

        $cid = $customerId;

        // --------------------------------------------------------------------
        // LEVEL 1: naive blacklist. Blocks the most obvious tautology strings
        // but is trivially bypassed by case variation (oR), inline comments,
        // or a UNION-based payload — none of which appear in this list.
        // --------------------------------------------------------------------
        if ($level >= 1) {
            // @vuln-start: [L1] naive keyword blacklist — bypassable by case/comments (auth.g1)
            $blacklist = ["' or", "' and", "' union"];
            $lower = strtolower($cid);
            foreach ($blacklist as $bad) {
                if (str_contains($lower, $bad)) {
                    // Caller surfaces this; the bypass is e.g. "' oR 1=1 -- ".
                    return ['ok' => false, 'user' => null, 'error' => 'Illegal characters in Customer ID.'];
                }
            }
            // @vuln-end
        }

        if ($level >= 2) {
            // ----------------------------------------------------------------
            // LEVEL 2: parameterized query (SQLi fixed) BUT still compares the
            // insecure MD5 column — the weak-hashing half of auth.g1 remains.
            // ----------------------------------------------------------------
            // @vuln-start: [L2] parameterized query but still MD5 password hash (auth.g1)
            $stmt = $pdo->prepare(
                'SELECT id, customer_id, name, role
                   FROM users
                  WHERE customer_id = :cid AND password_md5 = MD5(:pw)
                  LIMIT 1'
            );
            $stmt->execute([':cid' => $customerId, ':pw' => $password]);
            $user = $stmt->fetch();
            // @vuln-end
        } else {
            // ----------------------------------------------------------------
            // LEVEL 0/1: classic SQL injection. customer_id and the md5() of
            // the password are concatenated straight into the query string and
            // run via query() (no binding). Single line so an injected `-- `
            // comment swallows the rest of the clause.
            //
            //   Bypass:  customer_id = ADMIN001' --      (trailing space)
            //   Bypass:  customer_id = ' OR '1'='1       (level 0)
            // ----------------------------------------------------------------
            // @vuln-start: [L0-1] raw concatenation — classic SQLi auth bypass (auth.g1)
            $sql = "SELECT id, customer_id, name, role FROM users "
                 . "WHERE customer_id = '" . $cid . "' "
                 . "AND password_md5 = '" . md5($password) . "' LIMIT 1";
            // @vuln-end

            try {
                $result = $pdo->query($sql);
                $user = $result ? $result->fetch() : false;
            } catch (PDOException $e) {
                // core.l18 graduated error disclosure (verbose -> SQLSTATE -> ref -> generic).
                return ['ok' => false, 'user' => null, 'error' => l18_error($e, 'Login failed.')];
            }
        }

        if ($user) {
            return ['ok' => true, 'user' => $user, 'error' => null];
        }

        // --------------------------------------------------------------------
        // auth.l16 ACCOUNT ENUMERATION: at vulnerable levels the message tells
        // the attacker WHICH half was wrong, turning login into a user oracle.
        // --------------------------------------------------------------------
        if ($engine->isVulnerable('auth', 'l16')) {
            // @vuln-start: account enumeration — distinct messages leak which accounts exist (auth.l16)
            $exists = $pdo->prepare('SELECT 1 FROM users WHERE customer_id = :cid LIMIT 1');
            $exists->execute([':cid' => $customerId]);
            $error = $exists->fetchColumn()
                ? 'Incorrect password.'
                : 'Customer ID not found.';
            // @vuln-end
        } else {
            // @fix-start: account enumeration — single generic message (auth.l16)
            $error = 'Invalid credentials.';
            // @fix-end
        }

        return ['ok' => false, 'user' => null, 'error' => $error];
    }
}
