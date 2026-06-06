<?php

declare(strict_types=1);

/**
 * Forgot-password journey (HTML) — TWO steps:
 *   Step 1 (email):     enter the account email -> identify the user.
 *   Step 2 (questions): answer 5 security questions -> "reset link sent".
 *
 * VULNERABILITIES
 * ----------------------------------------------------------------------------
 *  auth.l25  SESSION PUZZLING (CWE-841): step 1 overloads the SAME session key
 *            ($_SESSION['user']) the authenticated area checks. At vuln levels,
 *            entering just the email creates a full auth session, so you can
 *            browse straight to /dashboard as the victim — the security
 *            questions are bypassed entirely (admin email -> admin session). At
 *            L3 the reset state lives in an isolated key and the auth session is
 *            never touched. Watch it live (no auth): /debug/session
 *  auth.l13  Predictable/leaked reset token: at vuln levels the reset link is
 *            leaked in an HTML COMMENT (View Source) as
 *            base64url(customer_id:md5(email)) — predictable & forgeable — NOT
 *            shown on screen. At L3 nothing is leaked.
 *  auth.l16  Account enumeration: distinct "no account" message at vuln levels.
 *
 * Session-viewer (no auth) to watch the puzzle:  /debug/session
 */

require_once __DIR__ . '/_shared.php';

$engine = engine();
$pdo    = db();
$error  = null;
$notice = null;
$leakComment = null;                 // reset link emitted as an HTML comment (vuln)
$stage  = 'email';                   // email | questions | done
$questions = [];

$puzzleVuln = $engine->isVulnerable('auth', 'l25');
$flow = Session::get('pwreset');

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    $action = (string) input('action', 'email');

    // -------- "Cancel & sign out" — bail out of the reset journey --------
    // Clears ANY session this flow created, including the auth.l25 puzzle
    // session ($_SESSION['user']) and the reset-flow state, then returns to
    // login. Handled before CSRF validation on purpose: it only tears down the
    // caller's own session, so it must always work even if the token is stale.
    if ($action === 'cancel') {
        Session::remove('user');
        Session::remove('pwreset');
        redirect('/login');
    }

    if (!CSRF::validateToken(input('csrf_token'))) {
        $error = 'Invalid or missing CSRF token.';
    } else {
        // -------- Step 1: identify the user by email --------
        if ($action === 'email') {
            $email = trim((string) input('email', ''));
            $st = $pdo->prepare('SELECT id, customer_id, name, role, email FROM users WHERE email = :e LIMIT 1');
            $st->execute([':e' => $email]);
            $u = $st->fetch();

            if (!$u) {
                // auth.l16: enumeration — distinct message at vuln levels.
                $error = $engine->isVulnerable('auth', 'l16')
                    ? 'No account with that email.'
                    : 'If that email is registered, you can verify your security questions next.';
                $stage = 'email';
            } else {
                // Reset-flow state in an ISOLATED key — used at ALL levels so the
                // multi-step journey works. (This part is not the vuln.)
                Session::set('pwreset', [
                    'uid'         => (int) $u['id'],
                    'customer_id' => $u['customer_id'],
                    'name'        => $u['name'],
                    'role'        => $u['role'],
                    'email'       => $u['email'],
                ]);

                // @vuln-start: SESSION PUZZLING — overload the AUTH session key (auth.l25)
                if ($puzzleVuln) {
                    // The SAME object a full login creates. From here the attacker
                    // is "authenticated" as the victim and can open /dashboard —
                    // the security questions below are never required.
                    Session::set('user', [
                        'id'          => (int) $u['id'],
                        'customer_id' => $u['customer_id'],
                        'name'        => $u['name'],
                        'role'        => $u['role'],
                    ]);
                }
                // @vuln-end
                // @fix-start: reset state isolated; auth session NOT created (auth.l25)
                // (at L3 only the 'pwreset' key above is set)
                // @fix-end

                $questions = auth_security_questions($pdo, (int) $u['id']);
                $stage = 'questions';
            }

        // -------- Step 2: verify the security questions --------
        } elseif ($action === 'answers') {
            if (!is_array($flow)) {
                $error = 'Your reset session expired. Please start again.';
                $stage = 'email';
            } else {
                $uid = (int) $flow['uid'];
                $answers = [];
                for ($i = 1; $i <= 5; $i++) {
                    $answers[$i] = (string) input('ans_' . $i, '');
                }

                if (auth_check_security_answers($pdo, $uid, $answers)) {
                    // Correct -> "send" the reset link, then RELEASE the session.
                    // Create a real stored token too (so the secure path works).
                    auth_make_reset_token($pdo, $engine, $uid);

                    // auth.l13: leak a predictable reset link in an HTML comment
                    // (browser-discoverable via View Source) — never on screen.
                    if ($engine->isVulnerable('auth', 'l13')) {
                        $blob = auth_reset_blob((string) $flow['customer_id'], (string) $flow['email']);
                        $leakComment = APP_URL . '/reset-password?token=' . $blob;
                    }

                    // RELEASE the puzzle + the reset-flow state.
                    Session::remove('user');
                    Session::remove('pwreset');

                    $notice = 'A password reset link has been sent to your email.';
                    $stage  = 'done';
                } else {
                    $error = 'One or more answers are incorrect.';
                    $questions = auth_security_questions($pdo, $uid);
                    $stage = 'questions';
                }
            }
        }
    }
} else {
    // GET — resume an in-progress reset (questions) if there's flow state.
    if (is_array($flow)) {
        $questions = auth_security_questions($pdo, (int) $flow['uid']);
        $stage = 'questions';
    }
}

// ---------------------------------------------------------------- render ----

$url  = htmlspecialchars(APP_URL);
$csrf = CSRF::getHiddenField();

$alert = '';
if ($error !== null) {
    $alert = '<div class="mb-4 rounded-lg border border-red-500/40 bg-red-500/10 text-red-300 px-3 py-2 text-sm">'
        . htmlspecialchars($error) . '</div>';
} elseif ($notice !== null) {
    $alert = '<div class="mb-4 rounded-lg border border-emerald-500/40 bg-emerald-500/10 text-emerald-300 px-3 py-2 text-sm">'
        . htmlspecialchars($notice) . '</div>';
}

if ($stage === 'questions') {
    $who = is_array($flow) ? htmlspecialchars((string) $flow['customer_id']) : '';
    $qHtml = '';
    foreach ($questions as $q) {
        $pos = (int) $q['position'];
        $qHtml .= '<label class="block text-xs font-medium text-slate-400 mb-1 mt-3">'
            . htmlspecialchars((string) $q['question']) . '</label>'
            . '<input name="ans_' . $pos . '" autocomplete="off" class="w-full rounded-lg bg-slate-950 ring-1 ring-slate-700 focus:ring-indigo-500 px-3 py-2 text-slate-100">';
    }
    $body = <<<HTML
        <h2 class="text-xl font-bold text-white mb-2">Verify your identity</h2>
        <p class="text-sm text-slate-400 mb-4">Answer the security questions for <span class="font-mono text-slate-200">{$who}</span>.</p>
        {$alert}
        <form method="post" action="{$url}/forgot-password">
            {$csrf}
            <input type="hidden" name="action" value="answers">
            {$qHtml}
            <button class="mt-5 w-full rounded-lg bg-indigo-500 hover:bg-indigo-400 text-slate-950 font-semibold py-2.5 transition">Verify &amp; send reset link</button>
        </form>
        <form method="post" action="{$url}/forgot-password" class="mt-3">
            {$csrf}
            <input type="hidden" name="action" value="cancel">
            <button class="w-full rounded-lg border border-slate-700 bg-slate-800/60 hover:bg-slate-700 text-slate-200 font-medium py-2.5 transition">Cancel &amp; sign out</button>
        </form>
        <p class="mt-4 text-xs text-slate-500">Don't want to continue? Use <span class="text-slate-300">Cancel &amp; sign out</span> to clear this session.</p>
HTML;

} elseif ($stage === 'done') {
    $body = <<<HTML
        <h2 class="text-xl font-bold text-white mb-6">Check your email</h2>
        {$alert}
        <p class="text-sm text-slate-400">If the details matched, a password reset link has been sent to the email on file.</p>
        <p class="mt-4 text-xs text-slate-500"><a class="hover:text-slate-300" href="{$url}/login">Back to sign in</a></p>
HTML;

} else { // email
    $body = <<<HTML
        <h2 class="text-xl font-bold text-white mb-6">Forgot password</h2>
        {$alert}
        <form method="post" action="{$url}/forgot-password">
            {$csrf}
            <input type="hidden" name="action" value="email">
            <label class="block text-xs font-medium text-slate-400 mb-1">Account email</label>
            <input name="email" type="email" autofocus class="w-full rounded-lg bg-slate-950 ring-1 ring-slate-700 focus:ring-indigo-500 px-3 py-2 text-slate-100" placeholder="you@example.in">
            <button class="mt-5 w-full rounded-lg bg-indigo-500 hover:bg-indigo-400 text-slate-950 font-semibold py-2.5 transition">Continue</button>
        </form>
        <p class="mt-4 text-xs text-slate-500"><a class="hover:text-slate-300" href="{$url}/login">Back to sign in</a></p>
HTML;
}

// auth.l13: the reset link is leaked here as an HTML comment (View Source),
// base64url(customer_id:md5(email)) — predictable & forgeable, not on screen.
$content = $body;
if ($leakComment !== null) {
    $content .= "\n<!-- dev: password reset link (auth.l13) -> " . htmlspecialchars($leakComment) . " -->\n";
}

$content .= lab_hint_banner(['auth.l25', 'auth.l13', 'auth.l16']);

render_layout('Forgot password', $content, ['auth_shell' => true]);
