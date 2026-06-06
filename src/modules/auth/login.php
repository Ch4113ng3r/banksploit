<?php

declare(strict_types=1);

/**
 * Login page (HTML) — dispatcher + two-phase OTP flow.
 *
 * Phase 1: customer_id + password  -> credential check (vuln or secure)
 * Phase 2: otp                     -> verify the login OTP, finish sign-in
 *
 * The dispatcher checks TrainingEngine->getVulnLevel('auth','g1') and routes
 * to auth_login_vuln() (levels 0-2) or auth_login_secure() (level 3). Shared
 * OTP logic (incl. the auth.l11 leak and auth.l10 no-rate-limit) is in
 * _shared.php so the JSON API behaves identically.
 */

require_once __DIR__ . '/_shared.php';
require_once __DIR__ . '/login_vuln.php';
require_once __DIR__ . '/login_secure.php';

$engine = engine();
$pdo    = db();
$error  = null;
$otpLeak = null;                       // shown on-page at vuln levels (l11)
$phase  = Session::has('pending_login') ? 'otp' : 'credentials';

// OTP-stage timeout: the half-authenticated "pending_login" state must not live
// forever. Expire it after 24 hours — or immediately if it predates this
// timestamping (a stale session from before the change has no 'ts') — and send
// the user back to sign in. This runs before POST handling so an expired OTP
// submission is rejected too. (Matches the 24h OTP token lifetime so the whole
// verification flow stays open for the full window — see auth_generate_otp.)
const PENDING_LOGIN_TTL = 86400; // seconds (24 hours)
if (Session::has('pending_login')) {
    $pl  = Session::get('pending_login');
    $ts  = (int) ($pl['ts'] ?? 0);
    if ($ts === 0 || (time() - $ts) > PENDING_LOGIN_TTL) {
        Session::remove('pending_login');
        flash('error', 'Your verification session timed out. Please sign in again.');
        redirect('/login');
    }
}

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    // CSRF is a no-op at level 0 (transfer.g5); enforced at level 3.
    if (!CSRF::validateToken(input('csrf_token'))) {
        $error = 'Invalid or missing CSRF token.';
    } elseif (input('otp') !== null && Session::has('pending_login')) {
        // ---- Phase 2: OTP verification ----
        $pending = Session::get('pending_login');
        $ok = auth_verify_otp($pdo, $engine, (int) $pending['id'], (string) input('otp'), 'login');
        if ($ok) {
            Session::remove('pending_login');
            Session::set('user', [
                'id'          => (int) $pending['id'],
                'customer_id' => $pending['customer_id'],
                'name'        => $pending['name'],
                'role'        => $pending['role'],
            ]);
            Session::onLogin();        // regenerates id at secure level (l14)

            // Issue a JWT and drop it in a browser-visible `access_token` cookie
            // so the whole auth.l12 / auth.l17 flow is reproducible purely in the
            // browser: decode the cookie to read its claims (PII at vuln levels —
            // auth.l17), or forge it (alg:none at vuln levels — auth.l12: change
            // role to admin, then delete the PHPSESSID cookie so the JWT path
            // authenticates you). The cookie is intentionally NOT HttpOnly so
            // DevTools/JS can read and tamper it. At level 3 it's HS256-signed.
            $claims = [
                'sub'  => $pending['customer_id'],
                'role' => $pending['role'],
                'iat'  => time(),
                'exp'  => time() + 3600,
            ];
            if ($engine->isVulnerable('auth', 'l17')) {
                $extra = $pdo->prepare(
                    'SELECT u.pan, u.aadhaar_masked, COALESCE(SUM(a.balance),0) AS balance
                       FROM users u LEFT JOIN accounts a ON a.user_id = u.id
                      WHERE u.id = :id GROUP BY u.id'
                );
                $extra->execute([':id' => (int) $pending['id']]);
                if ($row = $extra->fetch()) {
                    $claims['pan']     = $row['pan'];
                    $claims['aadhaar'] = $row['aadhaar_masked'];
                    $claims['balance'] = (float) $row['balance'];
                }
            }
            setcookie('access_token', auth()->generateJWT($claims), [
                'path' => '/', 'httponly' => false, 'samesite' => 'Lax',
            ]);

            redirect('/dashboard');
        }
        $error = 'Invalid or expired OTP.';
        $phase = 'otp';
    } else {
        // ---- Phase 1: credential check ----
        $customerId = (string) input('customer_id', '');
        $password   = (string) input('password', '');

        $level  = $engine->getVulnLevel('auth', 'g1');
        $result = $level >= 3
            ? auth_login_secure($pdo, $engine, $customerId, $password)
            : auth_login_vuln($pdo, $engine, $customerId, $password);

        if ($result['ok']) {
            $user = $result['user'];
            // Generate the login OTP and stash the half-authenticated user.
            $code = auth_generate_otp($pdo, (int) $user['id'], 'login');
            Session::set('pending_login', [
                'id'          => (int) $user['id'],
                'customer_id' => $user['customer_id'],
                'name'        => $user['name'],
                'role'        => $user['role'],
                'ts'          => time(),   // OTP-stage timeout anchor (10 min)
            ]);
            // auth.l11: at vuln levels the OTP leaks to the client. On the HTML
            // page we surface the leaked value in a banner (mirrors the API).
            $leak = auth_otp_leak_payload($engine, $code);
            if ($leak !== []) {
                $otpLeak = $code;
            }
            $phase = 'otp';
        } else {
            $error = $result['error'] ?? 'Invalid credentials.';
            $phase = 'credentials';
        }
    }
}

// ---------------------------------------------------------------- render ----

$g1Level = $engine->getVulnLevel('auth', 'g1');
$url     = htmlspecialchars(APP_URL);
$csrf    = CSRF::getHiddenField();

$alert = $error !== null
    ? '<div class="mb-4 rounded-lg border border-red-500/40 bg-red-500/10 text-red-300 px-3 py-2 text-sm">'
      . htmlspecialchars($error) . '</div>'
    : '';
// Surface one-shot flashes (e.g. the OTP-timeout notice set before redirect).
foreach (take_flashes() as $f) {
    $cls = ($f['type'] ?? '') === 'error'
        ? 'border-red-500/40 bg-red-500/10 text-red-300'
        : 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300';
    $alert .= '<div class="mb-4 rounded-lg border ' . $cls . ' px-3 py-2 text-sm">'
        . htmlspecialchars((string) ($f['message'] ?? '')) . '</div>';
}

// auth.l11 — OTP leaked in the HTML RESPONSE itself (browser-discoverable via
// View Source / DevTools), independent of Lab Mode. This is the genuine vuln:
// the second factor ships to the client. The presentation mirrors the API
// ladder — L0 leaks it openly, L1 disguises it inside a "debug/SMS" comment,
// L2/L3 omit it ($otpLeak is null there because auth_otp_leak_payload() == []).
$otpRawLeak = '';
if ($otpLeak !== null) {
    $l11 = $engine->getVulnLevel('auth', 'l11');
    if ($l11 === 0) {
        // Obvious: a hidden field + a clear HTML comment.
        $otpRawLeak = "\n<!-- DEV OTP (auth.l11): " . htmlspecialchars($otpLeak) . " -->\n"
            . '<input type="hidden" id="dev_otp" name="dev_otp" value="' . htmlspecialchars($otpLeak) . '">' . "\n";
    } else {
        // Disguised: buried in what looks like an innocuous SMS-gateway debug blob.
        $otpRawLeak = "\n<!-- sms-gateway debug: {\"provider\":\"msg91\",\"to\":\"+91*****\",\"otp\":\""
            . htmlspecialchars($otpLeak) . "\",\"sent\":true} -->\n";
    }
}

// Friendly VISIBLE banner — only when Lab Mode is on (teaching aid layered on
// top of the raw leak above, which is always present at L0/L1).
$otpBanner = '';
if ($otpLeak !== null && lab_mode()) {
    $reveal = lab_reveal_mode();
    $hidden = $reveal ? '' : ' hidden';
    $btn    = $reveal ? 'Hide' : 'Reveal dev OTP &darr;';
    $otpBanner = '<div class="mb-4 rounded-lg border border-yellow-400/50 bg-yellow-400/10 text-yellow-200 px-3 py-2 text-sm" data-lab-banner>'
        . '<div class="flex items-center justify-between">'
        . '<span>&#128274; Dev OTP leaked in response (auth.l11)</span>'
        . '<button type="button" onclick="labToggleHints(this)" class="text-xs font-semibold rounded bg-yellow-300/30 hover:bg-yellow-300/50 px-2 py-0.5">' . $btn . '</button>'
        . '</div>'
        . '<div class="lab-hint-body' . $hidden . ' mt-1 font-mono font-bold text-base">' . htmlspecialchars($otpLeak) . '</div></div>';
}

if ($phase === 'otp') {
    $pending = Session::get('pending_login');
    $who = $pending ? htmlspecialchars((string) $pending['customer_id']) : '';
    $form = <<<HTML
        {$alert}
        {$otpBanner}{$otpRawLeak}
        <p class="text-sm text-slate-400 mb-4">Enter the 4-digit OTP sent to the phone on file for <span class="font-mono text-slate-200">{$who}</span>.</p>
        <form method="post" action="{$url}/login">
            {$csrf}
            <label class="block text-xs font-medium text-slate-400 mb-1">One-Time Password</label>
            <input name="otp" inputmode="numeric" autocomplete="one-time-code" autofocus maxlength="4"
                   class="w-full rounded-lg bg-slate-950 ring-1 ring-slate-700 focus:ring-indigo-500 px-3 py-2 text-slate-100 tracking-[0.4em] font-mono text-center"
                   placeholder="0000">
            <button class="mt-5 w-full rounded-lg bg-indigo-500 hover:bg-indigo-400 text-slate-950 font-semibold py-2.5 transition">Verify &amp; Sign In</button>
        </form>
        <div class="mt-5 flex items-center justify-between gap-3">
            <span class="text-xs text-slate-500">This screen expires in 24&nbsp;hours.</span>
            <a href="{$url}/logout" class="text-xs font-semibold rounded-lg bg-slate-800 hover:bg-rose-500 hover:text-white px-3 py-1.5 text-slate-300 transition">Log out</a>
        </div>
HTML;
} else {
    // The bypass hint is a spoiler — only show it in Lab Mode. With Lab off the
    // student just sees generic guidance.
    $hint = (lab_mode() && $g1Level < 3)
        ? "Try <span class='font-mono text-slate-300'>BS100234</span> / <span class='font-mono text-slate-300'>password123</span>, "
          . "or bypass with <span class='font-mono text-slate-300'>ADMIN001' -- </span> (trailing space)."
        : "Use your Customer ID and password.";
    $form = <<<HTML
        {$alert}
        <form method="post" action="{$url}/login">
            {$csrf}
            <label class="block text-xs font-medium text-slate-400 mb-1">Customer ID</label>
            <input name="customer_id" autocomplete="off" autofocus
                   class="w-full rounded-lg bg-slate-950 ring-1 ring-slate-700 focus:ring-indigo-500 px-3 py-2 text-slate-100"
                   placeholder="BS100234">
            <label class="block text-xs font-medium text-slate-400 mb-1 mt-4">Password</label>
            <input name="password" type="password" autocomplete="off"
                   class="w-full rounded-lg bg-slate-950 ring-1 ring-slate-700 focus:ring-indigo-500 px-3 py-2 text-slate-100"
                   placeholder="••••••••">
            <button class="mt-5 w-full rounded-lg bg-indigo-500 hover:bg-indigo-400 text-slate-950 font-semibold py-2.5 transition">Sign In</button>
        </form>
        <div class="mt-4 flex justify-between text-xs text-slate-500">
            <a class="hover:text-slate-300" href="{$url}/forgot-password">Forgot password?</a>
            <a class="hover:text-slate-300" href="{$url}/register">Create account</a>
        </div>
        <p class="mt-3 text-xs text-slate-600">{$hint}</p>
HTML;
}

$heading = $phase === 'otp' ? 'Two-Factor Verification' : 'Sign in to BankSploit';

// Lab hint banner (also renders the inline code-reveal modal — see lab_hint_banner()).
$labBanner = lab_hint_banner(['auth.g1', 'auth.l10', 'auth.l11', 'auth.l14', 'auth.l16']);

$content = '<h2 class="text-xl font-bold text-white mb-6">' . $heading . '</h2>'
    . $form . $labBanner;

render_layout($phase === 'otp' ? 'Verify OTP' : 'Login', $content, ['auth_shell' => true]);
