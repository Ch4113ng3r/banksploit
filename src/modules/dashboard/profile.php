<?php

declare(strict_types=1);

/**
 * Profile page (HTML) — dispatcher.
 *
 * Branches on profile.l5: vuln (0-2) vs secure (3). Shares the same functions
 * with the JSON API (profile_api.php). Renders name/address through vuln_out()
 * so stored XSS fires at vuln levels and is escaped at the secure level.
 */

require_once __DIR__ . '/profile_vuln.php';
require_once __DIR__ . '/profile_secure.php';

auth()->requireAuth();

$engine = engine();
$pdo    = db();
$me     = auth()->getCurrentUser();
$level  = $engine->getVulnLevel('profile', 'l5');
$secure = $level >= 3;

$error  = null;
$notice = null;

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    if (!CSRF::validateToken(input('csrf_token'))) {
        $error = 'Invalid or missing CSRF token.';
    } else {
        $in = request_input();
        $res = $secure
            ? profile_update_secure($pdo, $engine, (int) $me['id'], $in)
            : profile_update_vuln($pdo, $engine, (int) $me['id'], $in);

        if ($res['ok']) {
            // Keep the session name in sync so the navbar/dashboard reflect it
            // (this is what makes stored XSS "fire on the dashboard" too).
            $fresh = $secure
                ? profile_get_secure($pdo, $engine, (int) $me['id'], [])
                : profile_get_vuln($pdo, $engine, (int) $me['id'], []);
            if ($fresh) {
                $u = Session::get('user');
                $u['name'] = $fresh['name'];
                $u['role'] = $fresh['role'];
                Session::set('user', $u);
            }
            $notice = 'Profile updated.';
            if (!empty($res['escalated'])) {
                $notice .= ' Mass assignment succeeded — your role is now ADMIN.';
            }
        } else {
            $error = $res['error'] ?? 'Update failed.';
        }
    }
}

// Read the profile to display (honours IDOR at vuln levels via ?user_id/?id).
$profile = $secure
    ? profile_get_secure($pdo, $engine, (int) $me['id'], request_input())
    : profile_get_vuln($pdo, $engine, (int) $me['id'], request_input());

if ($profile === null) {
    $profile = ['name' => '', 'email' => '', 'phone' => '', 'address' => '',
                'customer_id' => '', 'pan' => '', 'aadhaar_masked' => '', 'role' => 'user'];
}

// ---------------------------------------------------------------- render ----

$url  = htmlspecialchars(APP_URL);
$csrf = CSRF::getHiddenField();

// Form VALUES: escape attributes always (attribute context); the stored-XSS
// demo fires in the rendered text blocks below, not the inputs.
$vName  = htmlspecialchars((string) $profile['name'], ENT_QUOTES);
$vEmail = htmlspecialchars((string) $profile['email'], ENT_QUOTES);
$vPhone = htmlspecialchars((string) $profile['phone'], ENT_QUOTES);
$vAddr  = htmlspecialchars((string) ($profile['address'] ?? ''), ENT_QUOTES);
$vRole  = htmlspecialchars((string) $profile['role'], ENT_QUOTES);
// daily_limit lives on accounts; fetch the current value to show (read-only) in the form.
$lstmt = $pdo->prepare('SELECT daily_limit FROM accounts WHERE user_id = :id ORDER BY id LIMIT 1');
$lstmt->execute([':id' => (int) ($profile['id'] ?? $me['id'])]);
$curLimit = $lstmt->fetchColumn();
$vLimit = $curLimit !== false ? htmlspecialchars((string) (float) $curLimit, ENT_QUOTES) : '';
$cid    = htmlspecialchars((string) $profile['customer_id']);
$pan    = htmlspecialchars((string) ($profile['pan'] ?? ''));
$roleBadge = ((string) $profile['role'] === 'admin')
    ? '<span class="px-2 py-0.5 rounded text-xs bg-amber-400/20 text-amber-300 ring-1 ring-amber-400/30">admin</span>'
    : '<span class="px-2 py-0.5 rounded text-xs bg-slate-700 text-slate-300">user</span>';

// Stored-XSS sinks: rendered via vuln_out() (raw at vuln levels).
$displayName = vuln_out((string) $profile['name'], 'profile', 'l5');
$displayAddr = vuln_out((string) ($profile['address'] ?? ''), 'profile', 'l5');

$alert = '';
if ($error !== null) {
    $alert = '<div class="mb-4 rounded-lg border border-red-500/40 bg-red-500/10 text-red-300 px-3 py-2 text-sm">' . htmlspecialchars($error) . '</div>';
} elseif ($notice !== null) {
    $alert = '<div class="mb-4 rounded-lg border border-emerald-500/40 bg-emerald-500/10 text-emerald-300 px-3 py-2 text-sm">' . htmlspecialchars($notice) . '</div>';
}

$content = <<<HTML
    <div class="flex items-center justify-between mb-6">
        <h2 class="text-2xl font-bold text-white">My Profile</h2>
        <div class="flex items-center gap-2 text-sm text-slate-400">{$cid} {$roleBadge}</div>
    </div>

    {$alert}

    <div class="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div class="rounded-xl bg-slate-900/60 ring-1 ring-slate-800 p-5">
            <h3 class="text-sm font-semibold text-slate-400 uppercase tracking-wide mb-4">Edit details</h3>
            <form method="post" action="{$url}/profile">
                {$csrf}
                <label class="block text-xs text-slate-400 mb-1">Full name</label>
                <input name="name" value="{$vName}" class="w-full rounded-lg bg-slate-950 ring-1 ring-slate-700 focus:ring-indigo-500 px-3 py-2 text-slate-100 mb-3">
                <label class="block text-xs text-slate-400 mb-1">Email</label>
                <input name="email" value="{$vEmail}" class="w-full rounded-lg bg-slate-950 ring-1 ring-slate-700 focus:ring-indigo-500 px-3 py-2 text-slate-100 mb-3">
                <label class="block text-xs text-slate-400 mb-1">Phone</label>
                <input name="phone" value="{$vPhone}" class="w-full rounded-lg bg-slate-950 ring-1 ring-slate-700 focus:ring-indigo-500 px-3 py-2 text-slate-100 mb-3">
                <label class="block text-xs text-slate-400 mb-1">Address</label>
                <input name="address" value="{$vAddr}" class="w-full rounded-lg bg-slate-950 ring-1 ring-slate-700 focus:ring-indigo-500 px-3 py-2 text-slate-100 mb-3">
                <label class="block text-xs text-slate-400 mb-1">Role</label>
                <input name="role" value="{$vRole}" disabled title="Managed by the bank"
                       class="w-full rounded-lg bg-slate-800/60 ring-1 ring-slate-800 px-3 py-2 text-slate-500 cursor-not-allowed opacity-70">
                <p class="text-[11px] text-slate-500 mt-1 mb-3">&#128274; Your role is set by the bank and can't be changed from this form.</p>
                <label class="block text-xs text-slate-400 mb-1">Daily transfer limit (&#8377;)</label>
                <input name="daily_limit" value="{$vLimit}" disabled title="Managed by the bank"
                       class="w-full rounded-lg bg-slate-800/60 ring-1 ring-slate-800 px-3 py-2 text-slate-500 cursor-not-allowed opacity-70">
                <p class="text-[11px] text-slate-500 mt-1">&#128274; Your daily limit is set by the bank and can't be changed from this form.</p>
                <button class="mt-5 w-full rounded-lg bg-indigo-500 hover:bg-indigo-400 text-slate-950 font-semibold py-2.5 transition">Save changes</button>
            </form>
        </div>

        <div class="rounded-xl bg-slate-900/60 ring-1 ring-slate-800 p-5">
            <h3 class="text-sm font-semibold text-slate-400 uppercase tracking-wide mb-4">As displayed</h3>
            <dl class="space-y-3 text-sm">
                <div><dt class="text-slate-500">Name</dt><dd class="text-slate-100">{$displayName}</dd></div>
                <div><dt class="text-slate-500">Address</dt><dd class="text-slate-100">{$displayAddr}</dd></div>
                <div><dt class="text-slate-500">PAN</dt><dd class="text-slate-100 font-mono">{$pan}</dd></div>
            </dl>
        </div>
    </div>
HTML;

$content .= lab_hint_banner(['profile.l5']);

render_layout('Profile', $content, ['active' => 'profile']);
