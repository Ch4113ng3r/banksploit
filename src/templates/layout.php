<?php

declare(strict_types=1);

/**
 * Base HTML layout (Tailwind via CDN).
 *
 * Rendered through helpers.php render_layout(). Expected in-scope variables:
 *   string $page_title
 *   string $page_content   pre-rendered inner HTML for the content area
 *   string $active         sidebar key to highlight (e.g. 'dashboard')
 *   bool   $auth_shell      true -> minimal centered shell (login/register)
 *   array  $vuln_ids        vuln refs for the lab hint banner (handled by page)
 *
 * Two shells share one <head>:
 *   - auth_shell: centered card, no navbar/sidebar (pre-login pages)
 *   - app shell:  top navbar + left sidebar + content + footer (post-login)
 */

$appName = htmlspecialchars(APP_NAME);
$title   = htmlspecialchars($page_title);
$url     = htmlspecialchars(APP_URL);

// Current user + global "mode" badge. The badge reflects the auth.g1 level as
// a representative app-wide indicator (the per-page banner lists specifics).
$user      = function_exists('auth') ? auth()->getCurrentUser() : null;
$labOn     = lab_mode();
$g1Level   = function_exists('engine') ? engine()->getVulnLevel('auth', 'g1') : 0;
$modeLabel = level_label($g1Level);
$modeClass = $g1Level >= 3
    ? 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/30'
    : 'bg-red-500/15 text-red-300 ring-red-500/30';

// Sidebar navigation: [key, label, path, icon-svg-path-d].
$nav = [
    ['dashboard',    'Dashboard',     '/dashboard',     'M3 12l9-9 9 9M5 10v10h14V10'],
    ['transfer',     'Transfer',      '/transfer',      'M4 17h16M4 17l4-4m-4 4l4 4M20 7H4m16 0l-4-4m4 4l-4 4'],
    ['payments',     'Payments',      '/payments',      'M3 10h18M5 6h14a2 2 0 012 2v8a2 2 0 01-2 2H5a2 2 0 01-2-2V8a2 2 0 012-2z'],
    ['beneficiaries','Beneficiaries', '/beneficiaries', 'M17 20h5v-2a4 4 0 00-3-3.87M9 20H4v-2a4 4 0 013-3.87m6-1.13a4 4 0 10-4-4'],
    ['cards',        'Cards',         '/cards',         'M3 10h18M5 6h14a2 2 0 012 2v8a2 2 0 01-2 2H5a2 2 0 01-2-2V8a2 2 0 012-2z'],
    ['loans',        'Loans',         '/loans',         'M12 8c-1.66 0-3 .9-3 2s1.34 2 3 2 3 .9 3 2-1.34 2-3 2m0-8V6m0 12v-2'],
    ['statements',   'Statements',    '/statements',    'M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z'],
];
$navTools = [
    ['lab',       'Lab Mode',          '/lab',     'M9 3v2m6-2v2M9 19v2m6-2v2M5 9H3m2 6H3m18-6h-2m2 6h-2M7 7h10v10H7z'],
    ['inspector', 'Request Inspector', '/inspector','M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z'],
];

function nav_item(array $item, string $active): string
{
    [$key, $label, $path, $d] = $item;
    $isActive = $key === $active;
    $cls = $isActive
        ? 'bg-indigo-600/20 text-indigo-200 ring-1 ring-indigo-500/30'
        : 'text-slate-400 hover:bg-slate-800 hover:text-slate-200';
    $href = htmlspecialchars(APP_URL . $path);
    $lab  = htmlspecialchars($label);
    return <<<HTML
        <a href="{$href}" class="flex items-center gap-3 px-3 py-2 rounded-lg text-sm font-medium transition {$cls}">
            <svg class="w-5 h-5 shrink-0" fill="none" stroke="currentColor" stroke-width="1.8" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="{$d}"/></svg>
            <span>{$lab}</span>
        </a>
HTML;
}

?><!DOCTYPE html>
<html lang="en" class="h-full">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title><?= $appName ?> &middot; <?= $title ?></title>
    <!-- Tailwind is self-hosted (vendored) so the app renders identically in any
         browser / proxy (e.g. Burp's embedded browser) and fully offline. -->
    <script src="/public/vendor/tailwind.js"></script>
    <script>
        tailwind.config = { theme: { extend: { fontFamily: { sans: ['Inter','system-ui','sans-serif'] } } } };
    </script>
    <style>
        body { background: #0b1020; }
        ::-webkit-scrollbar { width: 10px; height: 10px; }
        ::-webkit-scrollbar-thumb { background: #233056; border-radius: 6px; }
    </style>
    <?= theme_assets() ?>
</head>
<body class="h-full text-slate-200 antialiased">
<?php if ($auth_shell): ?>
    <!-- ===================== AUTH SHELL (pre-login) ===================== -->
    <!-- [BankSploit lab] Unauthenticated session viewer (watch session puzzling, auth.l25): <?= htmlspecialchars(APP_URL) ?>/debug/session -->

    <div class="min-h-full flex flex-col items-center justify-center px-4 py-10">
        <div class="flex items-center gap-2 mb-4">
            <div class="w-9 h-9 rounded-xl bg-gradient-to-br from-indigo-500 to-sky-400 flex items-center justify-center font-black text-slate-900">B</div>
            <span class="text-xl font-bold tracking-tight"><?= $appName ?></span>
            <span class="ml-2 inline-flex items-center px-2 py-0.5 rounded-full text-xs font-semibold ring-1 <?= $modeClass ?>"><?= htmlspecialchars($modeLabel) ?></span>
        </div>
        <!-- Lab controls available pre-login too, so an instructor can hide the
             hints/OTP and set difficulty on the auth pages. -->
        <div class="mb-6 flex items-center gap-2 flex-wrap"><?= lab_controls_html() ?><?= theme_toggle_button() ?></div>
        <div class="w-full max-w-md bg-slate-900/70 ring-1 ring-slate-800 rounded-2xl shadow-2xl p-8">
            <?= $page_content ?>
        </div>
        <p class="mt-6 text-xs text-slate-600">&#9888; Intentionally vulnerable application &mdash; local security training only.</p>
    </div>
<?php else: ?>
    <!-- ===================== APP SHELL (post-login) ===================== -->
    <div class="min-h-full flex">
        <!-- Sidebar -->
        <aside class="w-60 shrink-0 bg-slate-900/60 ring-1 ring-slate-800 flex flex-col">
            <div class="h-16 flex items-center gap-2 px-5 border-b border-slate-800">
                <div class="w-8 h-8 rounded-lg bg-gradient-to-br from-indigo-500 to-sky-400 flex items-center justify-center font-black text-slate-900">B</div>
                <span class="text-lg font-bold tracking-tight"><?= $appName ?></span>
            </div>
            <nav class="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
                <?php foreach ($nav as $item) { echo nav_item($item, $active); } ?>
                <div class="my-3 border-t border-slate-800"></div>
                <?php foreach ($navTools as $item) { echo nav_item($item, $active); } ?>
                <?php
                // Admin link: shown to REAL admins (role check). Hiding it is NOT
                // access control — see admin.l4.
                //
                // admin.l4 LEVEL 1 (broken authz via a client-controlled flag):
                // the spoofable is_admin signal (is_admin cookie/param or
                // X-Admin header) ALSO reveals this link, so flipping the flag to
                // true makes the menu appear and flipping it to false hides it —
                // demonstrating the full client-side privilege-escalation path
                // (flip flag -> menu shows -> click through to the admin panel).
                $showAdmin = $user && (($user['role'] ?? '') === 'admin');
                if (!$showAdmin && $user
                        && engine()->getVulnLevel('admin', 'l4') === 1
                        && client_claims_admin()) {
                    $showAdmin = true;
                }
                if ($showAdmin) {
                    echo nav_item(['admin', 'Admin', '/admin', 'M12 1l9 4v6c0 5-3.8 9.4-9 11-5.2-1.6-9-6-9-11V5l9-4z'], $active);
                }
                ?>
            </nav>
        </aside>

        <!-- Main column -->
        <div class="flex-1 flex flex-col min-w-0">
            <!-- Navbar -->
            <header class="h-16 shrink-0 bg-slate-900/60 ring-1 ring-slate-800 flex items-center justify-between px-6">
                <h1 class="text-base font-semibold text-slate-200"><?= $title ?></h1>
                <div class="flex items-center gap-3">
                    <span class="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-semibold ring-1 <?= $modeClass ?>"><?= htmlspecialchars($modeLabel) ?></span>
                    <?= lab_controls_html() ?>
                    <?= theme_toggle_button() ?>
                    <?php if ($user): ?>
                        <div class="relative group">
                            <button class="flex items-center gap-2 text-sm text-slate-300 hover:text-white">
                                <span class="w-8 h-8 rounded-full bg-slate-700 flex items-center justify-center text-xs font-bold"><?= htmlspecialchars(strtoupper(substr((string) $user['name'], 0, 1))) ?></span>
                                <span class="hidden sm:block"><?= htmlspecialchars((string) $user['name']) ?></span>
                                <svg class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M19 9l-7 7-7-7"/></svg>
                            </button>
                            <div class="absolute right-0 mt-2 w-48 bg-slate-800 ring-1 ring-slate-700 rounded-lg shadow-xl py-1 hidden group-hover:block z-20">
                                <div class="px-4 py-2 text-xs text-slate-400 border-b border-slate-700"><?= htmlspecialchars((string) $user['customer_id']) ?> &middot; <?= htmlspecialchars((string) $user['role']) ?></div>
                                <a href="<?= $url ?>/profile" class="block px-4 py-2 text-sm text-slate-300 hover:bg-slate-700">Profile</a>
                                <form method="post" action="<?= $url ?>/logout" class="block">
                                    <button type="submit" class="w-full text-left px-4 py-2 text-sm text-red-300 hover:bg-slate-700">Sign out</button>
                                </form>
                            </div>
                        </div>
                    <?php else: ?>
                        <a href="<?= $url ?>/login" class="text-sm text-indigo-300 hover:text-indigo-200">Sign in</a>
                    <?php endif; ?>
                </div>
            </header>

            <!-- Content -->
            <main class="flex-1 overflow-y-auto p-6">
                <div class="max-w-5xl mx-auto">
                    <?= $page_content ?>
                </div>
            </main>

            <!-- Footer -->
            <footer class="shrink-0 border-t border-slate-800 px-6 py-3 text-xs text-slate-600 flex justify-between">
                <span><?= $appName ?> v<?= htmlspecialchars(APP_VERSION) ?> &middot; <?= htmlspecialchars(APP_ENV) ?></span>
                <span>&#9888; Training sandbox &mdash; do not use real data</span>
            </footer>
        </div>
    </div>
<?php endif; ?>
</body>
</html>
