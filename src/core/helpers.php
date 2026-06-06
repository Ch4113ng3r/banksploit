<?php

declare(strict_types=1);

/**
 * Shared view + request helpers for BankSploit modules.
 */

if (!function_exists('render_page')) {
    /**
     * Wrap module HTML in the shared dark BankSploit layout and print it.
     *
     * @param string $title Page <title> (and visible heading).
     * @param string $body  Inner HTML for the card body (already escaped by caller).
     */
    function render_page(string $title, string $body): void
    {
        header('Content-Type: text/html; charset=utf-8');
        $app = htmlspecialchars(APP_NAME);
        $t   = htmlspecialchars($title);
        echo <<<HTML
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>{$app} &middot; {$t}</title>
    <style>
        :root { color-scheme: dark; }
        * { box-sizing: border-box; }
        body {
            font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
            background: #0b1020; color: #e6e6e6; margin: 0; min-height: 100vh;
            display: flex; align-items: center; justify-content: center; padding: 1.5rem;
        }
        .card {
            background: #131a30; border: 1px solid #233056; border-radius: 16px;
            padding: 2.25rem 2.5rem; width: 100%; max-width: 380px;
            box-shadow: 0 20px 60px rgba(0,0,0,.4);
        }
        h1 { margin: 0 0 1.25rem; font-size: 1.5rem; }
        label { display: block; font-size: .8rem; color: #9aa5c4; margin: .75rem 0 .25rem; }
        input[type=text], input[type=password] {
            width: 100%; padding: .6rem .7rem; border-radius: 8px;
            border: 1px solid #233056; background: #0b1020; color: #e6e6e6; font-size: .95rem;
        }
        button {
            margin-top: 1.25rem; width: 100%; padding: .65rem; border: 0; border-radius: 8px;
            background: #7aa2f7; color: #0b1020; font-weight: 600; font-size: .95rem; cursor: pointer;
        }
        button:hover { background: #93b4f9; }
        a { color: #7aa2f7; }
        .alert { padding: .6rem .75rem; border-radius: 8px; font-size: .85rem; margin-bottom: 1rem; }
        .alert-error { background: #2a1620; border: 1px solid #f7768e; color: #f7768e; }
        .alert-ok    { background: #16241c; border: 1px solid #9ece6a; color: #9ece6a; }
        .muted { color: #9aa5c4; font-size: .8rem; margin-top: 1rem; }
        .warn { color: #f7768e; font-size: .75rem; margin-top: 1.25rem;
                border-top: 1px solid #233056; padding-top: .9rem; }
        code { color: #c0caf5; }
    </style>
</head>
<body>
    <div class="card">
        <h1>{$t}</h1>
        {$body}
        <div class="warn">&#9888; Intentionally vulnerable &mdash; local training only.</div>
    </div>
</body>
</html>
HTML;
    }
}

if (!function_exists('redirect')) {
    /**
     * Send a Location redirect (absolute, built from APP_URL) and stop.
     */
    function redirect(string $path): void
    {
        $path = '/' . ltrim($path, '/');
        header('Location: ' . APP_URL . $path);
        exit;
    }
}

// --------------------------------------------------------------------------
// Service registry — index.php registers the shared singletons here so route
// handler files (included by Router) can reach them without globals juggling.
// --------------------------------------------------------------------------

if (!function_exists('bs_register')) {
    function bs_register(string $key, mixed $value): void
    {
        $GLOBALS['__bs'][$key] = $value;
    }

    function engine(): TrainingEngine
    {
        return $GLOBALS['__bs']['engine'];
    }

    function auth(): Auth
    {
        return $GLOBALS['__bs']['auth'];
    }

    function db(): PDO
    {
        return $GLOBALS['__bs']['db'];
    }

    /**
     * Whether the request carries a spoofable, client-controlled "admin" signal
     * (an `X-Admin` header, an `is_admin` cookie, or an `is_admin` param). This
     * is NOT trustworthy — it powers the admin.l4 level-1 weakness: at that level
     * it both lets the server-side guard through AND reveals the sidebar Admin
     * link, so flipping the flag demonstrates the full privilege-escalation path.
     */
    function client_claims_admin(): bool
    {
        $hdr = $_SERVER['HTTP_X_ADMIN'] ?? '';
        if ($hdr !== '' && in_array(strtolower((string) $hdr), ['1', 'true', 'yes'], true)) {
            return true;
        }
        $cookie = $_COOKIE['is_admin'] ?? '';
        if (in_array(strtolower((string) $cookie), ['1', 'true', 'yes'], true)) {
            return true;
        }
        $param = $_REQUEST['is_admin'] ?? '';
        return in_array(strtolower((string) $param), ['1', 'true', 'yes'], true);
    }

    /**
     * A route placeholder captured by the Router (e.g. {id}).
     */
    function route_param(string $key, ?string $default = null): ?string
    {
        return Router::param($key, $default);
    }

    /**
     * Level-aware output. Returns the value RAW while the governing vuln is
     * exploitable (stored/reflected XSS sink) and HTML-escaped once it reaches
     * the secure level. Centralises the XSS branch for every page.
     */
    function vuln_out(string $value, string $module, string $vuln): string
    {
        return engine()->isVulnerable($module, $vuln)
            ? $value
            : htmlspecialchars($value, ENT_QUOTES);
    }

    /**
     * statements.g2 — GRADUATED SQL-injection filter term. Centralises how a
     * user-supplied search term is folded into a concatenated WHERE clause, so
     * every g2 call site (statements, transfer history, admin audit) shares one
     * ladder:
     *
     *   level 0: returned raw -> classic injection (e.g. UNION SELECT ...).
     *   level 1: naive blacklist — strips the words union/select/--/#/;/'
     *            case-insensitively. Blocks the obvious payloads but is bypassed
     *            with case/keyword tricks (inline-comment splitting, or a
     *            no-quote numeric context). Demonstrates "we filtered bad words".
     *   level 2: single-quotes escaped (addslashes) but STILL concatenated, so
     *            quote-broken payloads fail yet 2nd-order / numeric-context
     *            injection can remain. Demonstrates "we escaped quotes".
     *   level 3: caller MUST use a bound parameter instead — g2_is_secure()
     *            returns true and the call site takes the parameterized path.
     *
     * Returns the (possibly transformed) term to splice into the string query.
     * Only meaningful at levels 0-2; at level 3 callers branch on g2_is_secure().
     */
    function g2_term(string $term): string
    {
        $level = engine()->getVulnLevel('statements', 'g2');
        if ($level === 1) {
            // Naive blacklist of dangerous words/chars (case-insensitive).
            return (string) preg_replace(
                '/\b(union|select|insert|update|delete|drop)\b|--|#|;|\'/i',
                '',
                $term
            );
        }
        if ($level === 2) {
            // Escape quotes but keep concatenating (still injectable in some
            // contexts; quote-based UNION payloads are defused).
            return addslashes($term);
        }
        // level 0 (raw) and level 3 (unused — caller goes parameterized).
        return $term;
    }

    /**
     * True once statements.g2 is fully fixed (level 3) — the call site should
     * use a bound/parameterized query rather than g2_term().
     */
    function g2_is_secure(): bool
    {
        return !engine()->isVulnerable('statements', 'g2');
    }

    /**
     * core.l18 — GRADUATED error disclosure. Centralises how an exception is
     * surfaced to the client across every l18 call site:
     *
     *   level 0: full raw message (SQL text, schema, file paths) — verbose.
     *   level 1: only the driver's SQLSTATE class is shown (e.g. "Database
     *            error [42S22]") — leaks the error category but not the query.
     *   level 2: a generic message PLUS a correlation id; the detail is logged
     *            server-side (error_log) only — minor leak (that an error type
     *            occurred) but no schema.
     *   level 3: a single generic message, nothing logged to the client.
     *
     * @param Throwable $e        the caught exception
     * @param string    $generic  the safe message to show at higher levels
     */
    function l18_error(Throwable $e, string $generic = 'An error occurred.'): string
    {
        $level = engine()->getVulnLevel('core', 'l18');
        // @vuln-start: verbose errors — raw message / SQLSTATE leaked (core.l18)
        if ($level === 0) {
            return $e->getMessage();                       // fully verbose
        }
        if ($level === 1) {
            $code = $e instanceof PDOException ? (string) ($e->errorInfo[0] ?? $e->getCode()) : (string) $e->getCode();
            return $generic . ' [' . $code . ']';          // leaks SQLSTATE only
        }
        // @vuln-end
        // @fix-start: generic error to client, detail logged server-side only (core.l18)
        if ($level === 2) {
            $ref = substr(bin2hex(random_bytes(4)), 0, 8);
            error_log("[l18:$ref] " . $e->getMessage());   // detail server-side
            return $generic . ' (ref ' . $ref . ')';
        }
        return $generic;                                   // level 3: nothing leaks
        // @fix-end
    }
}

// --------------------------------------------------------------------------
// Lab mode — when on, pages show the yellow vuln-hint banners and Lab UI.
// Toggled via ?lab=1 / ?lab=0 (persisted in the session) so a trainer can
// flip it without a separate settings screen.
// --------------------------------------------------------------------------

if (!function_exists('lab_mode')) {
    function lab_mode(): bool
    {
        if (isset($_GET['lab'])) {
            $on = $_GET['lab'] === '1' || strtolower((string) $_GET['lab']) === 'on';
            if (class_exists('Session')) {
                Session::set('lab_mode', $on);
            }
            return $on;
        }
        if (class_exists('Session') && Session::has('lab_mode')) {
            return (bool) Session::get('lab_mode');
        }
        // Default: on in development so the training UI is visible out of the box.
        return APP_ENV !== 'production';
    }

    /**
     * Human label for a vuln level (0-3).
     */
    function level_label(int $level): string
    {
        return match (true) {
            $level >= 3 => 'Secure Mode',
            default     => 'Vuln Mode',
        };
    }

    /**
     * Whether the per-page vulnerability hint banner should AUTO-REVEAL its
     * contents (spoilers shown immediately) or start COLLAPSED behind a
     * "Reveal" button so the learner can try first.
     *
     * Central setting lives in the session ('lab_reveal'), toggled via
     * ?reveal=1 / ?reveal=0 (so the navbar control can flip it globally).
     * Default: collapsed (false) — give the learner a chance to try.
     *
     * Pages may override per-render via lab_hint_banner(..., $forceReveal).
     */
    function lab_reveal_mode(): bool
    {
        if (isset($_GET['reveal'])) {
            $on = $_GET['reveal'] === '1' || strtolower((string) $_GET['reveal']) === 'on';
            if (class_exists('Session')) {
                Session::set('lab_reveal', $on);
            }
            return $on;
        }
        if (class_exists('Session') && Session::has('lab_reveal')) {
            return (bool) Session::get('lab_reveal');
        }
        return false; // default: collapsed, let them try
    }
}

// --------------------------------------------------------------------------
// Request input helpers — unify JSON body, form body and query into one bag
// so handlers work identically for the HTML forms and the JSON API.
// --------------------------------------------------------------------------

if (!function_exists('request_input')) {
    /**
     * Merged input: JSON body (if any) overlaid with $_POST and $_GET.
     * Cached per request.
     *
     * @return array<string, mixed>
     */
    function request_input(): array
    {
        static $cache = null;
        if ($cache !== null) {
            return $cache;
        }
        $data = [];
        $raw  = file_get_contents('php://input');
        if (is_string($raw) && $raw !== '') {
            $json = json_decode($raw, true);
            if (is_array($json)) {
                $data = $json;
            }
        }
        $cache = array_merge($_GET, $data, $_POST);
        return $cache;
    }

    function input(string $key, mixed $default = null): mixed
    {
        return request_input()[$key] ?? $default;
    }

    /**
     * True when the client wants JSON (API route or Accept/Content-Type JSON).
     */
    function wants_json(): bool
    {
        $uri = $_SERVER['REQUEST_URI'] ?? '';
        if (str_starts_with($uri, '/api/')) {
            return true;
        }
        $accept = $_SERVER['HTTP_ACCEPT'] ?? '';
        $ctype  = $_SERVER['CONTENT_TYPE'] ?? '';
        return str_contains($accept, 'application/json')
            || str_contains($ctype, 'application/json');
    }
}

// --------------------------------------------------------------------------
// JSON response helper for the API routes.
// --------------------------------------------------------------------------

if (!function_exists('json_response')) {
    /**
     * Emit a JSON response and stop.
     *
     * @param array<string, mixed> $data
     */
    function json_response(array $data, int $status = 200): void
    {
        http_response_code($status);
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        exit;
    }
}

// --------------------------------------------------------------------------
// Flash messages — one-shot notices carried across a redirect.
// --------------------------------------------------------------------------

if (!function_exists('flash')) {
    function flash(string $type, string $message): void
    {
        if (class_exists('Session')) {
            $all = Session::get('_flash', []);
            $all[] = ['type' => $type, 'message' => $message];
            Session::set('_flash', $all);
        }
    }

    /**
     * Pull and clear flashes.
     *
     * @return list<array{type:string,message:string}>
     */
    function take_flashes(): array
    {
        if (!class_exists('Session')) {
            return [];
        }
        $all = Session::get('_flash', []);
        Session::remove('_flash');
        return is_array($all) ? $all : [];
    }
}

// --------------------------------------------------------------------------
// Layout renderer — wraps page content in templates/layout.php (the Tailwind
// app shell). Falls back to the simple card layout for unauthenticated pages
// via the $shell flag.
// --------------------------------------------------------------------------

if (!function_exists('theme_assets')) {
    /**
     * Light/Dark theme support, emitted once in <head> on every page. Dark by
     * default; toggling adds `theme-light` to <html> and the CSS remaps the dark
     * slate palette to light. Choice persists in localStorage, applied pre-paint
     * to avoid a flash. The code-viewer modal stays dark on purpose.
     */
    function theme_assets(): string
    {
        return <<<'HTML'
<style id="bs-theme-light">
html.theme-light body { background: #eef2f7 !important; }
html.theme-light [class*="bg-slate-9"] { background-color: #ffffff !important; }
html.theme-light [class*="bg-slate-8"] { background-color: #e7edf3 !important; }
html.theme-light [class*="ring-slate"] { --tw-ring-color: #cbd5e1 !important; }
html.theme-light [class*="border-slate"] { border-color: #cbd5e1 !important; }
html.theme-light [class*="text-slate-1"],
html.theme-light [class*="text-slate-2"],
html.theme-light [class*="text-slate-3"] { color: #1e293b !important; }
html.theme-light [class*="text-slate-4"] { color: #475569 !important; }
html.theme-light [class*="text-slate-5"],
html.theme-light [class*="text-slate-6"] { color: #64748b !important; }
html.theme-light [class*="text-white"] { color: #0f172a !important; }
html.theme-light [class*="divide-slate"] > * { border-color: #e2e8f0 !important; }
/* Accent text: the dark theme uses light (200/300/400) accent shades that wash
   out on a light background. Remap each hue to a readable ~700 shade so amounts,
   links, badges and lab banners stay legible in light mode. */
html.theme-light [class*="text-indigo-"]  { color: #4338ca !important; }
html.theme-light [class*="text-violet-"],
html.theme-light [class*="text-purple-"]  { color: #6d28d9 !important; }
html.theme-light [class*="text-fuchsia-"] { color: #a21caf !important; }
html.theme-light [class*="text-blue-"]     { color: #1d4ed8 !important; }
html.theme-light [class*="text-sky-"]      { color: #0369a1 !important; }
html.theme-light [class*="text-cyan-"]     { color: #0e7490 !important; }
html.theme-light [class*="text-teal-"]     { color: #0f766e !important; }
html.theme-light [class*="text-emerald-"]  { color: #047857 !important; }
html.theme-light [class*="text-green-"]    { color: #15803d !important; }
html.theme-light [class*="text-lime-"]     { color: #4d7c0f !important; }
html.theme-light [class*="text-yellow-"]   { color: #854d0e !important; }
html.theme-light [class*="text-amber-"]    { color: #b45309 !important; }
html.theme-light [class*="text-orange-"]   { color: #c2410c !important; }
html.theme-light [class*="text-red-"]      { color: #b91c1c !important; }
html.theme-light [class*="text-rose-"]     { color: #be123c !important; }
html.theme-light [class*="text-pink-"]     { color: #be185d !important; }
</style>
<script>
(function(){try{if(localStorage.getItem('bs_theme')==='light')document.documentElement.classList.add('theme-light');}catch(e){}})();
if(!window.bsToggleTheme){window.bsToggleTheme=function(){
  var on=document.documentElement.classList.toggle('theme-light');
  try{localStorage.setItem('bs_theme',on?'light':'dark');}catch(e){}
  document.querySelectorAll('[data-theme-btn]').forEach(function(b){b.textContent=on?'Light':'Dark';});
};}
document.addEventListener('DOMContentLoaded',function(){
  var on=document.documentElement.classList.contains('theme-light');
  document.querySelectorAll('[data-theme-btn]').forEach(function(b){b.textContent=on?'Light':'Dark';});
});
</script>
HTML;
    }

    /** Theme toggle button placed in every page's control area. */
    function theme_toggle_button(): string
    {
        return '<button type="button" data-theme-btn onclick="bsToggleTheme()" '
            . 'title="Switch light / dark theme" '
            . 'class="text-xs px-2.5 py-1 rounded-full ring-1 font-semibold '
            . 'bg-slate-700/40 text-slate-300 ring-slate-600/40 hover:bg-slate-600/60">Dark</button>';
    }
}

if (!function_exists('render_layout')) {
    /**
     * Render a full page using the Tailwind layout shell.
     *
     * @param string               $title   Page title.
     * @param string               $content Inner HTML for the content area.
     * @param array<string, mixed> $opts    'active' (sidebar key), 'auth_shell'
     *                                       (bool: minimal centered shell for
     *                                       login/register), 'vuln_ids' (list of
     *                                       vuln IDs for the lab hint banner).
     */
    function render_layout(string $title, string $content, array $opts = []): void
    {
        header('Content-Type: text/html; charset=utf-8');
        $layout = __DIR__ . '/../templates/layout.php';
        // Expose to the template scope.
        $page_title   = $title;
        $page_content = $content;
        $active       = $opts['active'] ?? '';
        $auth_shell   = (bool) ($opts['auth_shell'] ?? false);
        $vuln_ids     = $opts['vuln_ids'] ?? [];
        require $layout;
    }

    /**
     * Build the yellow lab-mode hint banner listing the vulns on this page.
     * Returns '' when lab mode is off or there are no vulns to show.
     *
     * @param list<string> $vulnIds  e.g. ['auth.g1','auth.l11']
     */
    function lab_hint_banner(array $vulnIds, ?bool $forceReveal = null): string
    {
        if ($vulnIds === []) {
            return '';
        }
        $eng  = engine();
        $all  = $eng->getAllVulns();
        $rows = '';
        $pageVulns = [];
        $levels    = [];
        foreach ($vulnIds as $ref) {
            [$mod, $vuln] = array_pad(explode('.', $ref, 2), 2, '');
            $e = $all['modules'][$mod][$vuln] ?? null;
            if (!is_array($e)) {
                continue;
            }
            $pageVulns[] = $mod . '.' . $vuln;
            $level = (int) ($e['level'] ?? 0);
            $levels[] = $level;
            $badge = $level >= 3 ? 'bg-emerald-200 text-emerald-900' : 'bg-red-200 text-red-900';
            $state = $level >= 3 ? 'patched' : ('level ' . $level);
            $rows .= '<li class="mb-1"><span class="font-mono text-xs px-1.5 py-0.5 rounded ' . $badge . '">'
                  . htmlspecialchars((string) $e['id']) . ' &middot; ' . htmlspecialchars($state) . '</span> '
                  . '<span class="font-semibold">' . htmlspecialchars((string) $e['title']) . '</span> '
                  . '<span class="text-yellow-800">&mdash; ' . htmlspecialchars((string) ($e['attack_scenario'] ?? '')) . '</span></li>';
        }
        if ($pageVulns === []) {
            return '';
        }

        // Uniform page level (to highlight the active Lx button); null if mixed.
        $uniform   = (count(array_unique($levels)) === 1) ? $levels[0] : null;
        $vulnsAttr = htmlspecialchars(implode(',', $pageVulns), ENT_QUOTES);

        // --- LEVEL BAR (ALWAYS shown, even when Lab is OFF) -----------------
        // Neutral slate bar with L0-L3 buttons for THIS page's vulns. It does
        // NOT name the vulns (that would leak the hint), so it is safe with Lab
        // off. The active level is highlighted.
        $lvlBtns = '';
        foreach ([0, 1, 2, 3] as $lv) {
            $hl = ($uniform === $lv)
                ? 'bg-indigo-500 text-slate-950 ring-1 ring-indigo-300'
                : 'bg-slate-700/60 text-slate-300 hover:bg-indigo-500 hover:text-slate-950';
            $lvlBtns .= '<button type="button" onclick="labSetPageLevel(this,' . $lv . ')" '
                . 'class="text-xs font-semibold rounded px-2 py-0.5 ml-1 ' . $hl . '">L' . $lv . '</button>';
        }
        $mixed = $uniform === null ? ' <span class="text-amber-400">(mixed)</span>' : '';
        $levelBar = '<div class="mt-6 rounded-lg bg-slate-900/60 ring-1 ring-slate-800 px-3 py-2 '
            . 'text-xs text-slate-400 flex items-center justify-between flex-wrap gap-2" data-lab-level data-vulns="' . $vulnsAttr . '">'
            . '<span>Difficulty for this page' . $mixed . '</span>'
            . '<span class="flex items-center"><span class="mr-1">Set level:</span>' . $lvlBtns . '</span>'
            . '</div>';

        // --- YELLOW HINT BOX (only when Lab is ON) -------------------------
        $hintBox = '';
        if (lab_mode() && $rows !== '') {
            $reveal     = $forceReveal ?? lab_reveal_mode();
            $bodyHidden = $reveal ? '' : ' hidden';
            $btnLabel   = $reveal ? 'Hide' : 'Reveal ' . count($pageVulns) . ' &darr;';
            $hintBox = '<div class="mt-3 rounded-lg border border-yellow-400 bg-yellow-100 text-yellow-900 p-4 text-sm" data-lab-banner>'
                . '<div class="flex items-center justify-between flex-wrap gap-2">'
                . '<div class="font-bold">&#9888; Lab Mode &mdash; vulnerabilities on this page</div>'
                . '<button type="button" onclick="labToggleHints(this)" '
                . 'class="text-xs font-semibold rounded bg-yellow-300 hover:bg-yellow-400 px-2 py-1">' . $btnLabel . '</button>'
                . '</div>'
                . '<ul class="list-none pl-0 mt-2 lab-hint-body' . $bodyHidden . '">' . $rows . '</ul>'
                . '</div>';
        }

        // Inline code-reveal modal (Lab Mode only) for the SAME vulns. Appending
        // it here rolls the feature out to every page that shows a hint banner.
        return $levelBar . $hintBox . lab_banner_scripts() . lab_code_panel($pageVulns);
    }

    /**
     * Inline JS used by the lab hint box + per-page level bar. Defined once
     * (idempotent window guards) so it is safe to emit on every banner.
     */
    function lab_banner_scripts(): string
    {
        return '<script>'
            . 'if(!window.labToggleHints){window.labToggleHints=function(btn){'
            . 'var b=btn.closest("[data-lab-banner]").querySelector(".lab-hint-body");'
            . 'var h=b.classList.toggle("hidden");'
            . 'btn.innerHTML=h?"Reveal &darr;":"Hide";};}'
            . 'if(!window.labSetPageLevel){window.labSetPageLevel=function(btn,lv){'
            . 'var vulns=btn.closest("[data-lab-level]").getAttribute("data-vulns").split(",").filter(Boolean);'
            . 'fetch("' . APP_URL . '/api/v1/training/set-level",{method:"POST",headers:{"Content-Type":"application/json"},'
            . 'body:JSON.stringify({level:lv,vulns:vulns})}).then(function(){location.reload();});};}'
            . '</script>';
    }

    /**
     * Central lab controls for the navbar / auth shell: Lab on/off toggle, a
     * Hints reveal toggle (only when Lab is on), and an "All -> L0-L3" control
     * that sets EVERY vuln to a level. The level control is ALWAYS shown
     * (only the yellow hint box is Lab-gated). The active uniform global level
     * is highlighted.
     */
    function lab_controls_html(): string
    {
        if (!class_exists('TrainingEngine')) {
            return '';
        }
        $eng  = engine();
        $url  = htmlspecialchars(APP_URL);
        $here = $_SERVER['REQUEST_URI'] ?? '/dashboard';
        $toggle = static function (string $key, string $val) use ($here): string {
            $b = preg_replace('/([?&])' . preg_quote($key, '/') . '=[^&]*(&|$)/', '$1', $here);
            $b = rtrim((string) $b, '?&');
            return htmlspecialchars($b . (str_contains($b, '?') ? '&' : '?') . $key . '=' . $val);
        };
        $labOn    = lab_mode();
        $revealOn = lab_reveal_mode();

        // Uniform global level across all vulns (null if mixed) for highlight.
        $levels = [];
        foreach ($eng->getAllVulns()['modules'] as $vs) {
            foreach ($vs as $v) {
                $levels[] = (int) ($v['level'] ?? 0);
            }
        }
        $uniform = (count(array_unique($levels)) === 1) ? $levels[0] : null;

        $labCls = $labOn
            ? 'bg-yellow-400/15 text-yellow-300 ring-yellow-400/30'
            : 'bg-slate-700/40 text-slate-400 ring-slate-600/40';

        $h = '<div class="flex items-center gap-2 flex-wrap">';
        $h .= '<a href="' . $toggle('lab', $labOn ? '0' : '1') . '" '
            . 'title="Toggle Lab Mode (shows/hides the yellow vulnerability hint bar)" '
            . 'class="text-xs px-2.5 py-1 rounded-full ring-1 font-semibold ' . $labCls . '">Lab: ' . ($labOn ? 'ON' : 'OFF') . '</a>';

        if ($labOn) {
            $rvCls = $revealOn
                ? 'bg-emerald-400/15 text-emerald-300 ring-emerald-400/30'
                : 'bg-slate-700/40 text-slate-400 ring-slate-600/40';
            $h .= '<a href="' . $toggle('reveal', $revealOn ? '0' : '1') . '" '
                . 'title="Toggle whether vulnerability hints auto-reveal" '
                . 'class="text-xs px-2.5 py-1 rounded-full ring-1 font-semibold ' . $rvCls . '">Hints: ' . ($revealOn ? 'shown' : 'hidden') . '</a>';
        }

        // Central level control (ALWAYS shown), active level highlighted.
        $btns = '';
        foreach ([0, 1, 2, 3] as $lv) {
            $hl = ($uniform === $lv)
                ? 'bg-indigo-500 text-slate-950 ring-1 ring-indigo-300'
                : 'bg-slate-700/50 text-slate-300 hover:bg-indigo-500 hover:text-slate-950';
            $btns .= '<button type="button" onclick="labSetAllLevels(' . $lv . ')" '
                . 'class="rounded px-1.5 py-0.5 font-semibold ' . $hl . '">L' . $lv . '</button>';
        }
        $h .= '<span class="flex items-center gap-1 text-xs text-slate-400">'
            . '<span class="hidden sm:inline">All&rarr;</span>' . $btns . '</span>';

        $h .= '<script>if(!window.labSetAllLevels){window.labSetAllLevels=function(lv){'
            . 'if(!confirm("Set ALL vulnerabilities to level "+lv+"?"))return;'
            . 'fetch("' . $url . '/api/v1/training/set-level",{method:"POST",headers:{"Content-Type":"application/json"},'
            . 'body:JSON.stringify({level:lv,all:true})}).then(function(){location.reload();});};}</script>';
        $h .= '</div>';
        return $h;
    }
}

if (!function_exists('lab_code_panel')) {
    /**
     * Inline, level-aware "Vulnerable vs. Secure" code explorer for a page.
     *
     * Gated to Lab Mode and hidden behind an on/off switch. When opened it shows:
     *   - a dropdown to pick WHICH of the page's vulnerabilities to inspect;
     *   - per-vuln Level buttons (L0-L3) that set that vuln's LIVE level and
     *     reload, so the code shown matches the level you are exploiting;
     *   - side-by-side panes: the vulnerable code for the current level beside
     *     the secure level-3 fix. Panes are resizable; font size is adjustable.
     *
     * Level granularity: a marker label may carry a leading [L0]/[L1]/[L2] tag
     * (or a range like [L0-2]); such a block renders only when the vuln's
     * current level is in range. Untagged blocks render at every vuln level.
     * When a vuln is patched (L3) the left pane shows the level-0 code for
     * reference. Re-uses the marker parser + cc-* styling from code_compare.php.
     *
     * Open state, selected vuln and font size persist in localStorage so the
     * reload triggered by a level change is seamless.
     *
     * @param list<string> $vulnIds e.g. ['auth.g1','auth.l11']
     */
    function lab_code_panel(array $vulnIds): string
    {
        if (!lab_mode() || $vulnIds === []) {
            return '';
        }
        // The tr_* marker helpers live with the training module.
        $trainShared = __DIR__ . '/../training/_shared.php';
        if (is_file($trainShared)) {
            require_once $trainShared;
        }
        if (!function_exists('tr_vuln_sources') || !function_exists('tr_parse_markers')) {
            return '';
        }

        $modulesRoot = __DIR__ . '/../modules/';

        // Map a marker label's optional [L..] tag to the set of levels it
        // applies to. Untagged -> null (applies at every vulnerable level).
        // Supports [L0], [L2], ranges [L0-2] and lists [L0,L2].
        $levelsFromLabel = static function (string $label): ?array {
            if (!preg_match('/^\s*\[L([0-9](?:[-,]L?[0-9])*)\]/i', $label, $m)) {
                return null;
            }
            $levels = [];
            foreach (explode(',', $m[1]) as $part) {
                $part = str_ireplace('L', '', $part);
                if (str_contains($part, '-')) {
                    [$a, $b] = array_map('intval', explode('-', $part, 2));
                    for ($i = min($a, $b); $i <= max($a, $b); $i++) {
                        $levels[] = $i;
                    }
                } elseif ($part !== '') {
                    $levels[] = (int) $part;
                }
            }
            return $levels;
        };

        // Render marked lines into numbered rows. When $level is not null the
        // vuln pane shows ONLY blocks whose [L..] tag covers that level, so the
        // code matches the level being exploited; untagged blocks always show.
        $renderLines = static function (array $parsed, string $hlClass, ?int $level) use ($levelsFromLabel): string {
            $out = '';
            foreach ($parsed['lines'] as $ln) {
                if (empty($ln['hl'])) {
                    continue;
                }
                // Never render a marker comment as code (adjacent vuln/fix blocks).
                if (preg_match('/@(?:vuln|fix)-(?:start|end)/', (string) $ln['text'])) {
                    continue;
                }
                if ($level !== null) {
                    $set = $levelsFromLabel((string) ($ln['label'] ?? ''));
                    if ($set !== null && !in_array($level, $set, true)) {
                        continue;
                    }
                }
                $text = htmlspecialchars($ln['text'] === '' ? ' ' : $ln['text'], ENT_QUOTES);
                $out .= '<div class="cc-line ' . $hlClass . '"><span class="cc-num">'
                      . (int) $ln['n'] . '</span>' . $text . '</div>';
            }
            return $out;
        };

        $eng      = engine();
        $sections = '';
        $options  = '';
        $first    = true;
        foreach ($vulnIds as $ref) {
            [$mod, $vid] = array_pad(explode('.', (string) $ref, 2), 2, '');
            if ($mod === '' || $vid === '') {
                continue;
            }
            $src   = tr_vuln_sources($mod, $vid);
            $key   = $src['key'] ?? strtolower($mod . '.' . $vid);
            $vfile = $src['vuln'] ?? null;
            $sfile = $src['secure'] ?? null;

            $curLevel = $eng->getVulnLevel($mod, $vid);
            // At the secure level there is no live vuln code path; fall back to
            // level-0 code on the left so the comparison is never empty.
            $effLevel = $curLevel >= 3 ? 0 : $curLevel;

            $vBody = $vfile ? $renderLines(tr_parse_markers($vfile, 'vuln', $key), 'cc-vuln', $effLevel) : '';
            $sBody = $sfile ? $renderLines(tr_parse_markers($sfile, 'fix', $key), 'cc-fix', null) : '';
            // Graduated vulns keep BOTH kinds in one file; if the secure file
            // yielded nothing, look for the @fix block in the vuln file.
            if ($sBody === '' && $vfile) {
                $sBody = $renderLines(tr_parse_markers($vfile, 'fix', $key), 'cc-fix', null);
            }
            if ($vBody === '' && $sBody === '') {
                continue; // nothing marked for this vuln — skip silently
            }

            $meta  = function_exists('tr_find_vuln') ? tr_find_vuln($mod . '.' . $vid) : null;
            $idTxt = $meta ? (string) $meta['id'] : strtoupper((string) $ref);
            $ttl   = $meta ? (string) $meta['title'] : (string) $ref;
            $title = htmlspecialchars($idTxt . ' · ' . $ttl);
            $vRel  = $vfile ? htmlspecialchars(str_replace($modulesRoot, '', $vfile)) : '(n/a)';
            $sRel  = $sfile ? htmlspecialchars(str_replace($modulesRoot, '', $sfile)) : $vRel;
            if ($vBody === '') {
                $vBody = '<div class="cc-line cc-empty">// no vulnerable code at this level</div>';
            }
            if ($sBody === '') {
                $sBody = '<div class="cc-line cc-empty">// secured by removing the sink — see the vulnerable side</div>';
            }

            $refAttr  = htmlspecialchars((string) $ref, ENT_QUOTES);
            $options .= '<option value="' . $refAttr . '">' . $title . '</option>';

            // Per-vuln level buttons: set this vuln's LIVE level and reload, so
            // the code shown tracks the level you are exploiting. Active level
            // is highlighted.
            $lvlBtns = '';
            foreach ([0, 1, 2, 3] as $lv) {
                $active = ($curLevel === $lv)
                    ? 'bg-indigo-500 text-slate-950 ring-1 ring-indigo-300'
                    : 'bg-slate-700/60 text-slate-300 hover:bg-indigo-500 hover:text-slate-950';
                $lvlBtns .= '<button type="button" onclick="labCodeSetLevel(\'' . $refAttr . '\',' . $lv . ')" '
                    . 'class="text-xs font-semibold rounded px-2 py-0.5 ' . $active . '">L' . $lv . '</button>';
            }
            $curBadge = $curLevel >= 3
                ? '<span class="text-emerald-300">secure (L3)</span>'
                : '<span class="text-red-300">level ' . $curLevel . '</span>';
            $refNote = $curLevel >= 3
                ? '<div class="text-xs text-amber-300/70 mb-2">Patched (L3) &mdash; showing level-0 code on the left for reference.</div>'
                : '';

            $sections .= '<div class="lab-code-section hidden" data-vuln="' . $refAttr . '" data-title="' . $title . '">'
                . '<div class="flex items-center justify-between flex-wrap gap-2 mb-2">'
                . '<div class="text-xs text-slate-400">Live level: ' . $curBadge . '</div>'
                . '<div class="flex items-center gap-1"><span class="text-xs text-slate-500 mr-1">Set level:</span>' . $lvlBtns . '</div>'
                . '</div>'
                . $refNote
                . '<div class="cc-grid">'
                . '<div class="cc-panel"><div class="cc-head cc-head-vuln">&#9760; Vulnerable (current level) &middot; <span class="font-mono">' . $vRel . '</span></div>'
                . '<div class="cc-scroll"><pre class="cc-pre"><code class="language-php">' . $vBody . '</code></pre></div></div>'
                . '<div class="cc-panel"><div class="cc-head cc-head-fix">&#128737; Secure (L3) &middot; <span class="font-mono">' . $sRel . '</span></div>'
                . '<div class="cc-scroll"><pre class="cc-pre"><code class="language-php">' . $sBody . '</code></pre></div></div>'
                . '</div></div>';
            $first = false;
        }
        if ($sections === '') {
            return '';
        }

        // Emit highlight.js + cc-* styles + the toggle script ONCE per request.
        static $assetsEmitted = false;
        $head = '';
        if (!$assetsEmitted) {
            $assetsEmitted = true;
            $css = '<style>'
                . '.cc-panel{background:#272822;border:1px solid #3b3c35;border-radius:12px;overflow:hidden;display:flex;flex-direction:column;}'
                . '.cc-head{padding:.5rem .9rem;font-size:.72rem;font-weight:600;}'
                . '.cc-head-vuln{background:#3a1d22;color:#ff8a9b;}'
                . '.cc-head-fix{background:#16321f;color:#8ee6a8;}'
                . '.cc-grid{display:grid;grid-template-columns:1fr;gap:.75rem;}'
                . '@media(min-width:1024px){.cc-grid{grid-template-columns:1fr 1fr;}}'
                . '.cc-scroll{overflow:auto;max-height:78vh;}'
                . '.cc-pre{margin:0;padding:.5rem 0;font-size:var(--cc-font,13.5px);line-height:1.6;width:max-content;min-width:100%;}'
                . '.cc-pre code{display:block;padding:0;background:transparent!important;}'
                . '.cc-line{padding:0 .9rem 0 0;white-space:pre;}'
                . '.cc-num{display:inline-block;width:2.6rem;text-align:right;margin-right:.9rem;color:#75715e;user-select:none;}'
                . '.cc-vuln{background:rgba(255,77,90,.16);border-left:3px solid #ff4d5a;}'
                . '.cc-fix{background:rgba(80,220,130,.14);border-left:3px solid #3ddc7a;}'
                . '.cc-empty{color:#75715e;padding-left:.9rem;}'
                // Modal popup that holds the selected vuln\'s code. Sizes to its
                // content up to the viewport; both-axis scroll only when needed.
                . '.lcm-backdrop{position:absolute;inset:0;background:rgba(2,6,20,.72);}'
                . '.lcm-panel{position:relative;display:flex;flex-direction:column;width:auto;max-width:96vw;max-height:92vh;'
                . 'background:#0f1426;border:1px solid #233056;border-radius:14px;box-shadow:0 30px 80px rgba(0,0,0,.6);}'
                . '.lcm-head{display:flex;align-items:center;justify-content:space-between;gap:1rem;padding:.55rem .9rem;'
                . 'border-bottom:1px solid #233056;flex:0 0 auto;}'
                . '.lcm-body{overflow:auto;padding:1rem;}'
                . '</style>';
            // Self-hosted highlight.js (vendored) — no external CDN, works in any
            // browser/proxy and offline.
            $cdn = '/public/vendor/highlight';
            $assets = '<link rel="stylesheet" href="' . $cdn . '/monokai.min.css">'
                . '<script src="' . $cdn . '/highlight.min.js"></script>'
                . '<script src="' . $cdn . '/php.min.js"></script>';
            $js = <<<'JS'
<script>
if(!window.labCode){
  var LS={get:function(k){try{return localStorage.getItem('bs_code_'+k);}catch(e){return null;}},
          set:function(k,v){try{localStorage.setItem('bs_code_'+k,v);}catch(e){}}};
  window.labCode={
    hl:function(root){
      if(!window.hljs)return;
      root.querySelectorAll('.cc-line').forEach(function(line){
        if(line.classList.contains('cc-empty')||line.dataset.hl)return;
        var num=line.querySelector('.cc-num');if(!num)return;
        var text=line.textContent.replace(/^\s*\d+\s/,'');
        var span=document.createElement('span');
        try{span.innerHTML=hljs.highlight(text,{language:'php'}).value;}catch(e){span.textContent=text;}
        line.innerHTML='';line.appendChild(num);line.appendChild(span);line.dataset.hl='1';
      });
    },
    show:function(root,ref){
      var found=false;
      root.querySelectorAll('.lab-code-section').forEach(function(s){
        var on=s.getAttribute('data-vuln')===ref;
        s.classList.toggle('hidden',!on);if(on)found=true;
      });
      if(!found)return;
      var sec=root.querySelector('.lab-code-section[data-vuln="'+ref+'"]');
      var t=root.querySelector('.lab-code-modal-title');
      if(t&&sec)t.textContent=sec.getAttribute('data-title')||ref;
      this.open(root);LS.set('vuln',ref);
    },
    open:function(root){
      var m=root.querySelector('[data-modal]');if(!m)return;
      m.classList.remove('hidden');this.hl(root);
      LS.set('open','1');document.body.style.overflow='hidden';
    },
    close:function(root){
      var m=root.querySelector('[data-modal]');if(m)m.classList.add('hidden');
      var sel=root.querySelector('.lab-code-select');if(sel)sel.value='';
      LS.set('open','0');document.body.style.overflow='';
    },
    font:function(root,d){
      var cur=parseFloat(getComputedStyle(root).getPropertyValue('--cc-font'))||13.5;
      cur=Math.min(24,Math.max(10,cur+d));
      root.style.setProperty('--cc-font',cur+'px');LS.set('font',cur);
    }
  };
  window.labCodePick=function(sel){var root=sel.closest('[data-lab-code]');if(sel.value){window.labCode.show(root,sel.value);}else{window.labCode.close(root);}};
  window.labCodeClose=function(){document.querySelectorAll('[data-lab-code]').forEach(function(r){window.labCode.close(r);});};
  window.labCodeFont=function(btn,d){window.labCode.font(btn.closest('[data-lab-code]'),d);};
  window.labCodeSetLevel=function(ref,lv){
    LS.set('vuln',ref);LS.set('open','1');
    var root=document.querySelector('[data-lab-code]');
    var url=root?root.getAttribute('data-setlevel'):'';
    fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({level:lv,vulns:[ref]})}).then(function(){location.reload();});
  };
  document.addEventListener('keydown',function(e){if(e.key==='Escape'||e.key==='Esc')window.labCodeClose();});
  document.addEventListener('DOMContentLoaded',function(){
    document.querySelectorAll('[data-lab-code]').forEach(function(root){
      var f=LS.get('font');if(f)root.style.setProperty('--cc-font',f+'px');
      var v=LS.get('vuln');var sel=root.querySelector('.lab-code-select');
      if(LS.get('open')==='1'&&v&&sel&&Array.prototype.some.call(sel.options,function(o){return o.value===v;})){
        sel.value=v;window.labCode.show(root,v);
      }
    });
  });
}
</script>
JS;
            $head = $css . $assets . $js;
        }

        $setLevelUrl = htmlspecialchars(APP_URL . '/api/v1/training/set-level', ENT_QUOTES);

        // Bar: a single dropdown. Choosing a vulnerability opens its code in a
        // modal popup (Esc / the ✕ button / clicking the backdrop closes it).
        // The modal sizes to its content up to the viewport and scrolls on both
        // axes only when the code needs it.
        $select = '<label class="text-xs text-slate-400 flex items-center gap-2">View code for'
            . '<select class="lab-code-select bg-slate-800 ring-1 ring-slate-700 rounded px-2 py-1 text-slate-200 text-xs" onchange="labCodePick(this)">'
            . '<option value="">&mdash; select a vulnerability &mdash;</option>'
            . $options . '</select></label>';

        $fontCtl = '<div class="flex items-center gap-1 text-xs text-slate-400"><span class="mr-1">Font</span>'
            . '<button type="button" onclick="labCodeFont(this,-1)" class="rounded bg-slate-700/60 hover:bg-slate-600 px-2 py-0.5 font-bold">A&minus;</button>'
            . '<button type="button" onclick="labCodeFont(this,1)" class="rounded bg-slate-700/60 hover:bg-slate-600 px-2 py-0.5 font-bold">A+</button></div>';

        $modal = '<div class="lab-code-modal hidden fixed inset-0 z-50 flex items-center justify-center p-4" data-modal>'
            . '<div class="lcm-backdrop" onclick="labCodeClose()"></div>'
            . '<div class="lcm-panel">'
            . '<div class="lcm-head">'
            . '<div class="text-sm font-semibold text-slate-200">&#128270; <span class="lab-code-modal-title">Vulnerable vs. Secure (L3)</span></div>'
            . '<div class="flex items-center gap-3">' . $fontCtl
            . '<button type="button" onclick="labCodeClose()" title="Close (Esc)" aria-label="Close" '
            . 'class="w-7 h-7 rounded-md bg-slate-700/60 hover:bg-rose-500 hover:text-white text-slate-300 font-bold leading-none">&#10005;</button>'
            . '</div></div>'
            . '<div class="lcm-body">' . $sections . '</div>'
            . '</div></div>';

        return $head
            . '<div class="mt-4" data-lab-code data-setlevel="' . $setLevelUrl . '" style="--cc-font:13.5px">'
            . '<div class="rounded-lg bg-slate-900/60 ring-1 ring-slate-800 px-3 py-2 flex items-center justify-between flex-wrap gap-2">'
            . '<span class="text-xs text-slate-400">&#128270; Vulnerable vs. Secure (L3) code</span>'
            . $select
            . '</div>'
            . $modal
            . '</div>';
    }
}
