<?php

declare(strict_types=1);

/**
 * Side-by-side code viewer.
 *
 * ?module=transfer&vuln=l1 — reads the module's vulnerable + secure source
 * files, parses the @vuln-start/@vuln-end and @fix-start/@fix-end markers, and
 * renders two panes with highlight.js syntax highlighting. Lines inside a
 * marked block get a red (vuln) / green (fix) background. A toggle flips
 * between side-by-side and unified views. Viewing marks the vuln 'reviewed'.
 */

require_once __DIR__ . '/_shared.php';

auth()->requireAuth();

$pdo    = db();
$url    = htmlspecialchars(APP_URL);
$module = (string) input('module', '');
$vuln   = (string) input('vuln', '');

$v = tr_find_vuln($module !== '' ? $module . '.' . $vuln : $vuln);
// Resolve the file pair that actually contains THIS vuln's markers (may differ
// from the module's primary pair for secondary vulns), and the key to filter
// the highlight to just this vuln's block.
$src = $v !== null
    ? tr_vuln_sources($v['module'], $v['vid'])
    : tr_module_sources($module);
$onlyKey = $v['key'] ?? null;

// Mark this vuln 'reviewed' (don't downgrade an exploited/reviewed one — handled
// by tr_set_status stamping; we only bump hunting/found up to reviewed).
if ($v !== null) {
    $cur = tr_progress_map($pdo)[$v['key']]['status'] ?? 'hunting';
    if (in_array($cur, ['hunting', 'found'], true)) {
        tr_set_status($pdo, $v['key'], 'reviewed');
    }
}

$vulnParsed   = $src['vuln']   ? tr_parse_markers($src['vuln'], 'vuln', $onlyKey) : ['lines' => [], 'labels' => []];
$secureParsed = $src['secure'] ? tr_parse_markers($src['secure'], 'fix', $onlyKey) : ['lines' => [], 'labels' => []];

/**
 * Render a parsed file into a <pre><code> block. Highlighted lines get a
 * coloured background; the rest are plain. We escape per line and wrap each in
 * a span so highlight.js still colours tokens (it runs over the whole block).
 */
function cc_render(array $parsed, string $hlClass): string
{
    $out = '';
    foreach ($parsed['lines'] as $ln) {
        $text = htmlspecialchars($ln['text'] === '' ? ' ' : $ln['text'], ENT_QUOTES);
        $n    = $ln['n'];
        $rowCls = $ln['hl'] ? $hlClass : '';
        $out .= '<div class="cc-line ' . $rowCls . '"><span class="cc-num">' . $n . '</span>' . $text . '</div>';
    }
    return $out;
}

$vulnFile   = $src['vuln'] ? htmlspecialchars(str_replace(__DIR__ . '/../', '', $src['vuln'])) : '(none)';
$secureFile = $src['secure'] ? htmlspecialchars(str_replace(__DIR__ . '/../', '', $src['secure'])) : '(none)';
$vulnBody   = cc_render($vulnParsed, 'cc-vuln');
$secureBody = cc_render($secureParsed, 'cc-fix');

$title = $v ? htmlspecialchars($v['id'] . ' · ' . $v['title']) : 'Code viewer';
$meta  = $v ? htmlspecialchars($v['owasp'] . ' · ' . $v['cwe'] . ' · ' . $v['category']) : '';
$desc  = $v ? htmlspecialchars($v['description']) : '';
$attack = $v ? htmlspecialchars($v['attack_scenario']) : '';
$backUrl = $url . '/lab' . ($module !== '' ? '?module=' . urlencode($module) : '');

// Impact panel hints list.
$labels = array_unique(array_merge($vulnParsed['labels'], $secureParsed['labels']));
$labelList = '';
foreach ($labels as $l) {
    $labelList .= '<li class="text-slate-300">' . htmlspecialchars($l) . '</li>';
}
if ($labelList === '') {
    $labelList = '<li class="text-slate-500">No marked blocks found in source.</li>';
}

$content = <<<HTML
    <div class="flex items-center justify-between mb-4">
        <div>
            <h2 class="text-xl font-bold text-white">{$title}</h2>
            <div class="text-xs text-slate-500 mt-0.5">{$meta}</div>
        </div>
        <div class="flex items-center gap-3">
            <label class="flex items-center gap-2 text-xs text-slate-400">
                <input type="checkbox" id="unifiedToggle" onchange="toggleView()" class="accent-indigo-500"> Unified diff
            </label>
            <a href="{$backUrl}" class="text-sm text-slate-400 hover:text-slate-200">← Lab</a>
        </div>
    </div>

    <!-- impact panel -->
    <div class="rounded-xl bg-slate-900/60 ring-1 ring-slate-800 p-4 mb-4">
        <p class="text-sm text-slate-300">{$desc}</p>
        <p class="text-xs text-amber-300/80 mt-2">&#9888; {$attack}</p>
        <div class="mt-2 text-xs text-slate-500">Marked blocks: <ul class="list-disc list-inside">{$labelList}</ul></div>
    </div>

    <!-- side-by-side -->
    <div id="sideBySide" class="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div class="cc-panel">
            <div class="cc-head cc-head-vuln">&#9760; Vulnerable · <span class="font-mono">{$vulnFile}</span></div>
            <pre class="cc-pre"><code class="language-php">{$vulnBody}</code></pre>
        </div>
        <div class="cc-panel">
            <div class="cc-head cc-head-fix">&#128737; Secure · <span class="font-mono">{$secureFile}</span></div>
            <pre class="cc-pre"><code class="language-php">{$secureBody}</code></pre>
        </div>
    </div>

    <!-- unified (hidden by default) -->
    <div id="unified" class="hidden">
        <div class="cc-panel">
            <div class="cc-head cc-head-vuln">&#9760; Vulnerable · <span class="font-mono">{$vulnFile}</span></div>
            <pre class="cc-pre"><code class="language-php">{$vulnBody}</code></pre>
        </div>
        <div class="cc-panel mt-4">
            <div class="cc-head cc-head-fix">&#128737; Secure · <span class="font-mono">{$secureFile}</span></div>
            <pre class="cc-pre"><code class="language-php">{$secureBody}</code></pre>
        </div>
    </div>

    <!-- Self-hosted highlight.js (vendored) — no external CDN. -->
    <link rel="stylesheet" href="/public/vendor/highlight/monokai.min.css">
    <script src="/public/vendor/highlight/highlight.min.js"></script>
    <script src="/public/vendor/highlight/php.min.js"></script>
    <style>
        .cc-panel { background:#272822; border:1px solid #3b3c35; border-radius:12px; overflow:hidden; }
        .cc-head { padding:.5rem .9rem; font-size:.75rem; font-weight:600; }
        .cc-head-vuln { background:#3a1d22; color:#ff8a9b; }
        .cc-head-fix  { background:#16321f; color:#8ee6a8; }
        .cc-pre { margin:0; padding:0; overflow-x:auto; font-size:12.5px; line-height:1.55; }
        .cc-pre code { display:block; padding:0; background:transparent !important; }
        .cc-line { padding:0 .9rem 0 0; white-space:pre; }
        .cc-num { display:inline-block; width:2.6rem; text-align:right; margin-right:.9rem; color:#75715e; user-select:none; }
        .cc-vuln { background:rgba(255,77,90,.16); border-left:3px solid #ff4d5a; }
        .cc-fix  { background:rgba(80,220,130,.14); border-left:3px solid #3ddc7a; }
    </style>
    <script>
        // highlight.js over each code block, preserving our per-line divs.
        document.querySelectorAll('pre code').forEach(el => {
            // highlight only the text, keep line backgrounds: run hljs per line span.
            el.querySelectorAll('.cc-line').forEach(line => {
                const num = line.querySelector('.cc-num');
                const code = document.createElement('span');
                // move everything except the line-number into a highlightable span
                const text = line.textContent.replace(/^\s*\d+\s/, '');
                code.textContent = text;
                try { code.innerHTML = hljs.highlight(text, {language:'php'}).value; } catch(e){}
                line.innerHTML = '';
                line.appendChild(num);
                line.appendChild(code);
            });
        });
        function toggleView() {
            const unified = document.getElementById('unifiedToggle').checked;
            document.getElementById('sideBySide').classList.toggle('hidden', unified);
            document.getElementById('unified').classList.toggle('hidden', !unified);
        }
    </script>
HTML;

render_layout('Code Viewer', $content, ['active' => 'lab']);
