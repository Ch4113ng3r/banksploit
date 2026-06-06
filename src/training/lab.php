<?php

declare(strict_types=1);

/**
 * Lab mode dashboard — the learner's home base.
 *
 *  - Top stats: discovered / exploited / reviewed out of total.
 *  - Skill radar (per-category %).
 *  - Vulnerability table (filterable by module) with level toggles, status,
 *    and a link to the code viewer for each vuln.
 *  - Challenge mode: shows an objective + flag submission field.
 */

require_once __DIR__ . '/_shared.php';

auth()->requireAuth();

$pdo   = db();
$url   = htmlspecialchars(APP_URL);
$csrf  = CSRF::generateToken();

$vulns   = tr_all_vulns();
$progMap = tr_progress_map($pdo);
$stats   = tr_stats($pdo);
$radar   = tr_skill_radar($pdo);

// Optional module filter (?module=transfer).
$moduleFilter = (string) input('module', '');

$statusColor = [
    'hunting'   => 'bg-slate-700 text-slate-300',
    'found'     => 'bg-sky-500/20 text-sky-300',
    'exploited' => 'bg-amber-500/20 text-amber-300',
    'reviewed'  => 'bg-emerald-500/20 text-emerald-300',
];

// Module filter buttons.
$modules = [];
foreach ($vulns as $v) { $modules[$v['module']] = true; }
$modBtns = '<a href="' . $url . '/lab" class="px-2.5 py-1 rounded text-xs ' . ($moduleFilter === '' ? 'bg-indigo-600/30 text-indigo-200' : 'bg-slate-800 text-slate-400') . '">all</a>';
foreach (array_keys($modules) as $m) {
    $active = $moduleFilter === $m ? 'bg-indigo-600/30 text-indigo-200' : 'bg-slate-800 text-slate-400';
    $modBtns .= '<a href="' . $url . '/lab?module=' . htmlspecialchars($m) . '" class="px-2.5 py-1 rounded text-xs ' . $active . '">' . htmlspecialchars($m) . '</a>';
}

// Vuln rows.
$rows = '';
foreach ($vulns as $v) {
    if ($moduleFilter !== '' && $v['module'] !== $moduleFilter) {
        continue;
    }
    $st  = $progMap[$v['key']]['status'] ?? 'hunting';
    $cls = $statusColor[$st] ?? 'bg-slate-700 text-slate-300';
    $lvl = $v['level'];
    $key = htmlspecialchars($v['key']);
    $opts = '';
    foreach ([0, 1, 2, 3] as $l) {
        $sel = $l === $lvl ? ' selected' : '';
        $opts .= "<option value=\"{$l}\"{$sel}>L{$l}</option>";
    }
    $badge = $lvl >= 3 ? 'bg-emerald-500/20 text-emerald-300' : 'bg-red-500/20 text-red-300';
    $cvUrl = $url . '/training/code?module=' . urlencode($v['module']) . '&vuln=' . urlencode($v['vid']);
    $rows .= <<<HTML
        <tr class="border-t border-slate-800 hover:bg-slate-800/40">
            <td class="py-2"><span class="font-mono text-xs px-1.5 py-0.5 rounded {$badge}">{$v['id']}</span></td>
            <td class="py-2 text-slate-200 text-sm"><a href="{$cvUrl}" class="hover:text-indigo-300">{$v['title']}</a><div class="text-xs text-slate-500">{$v['module']} · {$v['owasp']} · {$v['cwe']}</div></td>
            <td class="py-2 text-xs text-slate-400">{$v['category']}</td>
            <td class="py-2"><span class="px-2 py-0.5 rounded text-xs {$cls}" id="st-{$key}">{$st}</span></td>
            <td class="py-2 text-right">
                <select onchange="setLevel('{$v['module']}','{$v['vid']}',this.value)" class="rounded-lg bg-slate-950 ring-1 ring-slate-700 px-2 py-1 text-slate-100 text-xs">{$opts}</select>
                <a href="{$cvUrl}" class="ml-1 text-xs text-indigo-300 hover:text-indigo-200">code →</a>
            </td>
        </tr>
HTML;
}

// Skill radar bars.
$radarHtml = '';
foreach ($radar as $cat => $r) {
    $pct = $r['pct'];
    $radarHtml .= <<<HTML
        <div class="mb-2">
            <div class="flex justify-between text-xs text-slate-400"><span>{$cat}</span><span>{$r['exploited']}/{$r['total']}</span></div>
            <div class="h-1.5 rounded-full bg-slate-800 overflow-hidden mt-1"><div class="h-full bg-indigo-400" style="width:{$pct}%"></div></div>
        </div>
HTML;
}

$content = <<<HTML
    <div class="flex items-center justify-between mb-6">
        <h2 class="text-2xl font-bold text-white">Lab Mode</h2>
        <label class="flex items-center gap-2 text-sm text-slate-400">
            <input type="checkbox" id="challengeToggle" onchange="toggleChallenge()" class="accent-indigo-500">
            Challenge mode
        </label>
    </div>

    <!-- stats -->
    <div class="grid grid-cols-2 sm:grid-cols-4 gap-4 mb-6">
        <div class="rounded-xl bg-slate-900/60 ring-1 ring-slate-800 p-4">
            <div class="text-xs text-slate-500 uppercase">Discovered</div>
            <div class="text-2xl font-black text-white mt-1">{$stats['found']}<span class="text-base text-slate-500">/{$stats['total']}</span></div>
        </div>
        <div class="rounded-xl bg-slate-900/60 ring-1 ring-slate-800 p-4">
            <div class="text-xs text-slate-500 uppercase">Exploited</div>
            <div class="text-2xl font-black text-amber-300 mt-1">{$stats['exploited']}<span class="text-base text-slate-500">/{$stats['total']}</span></div>
        </div>
        <div class="rounded-xl bg-slate-900/60 ring-1 ring-slate-800 p-4">
            <div class="text-xs text-slate-500 uppercase">Reviewed</div>
            <div class="text-2xl font-black text-emerald-300 mt-1">{$stats['reviewed']}<span class="text-base text-slate-500">/{$stats['total']}</span></div>
        </div>
        <div class="rounded-xl bg-gradient-to-br from-indigo-600/30 to-sky-500/20 ring-1 ring-indigo-500/30 p-4">
            <div class="text-xs text-indigo-200 uppercase">Score</div>
            <div class="text-2xl font-black text-white mt-1">{$stats['score']}%</div>
        </div>
    </div>

    <!-- challenge panel (hidden by default) -->
    <div id="challengePanel" class="hidden rounded-xl bg-amber-500/10 ring-1 ring-amber-500/30 p-4 mb-6">
        <div class="text-sm text-amber-200 font-semibold mb-2">&#127919; Challenge — capture the flag</div>
        <p class="text-xs text-amber-100/80 mb-3">Exploit a vulnerability to recover its flag (format <code>BANKSPLOIT{...}</code>), then submit it here. Correct flags mark the vuln exploited.</p>
        <div class="flex gap-2">
            <input id="flagInput" placeholder="BANKSPLOIT{...}" class="flex-1 rounded-lg bg-slate-950 ring-1 ring-slate-700 px-3 py-2 text-slate-100 font-mono text-sm">
            <button onclick="submitFlag()" class="rounded-lg bg-amber-500 hover:bg-amber-400 text-slate-950 font-semibold px-4 py-2 text-sm">Submit</button>
        </div>
        <div id="flagResult" class="mt-2 text-sm"></div>
    </div>

    <div class="grid grid-cols-1 lg:grid-cols-4 gap-6">
        <!-- vuln table -->
        <div class="lg:col-span-3">
            <div class="flex flex-wrap gap-1.5 mb-3">{$modBtns}</div>
            <div class="rounded-xl bg-slate-900/60 ring-1 ring-slate-800 p-4">
                <table class="w-full">
                    <thead><tr class="text-slate-500 text-xs uppercase text-left">
                        <th class="pb-2">ID</th><th class="pb-2">Vulnerability</th><th class="pb-2">Category</th><th class="pb-2">Status</th><th class="pb-2 text-right">Level</th>
                    </tr></thead>
                    <tbody>{$rows}</tbody>
                </table>
            </div>
        </div>
        <!-- skill radar -->
        <div>
            <h3 class="text-sm font-semibold text-slate-400 uppercase tracking-wide mb-3">Skill radar</h3>
            <div class="rounded-xl bg-slate-900/60 ring-1 ring-slate-800 p-4">{$radarHtml}</div>
            <button onclick="resetProgress()" class="mt-3 w-full rounded-lg bg-slate-800 hover:bg-slate-700 px-3 py-2 text-slate-300 text-sm">Reset progress</button>
        </div>
    </div>

    <script>
    const CSRF = "{$csrf}";
    const API = "{$url}/api/v1/training";
    const ADMIN_VC = "{$url}/api/v1/admin/vuln-config";
    async function setLevel(mod, vuln, level) {
        // level changes reuse the admin vuln-config endpoint (admin only at L3;
        // open at L0). In the lab the learner drives their own difficulty.
        await fetch(ADMIN_VC, {method:'PUT', headers:{'Content-Type':'application/json'},
            body: JSON.stringify({module:mod, vuln, level:Number(level), csrf_token:CSRF})});
        location.reload();
    }
    function toggleChallenge() {
        document.getElementById('challengePanel').classList.toggle('hidden', !document.getElementById('challengeToggle').checked);
    }
    async function submitFlag() {
        const flag = document.getElementById('flagInput').value;
        const r = await fetch(API + "/submit-flag", {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({flag})});
        const d = await r.json();
        const el = document.getElementById('flagResult');
        el.textContent = d.message;
        el.className = "mt-2 text-sm " + (d.correct ? "text-emerald-300" : "text-red-300");
        if (d.correct) setTimeout(()=>location.reload(), 1200);
    }
    async function resetProgress() {
        if (!confirm('Reset all training progress?')) return;
        await fetch(API + "/reset", {method:'POST'});
        location.reload();
    }
    </script>
HTML;

render_layout('Lab Mode', $content, ['active' => 'lab']);
