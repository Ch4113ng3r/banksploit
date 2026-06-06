<?php

declare(strict_types=1);

/**
 * Admin dashboard — stats cards + user management table.
 *
 * admin.l4: admin_guard() lets ANY logged-in user in at levels 0-2 (the admin
 * link is merely hidden from non-admins in the sidebar). At level 3 it enforces
 * the admin role. Visit /admin directly as a regular user to demonstrate.
 */

require_once __DIR__ . '/_shared.php';

admin_guard();

$engine = engine();
$pdo    = db();

// Stats.
$activeUsers = (int) $pdo->query("SELECT COUNT(*) FROM users WHERE is_suspended = 0")->fetchColumn();
$totalTxns   = (int) $pdo->query("SELECT COUNT(*) FROM transactions")->fetchColumn();
$prog        = admin_progress($pdo);
$found       = $prog['exploited'];

$users = admin_users($pdo);
$url   = htmlspecialchars(APP_URL);
$csrf  = CSRF::generateToken();

// Banner if a non-admin reached this page (the L4 exploit in action). Teaching
// aid only — show it solely in Lab Mode so it isn't visible with Lab OFF.
$exploitBanner = (lab_mode() && !admin_is_real_admin())
    ? '<div class="mb-6 rounded-lg border border-red-500/50 bg-red-500/10 text-red-300 px-4 py-3 text-sm">'
      . '&#9888; You are <strong>not an admin</strong> but you are viewing the admin panel — '
      . 'Broken Function-Level Authorization (admin.l4).</div>'
    : '';

$userRows = '';
foreach ($users as $u) {
    $uid  = (int) $u['id'];
    $name = htmlspecialchars((string) $u['name']);
    $cid  = htmlspecialchars((string) $u['customer_id']);
    $role = htmlspecialchars((string) $u['role']);
    $email = htmlspecialchars((string) $u['email']);
    $locked    = (int) $u['is_locked'] === 1;
    $suspended = (int) $u['is_suspended'] === 1;
    $roleBadge = $role === 'admin'
        ? '<span class="px-2 py-0.5 rounded text-xs bg-amber-400/20 text-amber-300">admin</span>'
        : '<span class="px-2 py-0.5 rounded text-xs bg-slate-700 text-slate-300">user</span>';
    $status = $suspended
        ? '<span class="text-xs text-red-300">suspended</span>'
        : ($locked ? '<span class="text-xs text-amber-300">locked</span>' : '<span class="text-xs text-emerald-300">active</span>');
    $suspendLabel = $suspended ? 'Unsuspend' : 'Suspend';
    $suspendVal   = $suspended ? '0' : '1';

    $userRows .= <<<HTML
        <tr class="border-t border-slate-800">
            <td class="py-2 text-slate-200 text-sm">{$name}<div class="text-xs text-slate-500">{$email}</div></td>
            <td class="py-2 text-slate-400 text-sm font-mono">{$cid}</td>
            <td class="py-2">{$roleBadge}</td>
            <td class="py-2">{$status}</td>
            <td class="py-2 text-right whitespace-nowrap">
                <button onclick="adminAct({$uid},'suspend',{suspended:{$suspendVal}})" class="text-xs rounded bg-slate-800 hover:bg-slate-700 px-2 py-1 text-slate-200">{$suspendLabel}</button>
                <button onclick="adminAct({$uid},'unlock',{})" class="text-xs rounded bg-slate-800 hover:bg-slate-700 px-2 py-1 text-slate-200">Unlock</button>
                <button onclick="adminAct({$uid},'reset-password',{})" class="text-xs rounded bg-slate-800 hover:bg-slate-700 px-2 py-1 text-slate-200">Reset PW</button>
            </td>
        </tr>
HTML;
}

$content = <<<HTML
    <h2 class="text-2xl font-bold text-white mb-6">Admin Dashboard</h2>
    {$exploitBanner}

    <div class="grid grid-cols-1 sm:grid-cols-3 gap-4 mb-8">
        <div class="rounded-xl bg-slate-900/60 ring-1 ring-slate-800 p-5">
            <div class="text-xs text-slate-500 uppercase tracking-wide">Active users</div>
            <div class="text-3xl font-black text-white mt-1">{$activeUsers}</div>
        </div>
        <div class="rounded-xl bg-slate-900/60 ring-1 ring-slate-800 p-5">
            <div class="text-xs text-slate-500 uppercase tracking-wide">Total transactions</div>
            <div class="text-3xl font-black text-white mt-1">{$totalTxns}</div>
        </div>
        <div class="rounded-xl bg-slate-900/60 ring-1 ring-slate-800 p-5">
            <div class="text-xs text-slate-500 uppercase tracking-wide">Vulns exploited</div>
            <div class="text-3xl font-black text-white mt-1">{$found}<span class="text-base text-slate-500">/{$prog['total']}</span></div>
        </div>
    </div>

    <div class="flex gap-2 mb-4 text-sm flex-wrap">
        <a href="{$url}/admin/vuln-config" class="rounded-lg bg-slate-800 hover:bg-slate-700 px-3 py-2 text-slate-200">Vuln Config</a>
        <a href="{$url}/admin/progress" class="rounded-lg bg-slate-800 hover:bg-slate-700 px-3 py-2 text-slate-200">Progress</a>
        <a href="{$url}/admin/audit" class="rounded-lg bg-slate-800 hover:bg-slate-700 px-3 py-2 text-slate-200">Audit Log</a>
        <a href="{$url}/admin/config" class="rounded-lg bg-slate-800 hover:bg-slate-700 px-3 py-2 text-slate-200">System Config</a>
        <a href="{$url}/api/v1/admin/download-source" class="rounded-lg bg-sky-600/30 hover:bg-sky-600/50 px-3 py-2 text-sky-200">&#11015; Download Vulnerable Source</a>
        <button onclick="resetDb()" class="rounded-lg bg-red-600/30 hover:bg-red-600/50 px-3 py-2 text-red-200">&#8635; Reset Database</button>
    </div>
    <pre id="reset-out" class="text-xs text-slate-400 mb-2"></pre>

    <h3 class="text-sm font-semibold text-slate-400 uppercase tracking-wide mb-3">User management</h3>
    <div class="rounded-xl bg-slate-900/60 ring-1 ring-slate-800 p-4">
        <table class="w-full">
            <thead><tr class="text-slate-500 text-xs uppercase text-left">
                <th class="pb-2">User</th><th class="pb-2">Customer ID</th><th class="pb-2">Role</th><th class="pb-2">Status</th><th class="pb-2 text-right">Actions</th>
            </tr></thead>
            <tbody>{$userRows}</tbody>
        </table>
        <pre id="admin-out" class="mt-3 text-xs text-slate-400 whitespace-pre-wrap break-all"></pre>
    </div>

    <script>
    const CSRF = "{$csrf}";
    async function adminAct(id, action, body) {
        const r = await fetch("{$url}/api/v1/admin/users/"+id+"/"+action, {
            method:'POST', headers:{'Content-Type':'application/json'},
            body: JSON.stringify({...body, csrf_token: CSRF})
        });
        const d = await r.json();
        document.getElementById('admin-out').textContent = JSON.stringify(d, null, 2);
        if (action !== 'reset-password') setTimeout(()=>location.reload(), 800);
    }
    async function resetDb() {
        if (!confirm('Reset the database to clean seed state? This wipes all changes made during exploitation.')) return;
        document.getElementById('reset-out').textContent = 'Resetting…';
        const r = await fetch("{$url}/api/v1/admin/reset-db", {
            method:'POST', headers:{'Content-Type':'application/json'},
            body: JSON.stringify({csrf_token: CSRF})
        });
        const d = await r.json();
        document.getElementById('reset-out').textContent = d.message || JSON.stringify(d);
        if (d.ok) setTimeout(()=>location.reload(), 1200);
    }
    </script>
HTML;

$content .= lab_hint_banner(['admin.l4']);

render_layout('Admin', $content, ['active' => 'admin']);
