<?php

declare(strict_types=1);

/**
 * Admin JSON API.
 *
 *   GET  /api/v1/admin/users
 *   POST /api/v1/admin/users/{id}/suspend
 *   POST /api/v1/admin/users/{id}/unlock
 *   POST /api/v1/admin/users/{id}/reset-password
 *   GET  /api/v1/admin/audit-log
 *   GET  /api/v1/admin/config
 *   PUT  /api/v1/admin/config
 *   GET  /api/v1/admin/progress
 *   PUT  /api/v1/admin/vuln-config
 *
 * EVERY endpoint calls admin_guard(true) first. admin.l4: at levels 0-2 that
 * guard only requires login (NO role check) — the Broken Function-Level
 * Authorization vuln — so any authenticated user can call these. At level 3 it
 * enforces the admin role.
 */

require_once __DIR__ . '/_shared.php';
require_once __DIR__ . '/_reset.php';

admin_guard(true);   // <-- the L4 gate (login-only at vuln levels)

$engine = engine();
$pdo    = db();
$me     = auth()->getCurrentUser();
$in     = request_input();
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

$path = rtrim((string) (parse_url($_SERVER['REQUEST_URI'] ?? '', PHP_URL_PATH) ?: ''), '/');
$id   = (int) (route_param('id') ?? 0);

// CSRF is enforced for state-changing calls only when admin.l4 is secured
// (mirrors the rest of the app: real protections appear together at level 3).
$secure = !$engine->isVulnerable('admin', 'l4');
$needCsrf = static function () use ($secure, $in): void {
    if ($secure && !CSRF::validateToken($in['csrf_token'] ?? null)) {
        json_response(['ok' => false, 'error' => 'CSRF token required.'], 403);
    }
};

// ---- reset database --------------------------------------------------------
if ($path === '/api/v1/admin/reset-db' && $method === 'POST') {
    $needCsrf();
    $res = admin_reset_database($pdo);
    admin_audit($pdo, (int) ($me['id'] ?? 0), 'admin.reset_db', $path, null, $res['ok'] ? 200 : 500);
    json_response($res, $res['ok'] ? 200 : 500);
}

// ---- download all vulnerable source as a ZIP -------------------------------
if ($path === '/api/v1/admin/download-source' && $method === 'GET') {
    $zip = admin_zip_vuln_sources();
    if ($zip === null || !is_file($zip)) {
        json_response(['ok' => false, 'error' => 'Could not build archive.'], 500);
    }
    header('Content-Type: application/zip');
    header('Content-Disposition: attachment; filename="banksploit-vulnerable-source.zip"');
    header('Content-Length: ' . filesize($zip));
    readfile($zip);
    @unlink($zip);
    exit;
}

// ---- users -----------------------------------------------------------------
if ($path === '/api/v1/admin/users' && $method === 'GET') {
    json_response(['ok' => true, 'users' => admin_users($pdo)]);
}

if (str_ends_with($path, '/suspend') && $method === 'POST') {
    $needCsrf();
    $suspend = (bool) ($in['suspended'] ?? true);
    admin_user_suspend($pdo, $id, $suspend);
    admin_audit($pdo, (int) $me['id'], 'admin.user.suspend', $path, ['id' => $id, 'suspended' => $suspend]);
    json_response(['ok' => true, 'id' => $id, 'is_suspended' => $suspend]);
}

if (str_ends_with($path, '/unlock') && $method === 'POST') {
    $needCsrf();
    admin_user_unlock($pdo, $id);
    admin_audit($pdo, (int) $me['id'], 'admin.user.unlock', $path, ['id' => $id]);
    json_response(['ok' => true, 'id' => $id, 'is_locked' => false]);
}

if (str_ends_with($path, '/reset-password') && $method === 'POST') {
    $needCsrf();
    $temp = admin_user_reset_password($pdo, $id);
    admin_audit($pdo, (int) $me['id'], 'admin.user.reset_password', $path, ['id' => $id]);
    json_response(['ok' => true, 'id' => $id, 'temporary_password' => $temp]);
}

// ---- audit log -------------------------------------------------------------
if ($path === '/api/v1/admin/audit-log' && $method === 'GET') {
    $res = admin_audit_search($pdo, $engine, $in);
    $out = ['ok' => $res['error'] === null, 'entries' => $res['rows']];
    if ($res['error'] !== null) {
        $out['error'] = $res['error'];   // verbose at core.l18
    }
    json_response($out);
}

// ---- system config ---------------------------------------------------------
if ($path === '/api/v1/admin/config') {
    if ($method === 'GET') {
        json_response(['ok' => true, 'config' => admin_config_get($pdo)]);
    }
    if ($method === 'PUT' || $method === 'POST') {
        $needCsrf();
        admin_config_set($pdo, $in);
        admin_audit($pdo, (int) $me['id'], 'admin.config.update', $path, $in);
        json_response(['ok' => true, 'config' => admin_config_get($pdo)]);
    }
}

// ---- progress --------------------------------------------------------------
if ($path === '/api/v1/admin/progress') {
    if ($method === 'GET') {
        json_response(['ok' => true] + admin_progress($pdo));
    }
    if ($method === 'PUT' || $method === 'POST') {
        $needCsrf();
        if (!empty($in['reset'])) {
            admin_progress_reset($pdo);
            json_response(['ok' => true, 'reset' => true]);
        }
        $vuln   = (string) ($in['vuln_id'] ?? '');
        $status = (string) ($in['status'] ?? 'hunting');
        if ($vuln !== '' && in_array($status, ['hunting', 'found', 'exploited', 'reviewed'], true)) {
            admin_progress_set($pdo, $vuln, $status);
            json_response(['ok' => true, 'vuln_id' => $vuln, 'status' => $status]);
        }
        json_response(['ok' => false, 'error' => 'Invalid progress update.'], 400);
    }
}

// ---- vuln config -----------------------------------------------------------
if ($path === '/api/v1/admin/vuln-config' && ($method === 'PUT' || $method === 'POST')) {
    $needCsrf();
    // Accepts {module, vuln, level} for a single change, or {changes:[...]}.
    $changes = $in['changes'] ?? [['module' => $in['module'] ?? '', 'vuln' => $in['vuln'] ?? '', 'level' => $in['level'] ?? 0]];
    $applied = 0;
    foreach ($changes as $c) {
        $mod = (string) ($c['module'] ?? '');
        $vln = (string) ($c['vuln'] ?? '');
        if ($mod !== '' && $vln !== '') {
            $engine->setVulnLevel($mod, $vln, (int) ($c['level'] ?? 0));
            $applied++;
        }
    }
    admin_audit($pdo, (int) $me['id'], 'admin.vuln_config.update', $path, $in);
    json_response(['ok' => true, 'applied' => $applied]);
}

json_response(['ok' => false, 'error' => 'Unknown admin endpoint.'], 404);
