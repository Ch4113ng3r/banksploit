<?php

declare(strict_types=1);

/**
 * Profile JSON API.
 *
 *   GET /api/v1/profile   -> current (or, via IDOR, any) profile
 *   PUT /api/v1/profile   -> update (mass assignment at vuln levels)
 *
 * Reuses the same profile_*_vuln/secure functions as the HTML page so a level
 * change affects both surfaces identically. profile.l5 governs the module.
 */

require_once __DIR__ . '/profile_vuln.php';
require_once __DIR__ . '/profile_secure.php';

auth()->requireAuth();

$engine = engine();
$pdo    = db();
$me     = auth()->getCurrentUser();
$secure = !$engine->isVulnerable('profile', 'l5');
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$in     = request_input();

if ($method === 'PUT' || $method === 'POST') {
    if ($secure && !CSRF::validateToken($in['csrf_token'] ?? null)) {
        json_response(['ok' => false, 'error' => 'CSRF token required.'], 403);
    }
    $res = $secure
        ? profile_update_secure($pdo, $engine, (int) $me['id'], $in)
        : profile_update_vuln($pdo, $engine, (int) $me['id'], $in);

    if (!$res['ok']) {
        json_response(['ok' => false, 'error' => $res['error']], 400);
    }
    $profile = $secure
        ? profile_get_secure($pdo, $engine, (int) $me['id'], [])
        : profile_get_vuln($pdo, $engine, (int) $me['id'], []);
    json_response(['ok' => true, 'escalated' => $res['escalated'], 'profile' => $profile]);
}

// GET
$profile = $secure
    ? profile_get_secure($pdo, $engine, (int) $me['id'], $in)
    : profile_get_vuln($pdo, $engine, (int) $me['id'], $in);

if ($profile === null) {
    json_response(['ok' => false, 'error' => 'Profile not found.'], 404);
}
json_response(['ok' => true, 'profile' => $profile]);
