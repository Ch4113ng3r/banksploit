<?php

declare(strict_types=1);

/**
 * Statements page (HTML).
 *
 * Date-range filter + account selector + transaction search. Shares
 * statements/_shared.php with the accounts API, so the same level dials apply.
 *
 * Vulns visible here:
 *   statements.g2 SQLi in the date filter (and search) at vuln levels.
 *   transfer.l1   IDOR: the account selector / ?account_id lets you view any
 *                 account's statement at vuln levels.
 *   statements.g4 Reflected XSS: the search term is echoed via vuln_out().
 *   statements.g8 Path traversal: the CSV export link (?file=) at vuln levels.
 *   statements.g9 Command injection: the "Download PDF" control's ?filename=
 *                 is shelled out by the export-pdf endpoint at vuln levels.
 */

require_once __DIR__ . '/_shared.php';

auth()->requireAuth();

$engine = engine();
$pdo    = db();
$me     = auth()->getCurrentUser();
$uid    = (int) $me['id'];
$in     = request_input();

// Account selector. IDOR (transfer.l1): an arbitrary ?account_id is honoured
// at vuln levels because stmt_get_account() skips the ownership check.
$accounts = stmt_list_accounts($pdo, $engine, $uid);
$accountId = (int) ($in['account_id'] ?? ($accounts[0]['id'] ?? 0));

$from = (string) ($in['from_date'] ?? '');
$to   = (string) ($in['to_date'] ?? '');
$q    = (string) ($in['q'] ?? '');

$account = stmt_get_account($pdo, $engine, $uid, $accountId);
$txError = null;
$rows = [];
if ($account !== null) {
    $res = stmt_transactions($pdo, $engine, $accountId, $from, $to, $q);
    $rows = $res['rows'];
    $txError = $res['error'];
}

// ---------------------------------------------------------------- render ----

$url = htmlspecialchars(APP_URL);

// Account selector options.
$options = '';
foreach ($accounts as $a) {
    $sel = ((int) $a['id'] === $accountId) ? ' selected' : '';
    $label = htmlspecialchars(ucfirst((string) $a['account_type']) . ' · ' . $a['account_number']);
    $options .= "<option value=\"{$a['id']}\"{$sel}>{$label}</option>";
}

// statements.g4 reflected XSS: the search term is echoed via vuln_out() (raw at
// vuln levels, escaped at the secure level).
// @vuln-start: reflected XSS — search term echoed unescaped at vuln levels (statements.g4)
// @fix-start: reflected XSS — vuln_out() HTML-escapes the echo at level 3 (statements.g4)
$qEcho = $q !== '' ? '<p class="text-sm text-slate-400 mb-3">Results for: ' . vuln_out($q, 'statements', 'g4') . '</p>' : '';
// The search-box value is ALWAYS escaped. The intended, level-governed g4 sink
// is the $qEcho paragraph above; without escaping here the input value="" would
// be an ungoverned reflected-XSS sink that fires even at the secure level.
$qAttr = htmlspecialchars($q, ENT_QUOTES);
// @vuln-end
// @fix-end

$errBox = $txError !== null
    ? '<div class="mb-4 rounded-lg border border-red-500/40 bg-red-500/10 text-red-300 px-3 py-2 text-sm font-mono">' . htmlspecialchars($txError) . '</div>'
    : '';

// Transaction rows.
$txRows = '';
foreach ($rows as $t) {
    $isCredit = ((int) ($t['to_account_id'] ?? 0) === $accountId);
    $sign  = $isCredit ? '+' : '-';
    $color = $isCredit ? 'text-emerald-400' : 'text-red-400';
    $amt   = htmlspecialchars(number_format((float) $t['amount'], 2));
    $date  = htmlspecialchars(substr((string) $t['created_at'], 0, 10));
    $rem   = htmlspecialchars((string) ($t['remarks'] ?? ''));
    $mode  = htmlspecialchars((string) $t['mode']);
    $stat  = htmlspecialchars((string) $t['status']);
    $txRows .= <<<HTML
        <tr class="border-t border-slate-800">
            <td class="py-2 text-slate-400 text-sm">{$date}</td>
            <td class="py-2 text-slate-200 text-sm">{$rem}</td>
            <td class="py-2 text-slate-500 text-xs">{$mode}</td>
            <td class="py-2 text-slate-500 text-xs">{$stat}</td>
            <td class="py-2 text-right font-semibold {$color}">{$sign}&#8377;{$amt}</td>
        </tr>
HTML;
}
if ($txRows === '') {
    $txRows = '<tr><td colspan="5" class="py-4 text-slate-500 text-sm">No transactions in range.</td></tr>';
}

$exportUrl = $url . '/api/v1/accounts/' . $accountId . '/export';
$pdfAction = $url . '/api/v1/accounts/' . $accountId . '/export-pdf';

$content = <<<HTML
    <div class="flex items-end justify-between mb-6 gap-3 flex-wrap">
        <h2 class="text-2xl font-bold text-white">Statements</h2>
        <div class="flex items-end gap-2">
            <a href="{$exportUrl}" class="text-sm rounded-lg bg-slate-800 hover:bg-slate-700 px-3 py-2 text-slate-200">Export CSV</a>
            <form method="get" action="{$pdfAction}" class="flex items-end gap-1">
                <div>
                    <label class="block text-[10px] text-slate-500 mb-0.5">PDF file name</label>
                    <input name="filename" value="statement.pdf" class="rounded-lg bg-slate-950 ring-1 ring-slate-700 px-2 py-1.5 text-slate-100 text-sm font-mono w-44">
                </div>
                <button class="text-sm rounded-lg bg-slate-800 hover:bg-slate-700 px-3 py-2 text-slate-200">Download PDF</button>
            </form>
        </div>
    </div>

    <form method="get" action="{$url}/statements" class="rounded-xl bg-slate-900/60 ring-1 ring-slate-800 p-4 mb-6 grid grid-cols-1 sm:grid-cols-5 gap-3 items-end">
        <div class="sm:col-span-2">
            <label class="block text-xs text-slate-400 mb-1">Account</label>
            <select name="account_id" class="w-full rounded-lg bg-slate-950 ring-1 ring-slate-700 px-3 py-2 text-slate-100">{$options}</select>
        </div>
        <div>
            <label class="block text-xs text-slate-400 mb-1">From</label>
            <input type="date" name="from_date" value="{$from}" class="w-full rounded-lg bg-slate-950 ring-1 ring-slate-700 px-3 py-2 text-slate-100">
        </div>
        <div>
            <label class="block text-xs text-slate-400 mb-1">To</label>
            <input type="date" name="to_date" value="{$to}" class="w-full rounded-lg bg-slate-950 ring-1 ring-slate-700 px-3 py-2 text-slate-100">
        </div>
        <div>
            <label class="block text-xs text-slate-400 mb-1">Search</label>
            <input name="q" value="{$qAttr}" placeholder="remarks…" class="w-full rounded-lg bg-slate-950 ring-1 ring-slate-700 px-3 py-2 text-slate-100">
        </div>
        <div class="sm:col-span-5">
            <button class="rounded-lg bg-indigo-500 hover:bg-indigo-400 text-slate-950 font-semibold px-4 py-2 transition">Apply filters</button>
        </div>
    </form>

    {$errBox}
    {$qEcho}

    <div class="rounded-xl bg-slate-900/60 ring-1 ring-slate-800 p-4">
        <table class="w-full">
            <thead><tr class="text-slate-500 text-xs uppercase text-left">
                <th class="pb-2">Date</th><th class="pb-2">Description</th><th class="pb-2">Mode</th><th class="pb-2">Status</th><th class="pb-2 text-right">Amount</th>
            </tr></thead>
            <tbody>{$txRows}</tbody>
        </table>
    </div>
HTML;

$content .= lab_hint_banner(['statements.g2', 'statements.g4', 'statements.g8', 'statements.g9', 'transfer.l1']);

render_layout('Statements', $content, ['active' => 'statements']);
