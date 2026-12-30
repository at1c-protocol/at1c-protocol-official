<?php
// AT1C sorting station (practice). It holds locked parcels until they are collected, then deletes them.
//   It never sees: names, keys, or anything inside a parcel (all encrypted before it arrives, all padded to one size).
//   It can see:    that a parcel came to a box, when, and the internet address it came from (as any web server can).
// A box is a random secret kept by its owner. Others are given only the box's address, SHA-256 of a label and that secret,
// so whoever can send to a box cannot open it. There are no accounts. Every person you know has a box of their own.
//   {"do":"drop","to":ADDRESS,"parcel":TEXT}      {"do":"collect","keys":[SECRET,...]}      {"do":"done","key":SECRET,"ids":[ID,...]}
// Parcels nobody collects are deleted after 30 days. Run your own by copying this file; nobody has to trust ours.
declare(strict_types=1);
const MAX_PARCEL = 70000, MAX_IN_BOX = 60, MAX_KEYS = 200, KEEP = 30 * 86400, MAX_PARCELS = 20000;

function say(int $status, array $o): void {
    http_response_code($status);
    header('Content-Type: application/json');
    header('Cache-Control: no-store');
    header('X-Content-Type-Options: nosniff');
    echo json_encode($o);
    exit;
}
function hex64($x): bool { return is_string($x) && preg_match('/\A[0-9a-f]{64}\z/', $x) === 1; }
function address(string $secret): string { return hash('sha256', 'AT1C/box/v1 ' . $secret); }
function parcels(string $dir): array { $l = is_dir($dir) ? scandir($dir) : []; return array_values(array_filter($l, fn($f) => preg_match('/\A[0-9]{17}-[0-9a-f]{16}\z/', $f) === 1)); }

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') say(405, ['ok' => false, 'why' => 'This is an AT1C sorting station. It only takes parcels.']);
$raw = file_get_contents('php://input', false, null, 0, MAX_PARCEL + 40000);
$q = json_decode((string) $raw, true, 4);
if (!is_array($q)) say(400, ['ok' => false, 'why' => 'unreadable']);

// Outside the public folder, so that no web address leads to it.
$store = getenv('AT1C_STATION') ?: dirname(__DIR__) . '/at1c-station';
if (!is_dir($store) && !@mkdir($store, 0700, true) && !is_dir($store)) say(503, ['ok' => false, 'why' => 'no room']);

/** Deletes what is past its time, and notes whether the station is full. */
function sweep(string $store): void {
    $n = 0;
    foreach (glob($store . '/*', GLOB_ONLYDIR | GLOB_NOSORT) ?: [] as $box) {
        foreach (parcels($box) as $f) if ((int) substr($f, 0, 10) < time() - KEEP) @unlink("$box/$f"); else $n++;
        @rmdir($box); // only works when empty
    }
    file_put_contents("$store/count", (string) $n);
}
if (!is_file("$store/count") || filemtime("$store/count") < time() - 3600) sweep($store);

switch ($q['do'] ?? '') {
    case 'drop':
        if (!hex64($q['to'] ?? null) || !is_string($q['parcel'] ?? null) || strlen($q['parcel']) > MAX_PARCEL || preg_match('/\A[A-Za-z0-9_-]+\z/', $q['parcel']) !== 1) say(400, ['ok' => false, 'why' => 'not a parcel']);
        if ((int) @file_get_contents("$store/count") >= MAX_PARCELS) say(503, ['ok' => false, 'why' => 'full']);
        $box = "$store/{$q['to']}";
        for ($i = 0; $i < 3 && !is_dir($box); $i++) @mkdir($box, 0700);
        if (count(parcels($box)) >= MAX_IN_BOX) say(429, ['ok' => false, 'why' => 'this box is full']);
        [$us, $s] = explode(' ', microtime());
        $id = $s . sprintf('%07d', (int) ((float) $us * 1e7)) . '-' . bin2hex(random_bytes(8));
        $tmp = "$store/tmp-" . bin2hex(random_bytes(8)); // written whole, then moved, so nobody collects half a parcel
        if (file_put_contents($tmp, $q['parcel']) !== strlen($q['parcel']) || !@rename($tmp, "$box/$id")) { @unlink($tmp); say(503, ['ok' => false, 'why' => 'no room']); }
        say(200, ['ok' => true]);
    case 'collect':
        $keys = $q['keys'] ?? null;
        if (!is_array($keys) || count($keys) > MAX_KEYS || count(array_filter($keys, 'hex64')) !== count($keys)) say(400, ['ok' => false, 'why' => 'unreadable']);
        $out = []; $size = 0;
        foreach (array_values($keys) as $n => $k) {
            $box = $store . '/' . address($k);
            foreach (parcels($box) as $f) {
                if ($size > 2000000) break 2; // the rest next time
                $p = @file_get_contents("$box/$f");
                if ($p !== false) { $out[] = ['box' => $n, 'id' => $f, 'parcel' => $p]; $size += strlen($p); }
            }
        }
        say(200, ['ok' => true, 'parcels' => $out]);
    case 'done':
        if (!hex64($q['key'] ?? null) || !is_array($q['ids'] ?? null)) say(400, ['ok' => false, 'why' => 'unreadable']);
        $box = $store . '/' . address($q['key']);
        foreach ($q['ids'] as $id) if (is_string($id) && preg_match('/\A[0-9]{17}-[0-9a-f]{16}\z/', $id) === 1) @unlink("$box/$id");
        @rmdir($box);
        say(200, ['ok' => true]);
}
say(400, ['ok' => false, 'why' => 'unreadable']);
