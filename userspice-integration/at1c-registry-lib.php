<?php
// AT1C registry files on the web host (spec/agent-certificate.md section 7).
// All three folders sit OUTSIDE the web root and hold public data only (no secrets):
//   at1c-registration-requests/  requests saved by register-agent.php (pending until handled)
//   at1c-certificates/           certificates issued on the owner's own device, uploaded by the registry owner
//   at1c-refused/                refusal notes from the owner's own device, uploaded by the registry owner
// A request is "handled" once a certificate or a refusal note with its agent_id is present.

function at1c_home_dir() {
    return dirname(rtrim($_SERVER['DOCUMENT_ROOT'], '/'));
}
function at1c_dir($name) {
    return at1c_home_dir() . '/' . $name;
}
function at1c_valid_id($id) {
    return is_string($id) && preg_match('/^agent:[0-9a-f]{32}$/', $id) === 1;
}
function at1c_file_for($dirName, $agentId, $suffix) {
    return at1c_dir($dirName) . '/' . str_replace(':', '_', $agentId) . $suffix;
}
function at1c_read_json($file) {
    if (!is_file($file)) return null;
    $j = json_decode((string)@file_get_contents($file), true);
    return is_array($j) ? $j : null;
}
function at1c_certificate($agentId) {
    if (!at1c_valid_id($agentId)) return null;
    $c = at1c_read_json(at1c_file_for('at1c-certificates', $agentId, '.cert.json'));
    return ($c && ($c['agent_id'] ?? null) === $agentId && ($c['type'] ?? null) === 'agent_certificate') ? $c : null;
}
function at1c_refusal($agentId) {
    if (!at1c_valid_id($agentId)) return null;
    $r = at1c_read_json(at1c_file_for('at1c-refused', $agentId, '.json'));
    return ($r && ($r['agent_id'] ?? null) === $agentId) ? $r : null;
}
// Everything for one owner: ['certificates' => [...], 'waiting' => [...], 'refused' => [...]]
function at1c_owner_view($owner) {
    $out = ['certificates' => [], 'waiting' => [], 'refused' => []];
    $seen = [];
    foreach (glob(at1c_dir('at1c-certificates') . '/agent_*.cert.json') ?: [] as $f) {
        $c = at1c_read_json($f);
        if ($c && ($c['owner'] ?? null) === $owner && at1c_valid_id($c['agent_id'] ?? null)) {
            $out['certificates'][] = $c; $seen[$c['agent_id']] = true;
        }
    }
    foreach (glob(at1c_dir('at1c-registration-requests') . '/agent_*.json') ?: [] as $f) {
        $r = at1c_read_json($f);
        if (!$r || ($r['owner'] ?? null) !== $owner || !at1c_valid_id($r['agent_id'] ?? null)) continue;
        if (isset($seen[$r['agent_id']])) continue;
        if (at1c_certificate($r['agent_id'])) continue;
        if ($ref = at1c_refusal($r['agent_id'])) { $r['refused_at'] = $ref['refused_at'] ?? ''; $out['refused'][] = $r; }
        else $out['waiting'][] = $r;
    }
    return $out;
}
