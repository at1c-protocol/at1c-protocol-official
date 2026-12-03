<?php
require_once 'init.php';
require_once $abs_us_root.$us_url_root.'users/includes/template/prep.php';

if (!securePage($_SERVER['PHP_SELF'])) { die(); }

$errors = [];
$success = null;

// Registration requests are kept OUTSIDE the web root and hold no secrets: only the agent's
// public key, the request details and the agent's own signature over them (proof that the
// requester holds the private key). The owner checks and certifies them at home with
// register-agent.js (spec/agent-certificate.md section 7). No registry key on this host.
define('AT1C_REQ_DIR', dirname(rtrim($_SERVER['DOCUMENT_ROOT'], '/')) . '/at1c-registration-requests');
define('AT1C_REQ_MAX_PER_USER', 3);
define('AT1C_REQ_MAX_TOTAL', 200);
$AT1C_PERMS = ['execute_trade', 'file_document', 'read_balance', 'read_data', 'schedule_appointment',
               'send_email', 'send_payment', 'write_data'];

$at1cOwner = 'user:' . $user->data()->username;

function at1c_b64u_decode($s) {
    if (!is_string($s) || !preg_match('/^[A-Za-z0-9_-]+$/', $s)) return false;
    return base64_decode(strtr($s, '-_', '+/') . str_repeat('=', (4 - strlen($s) % 4) % 4), true);
}

function at1c_check_request($raw, $owner, $challenge, $allowedPerms) {
    $r = json_decode($raw, true);
    if (!is_array($r)) return [null, 'The request could not be read. Please generate the key again.'];
    $keys = ['version', 'type', 'agent_id', 'agent_alg', 'agent_public_key', 'name', 'owner',
             'permissions', 'tier', 'requested_at', 'challenge', 'signature'];
    $got = array_keys($r); sort($got); $want = $keys; sort($want);
    if ($got !== $want) return [null, 'The request has missing or extra fields.'];
    foreach ($keys as $k) {
        if ($k !== 'permissions' && !is_string($r[$k])) return [null, 'The request has a field of the wrong type.'];
    }
    if ($r['version'] !== '1' || $r['type'] !== 'agent_registration_request' || $r['agent_alg'] !== 'ML-DSA-65') {
        return [null, 'Unsupported request format.'];
    }
    $pub = at1c_b64u_decode($r['agent_public_key']);
    if ($pub === false || strlen($pub) !== 1952) return [null, 'The public key is not an ML-DSA-65 key.'];
    if ($r['agent_id'] !== 'agent:' . substr(hash('sha256', $pub), 0, 32)) return [null, 'Agent ID does not match the key.'];
    $sig = at1c_b64u_decode($r['signature']);
    if ($sig === false || strlen($sig) !== 3309) return [null, 'The request signature is missing or malformed.'];
    $name = $r['name'];
    if ($name === '' || mb_strlen($name) > 80 || preg_match('/[\x00-\x1F\x7F]/u', $name) !== 0 || $name !== trim($name)) {
        return [null, 'Agent name must be 1 to 80 characters.'];
    }
    if ($r['owner'] !== $owner) return [null, 'The request was made for a different account.'];
    $p = $r['permissions'];
    if (!is_array($p) || count($p) === 0 || array_values($p) !== $p) return [null, 'At least one permission is required.'];
    foreach ($p as $x) {
        if (!is_string($x) || !in_array($x, $allowedPerms, true)) return [null, 'Unknown permission.'];
    }
    $sorted = array_values(array_unique($p)); sort($sorted, SORT_STRING);
    if ($sorted !== $p) return [null, 'Permissions must be unique and sorted.'];
    if ($r['tier'] !== 'free') return [null, 'Only the free tier is available.'];
    if (!preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/', $r['requested_at'])) return [null, 'Bad request time.'];
    $t = strtotime($r['requested_at']);
    if ($t === false || abs($t - time()) > 600) return [null, 'Request time is too far from now. Check your computer clock.'];
    if (!is_string($challenge) || $challenge === '' || !hash_equals($challenge, $r['challenge'])) {
        return [null, 'This form has expired. Please reload the page and start again.'];
    }
    return [$r, null];
}

if (!empty($_POST)) {
    $token = $_POST['csrf'] ?? '';
    $challenge = $_SESSION['at1c_reg_challenge'] ?? '';
    unset($_SESSION['at1c_reg_challenge']); // one use only
    if (!Token::check($token)) {
        $errors[] = 'Invalid form token. Please try again.';
    } else {
        $raw = $_POST['request'] ?? '';
        if (strlen($raw) > 20000) {
            $errors[] = 'The request is too large.';
        } else {
            [$req, $err] = at1c_check_request($raw, $at1cOwner, $challenge, $AT1C_PERMS);
            if ($err) $errors[] = $err;
        }
        if (empty($errors)) {
            if (!is_dir(AT1C_REQ_DIR) && !mkdir(AT1C_REQ_DIR, 0700, true)) {
                $errors[] = 'Requests cannot be saved right now. Please try later.';
            } else {
                $files = glob(AT1C_REQ_DIR . '/agent_*.json') ?: [];
                $mine = 0;
                foreach ($files as $f) {
                    $o = json_decode((string)@file_get_contents($f), true);
                    if (is_array($o) && ($o['owner'] ?? null) === $at1cOwner) $mine++;
                }
                $file = AT1C_REQ_DIR . '/' . str_replace(':', '_', $req['agent_id']) . '.json';
                if (count($files) >= AT1C_REQ_MAX_TOTAL) {
                    $errors[] = 'The request queue is full. Please try again later.';
                } elseif ($mine >= AT1C_REQ_MAX_PER_USER) {
                    $errors[] = 'You already have ' . AT1C_REQ_MAX_PER_USER . ' requests waiting. Please wait for them to be reviewed.';
                } elseif (file_exists($file)) {
                    $errors[] = 'A request for this key already exists. Agent ID: ' . $req['agent_id'];
                } else {
                    $fh = @fopen($file, 'x'); // create only, never overwrite
                    if ($fh === false) {
                        $errors[] = 'A request for this key already exists. Agent ID: ' . $req['agent_id'];
                    } else {
                        fwrite($fh, json_encode($req, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT) . "\n");
                        fclose($fh);
                        @chmod($file, 0600);
                        $success = $req;
                    }
                }
            }
        }
    }
}

// Fresh single-use challenge for this form, bound to this login session.
$_SESSION['at1c_reg_challenge'] = bin2hex(random_bytes(16));
?>

<div class="container my-5" style="max-width:640px">
  <h1>Register an AT1C Agent</h1>
  <p class="text-muted mb-4">Ask for your AI agent to be registered with the AT1C Registry. The key is made on your device, and the private key never leaves it. A person checks each request before a certificate is issued.</p>

  <?php if ($success): ?>
    <div class="alert alert-success">
      <strong>Request received. It is waiting for review.</strong><br>
      Agent ID: <code><?= htmlspecialchars($success['agent_id']) ?></code><br>
      Name: <?= htmlspecialchars($success['name']) ?><br>
      Permissions: <?= htmlspecialchars(implode(', ', $success['permissions'])) ?><br>
      Requested: <?= htmlspecialchars($success['requested_at']) ?>
    </div>
    <p>Your agent's certificate is issued after a person checks the request. Keep your private key file safe: it is the only copy.</p>
    <a href="at1c-dashboard.php" class="btn btn-primary">Back to dashboard</a>
  <?php else: ?>

    <?php if ($errors): ?>
      <div class="alert alert-danger">
        <?php foreach ($errors as $e): ?>
          <div><?= htmlspecialchars($e) ?></div>
        <?php endforeach; ?>
      </div>
    <?php endif; ?>

    <div class="border p-4 bg-body-tertiary rounded">
      <form method="post" action="" id="at1c-form">
        <input type="hidden" name="csrf" value="<?= Token::generate() ?>">

        <!-- Agent Name -->
        <div class="mb-3">
          <label class="form-label"><strong>Agent Name</strong></label>
          <input type="text" name="agent_name" class="form-control"
            placeholder="e.g. My Payment Agent"
            value="<?= htmlspecialchars($_POST['agent_name'] ?? '') ?>">
        </div>

        <!-- Keypair Generation -->
        <div class="mb-3">
          <label class="form-label"><strong>Agent Keypair</strong></label>

          <div id="at1c-keygen-panel">
            <button type="button" id="at1c-generate-btn" class="btn btn-outline-primary">
              Generate Agent Keypair
            </button>
            <div id="at1c-unsupported" class="alert alert-warning mt-2" style="display:none">
              Key generation failed in this browser. Please use a recent version of Firefox, Chrome or Safari.
            </div>
          </div>

          <div id="at1c-key-result" style="display:none" class="mt-3">
            <label class="form-label"><strong>Public Key (will be registered)</strong></label>
            <textarea id="at1c-pubkey-display" class="form-control font-monospace" rows="3" readonly></textarea>

            <div class="alert alert-warning mt-2">
              <strong>Download your private key now.</strong> It is never sent to AT1C or stored anywhere. If you lose it you cannot recover this agent.
            </div>
            <button type="button" id="at1c-download-btn" class="btn btn-secondary">
              Download Private Key
            </button>

            <div class="form-check mt-3">
              <input class="form-check-input" type="checkbox" id="at1c-confirm-saved">
              <label class="form-check-label" for="at1c-confirm-saved">
                I have downloaded and safely stored my private key
              </label>
            </div>
          </div>
        </div>

        <!-- Hidden pubkey field -->
        <input type="hidden" name="request" id="at1c-request" value="">

        <!-- Permissions Checkboxes -->
        <div class="mb-3">
          <label class="form-label"><strong>Permissions</strong></label>
          <small class="text-muted d-block mb-2">Select what this agent is permitted to do.</small>
          <div class="row">
            <div class="col-6">
              <div class="form-check mb-2">
                <input class="form-check-input" type="checkbox" name="permissions[]" value="send_payment" id="perm_send_payment">
                <label class="form-check-label" for="perm_send_payment">💳 Send payment</label>
              </div>
              <div class="form-check mb-2">
                <input class="form-check-input" type="checkbox" name="permissions[]" value="read_balance" id="perm_read_balance">
                <label class="form-check-label" for="perm_read_balance">📊 Read balance</label>
              </div>
              <div class="form-check mb-2">
                <input class="form-check-input" type="checkbox" name="permissions[]" value="read_data" id="perm_read_data">
                <label class="form-check-label" for="perm_read_data">📂 Read data</label>
              </div>
              <div class="form-check mb-2">
                <input class="form-check-input" type="checkbox" name="permissions[]" value="write_data" id="perm_write_data">
                <label class="form-check-label" for="perm_write_data">✏️ Write data</label>
              </div>
            </div>
            <div class="col-6">
              <div class="form-check mb-2">
                <input class="form-check-input" type="checkbox" name="permissions[]" value="send_email" id="perm_send_email">
                <label class="form-check-label" for="perm_send_email">📧 Send email</label>
              </div>
              <div class="form-check mb-2">
                <input class="form-check-input" type="checkbox" name="permissions[]" value="schedule_appointment" id="perm_schedule">
                <label class="form-check-label" for="perm_schedule">📅 Schedule appointment</label>
              </div>
              <div class="form-check mb-2">
                <input class="form-check-input" type="checkbox" name="permissions[]" value="file_document" id="perm_file_doc">
                <label class="form-check-label" for="perm_file_doc">📄 File document</label>
              </div>
              <div class="form-check mb-2">
                <input class="form-check-input" type="checkbox" name="permissions[]" value="execute_trade" id="perm_trade">
                <label class="form-check-label" for="perm_trade">📈 Execute trade</label>
              </div>
            </div>
          </div>
        </div>

        <!-- Tier -->
        <div class="mb-4">
          <label class="form-label"><strong>Tier</strong></label>
          <input type="text" class="form-control" value="Free" readonly>
          <small class="text-muted">Paid tiers coming soon.</small>
        </div>

        <button type="submit" class="btn btn-primary" id="at1c-submit-btn" disabled>Send registration request</button>
        <a href="at1c-dashboard.php" class="btn btn-secondary ms-2">Cancel</a>
      </form>
    </div>
  <?php endif; ?>
</div>

<script type="module">
// ML-DSA-65 from @noble/post-quantum 0.7.1 (same version as the SDK), built into one
// self-contained file and served from this site, next to this page. No outside site.
// File fingerprint (sha256) is recorded in the AT1C status ledger.
import { ml_dsa65 } from './at1c-mldsa65-0.7.1.js';

const OWNER = <?= json_encode($at1cOwner) ?>;
const CHALLENGE = <?= json_encode($_SESSION['at1c_reg_challenge']) ?>;
const CONTEXT = new TextEncoder().encode('AT1C/registration-request/v1');

const hex = (u8) => [...u8].map(b => b.toString(16).padStart(2, '0')).join('');
const b64u = (u8) => btoa(String.fromCharCode(...u8)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const iso = (d) => d.toISOString().replace(/\.\d{3}Z$/, 'Z');
// RFC 8785 (JCS) for the value types a request holds: strings, arrays of strings, objects.
function jcs(v) {
  if (Array.isArray(v)) return '[' + v.map(jcs).join(',') + ']';
  if (v !== null && typeof v === 'object') {
    return '{' + Object.keys(v).sort().map(k => JSON.stringify(k) + ':' + jcs(v[k])).join(',') + '}';
  }
  if (typeof v === 'string') return JSON.stringify(v);
  throw new Error('unsupported value in request');
}

let seed = null, keys = null, agentId = null;

document.getElementById('at1c-generate-btn').addEventListener('click', async () => {
  try {
    seed = crypto.getRandomValues(new Uint8Array(32));
    keys = ml_dsa65.keygen(seed);
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', keys.publicKey));
    agentId = 'agent:' + hex(digest).slice(0, 32);
    document.getElementById('at1c-pubkey-display').value = agentId + '\n' + b64u(keys.publicKey);
    document.getElementById('at1c-key-result').style.display = 'block';
    document.getElementById('at1c-generate-btn').disabled = true;
  } catch (err) {
    console.error('ML-DSA-65 key generation failed:', err);
    document.getElementById('at1c-unsupported').style.display = 'block';
  }
});

document.getElementById('at1c-download-btn').addEventListener('click', () => {
  const data = JSON.stringify({
    alg:        'ML-DSA-65',
    agent_id:   agentId,
    public_key: b64u(keys.publicKey),
    seed_hex:   hex(seed),
    created:    iso(new Date()),
    warning:    'Keep this file private. It is the only copy of your agent key. AT1C never has it.'
  }, null, 2);
  const blob = new Blob([data], { type: 'application/json' });
  const url  = URL.createObjectURL(blob);
  const a    = document.createElement('a');
  a.href     = url;
  a.download = agentId.replace(':', '_') + '.key.json';
  a.click();
  URL.revokeObjectURL(url);
});

document.getElementById('at1c-confirm-saved').addEventListener('change', (e) => {
  document.getElementById('at1c-submit-btn').disabled = !e.target.checked;
});

// Sign the request with the new agent key just before sending: this proves the sender holds
// the private key (spec/agent-certificate.md section 7). The private key itself is never sent.
document.getElementById('at1c-form').addEventListener('submit', (e) => {
  if (!keys) { e.preventDefault(); return; }
  const name = document.querySelector('input[name="agent_name"]').value.trim();
  const permissions = [...new Set([...document.querySelectorAll('input[name="permissions[]"]:checked')]
    .map(el => el.value))].sort();
  if (!name || permissions.length === 0) {
    e.preventDefault();
    alert('Please give the agent a name and choose at least one permission.');
    return;
  }
  const req = {
    version: '1', type: 'agent_registration_request', agent_id: agentId, agent_alg: 'ML-DSA-65',
    agent_public_key: b64u(keys.publicKey), name, owner: OWNER, permissions, tier: 'free',
    requested_at: iso(new Date()), challenge: CHALLENGE,
  };
  const sig = ml_dsa65.sign(new TextEncoder().encode(jcs(req)), keys.secretKey, { context: CONTEXT });
  req.signature = b64u(sig);
  document.getElementById('at1c-request').value = JSON.stringify(req);
});
</script>
<?php require_once $abs_us_root.$us_url_root.'users/includes/html_footer.php'; ?>
