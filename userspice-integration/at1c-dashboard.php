<?php
require_once 'init.php';
require_once 'at1c-registry-lib.php';

if (!securePage($_SERVER['PHP_SELF'])) { die(); }
$at1cOwner = 'user:' . $user->data()->username;

// Download one of your own certificates (public data, but only offered to its owner).
if (isset($_GET['download'])) {
    $c = at1c_certificate((string)$_GET['download']);
    if (!$c || ($c['owner'] ?? null) !== $at1cOwner) { http_response_code(404); die('Not found.'); }
    header('Content-Type: application/json');
    header('Content-Disposition: attachment; filename="' . str_replace(':', '_', $c['agent_id']) . '.cert.json"');
    header('X-Content-Type-Options: nosniff');
    echo json_encode($c, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT) . "\n";
    exit;
}

require_once $abs_us_root.$us_url_root.'users/includes/template/prep.php';
$view = at1c_owner_view($at1cOwner);
$h = fn($s) => htmlspecialchars((string)$s);
?>

<div class="container my-5">
  <h1>Your AT1C Agents</h1>
  <p class="text-muted">Requests are checked by a person before a certificate is issued. A certificate says which agent key is yours and the most it may do; every action still needs your signed approval.</p>

  <h2 class="h4 mt-4">Certificates</h2>
  <?php if (!$view['certificates']): ?>
    <p>None yet.</p>
  <?php else: ?>
    <table class="table table-bordered">
      <thead><tr><th>Agent</th><th>Name</th><th>Permissions</th><th>Issued</th><th>Expires</th><th>Status</th><th></th></tr></thead>
      <tbody>
      <?php foreach ($view['certificates'] as $c):
        $expired = strtotime($c['expires_at'] ?? '') <= time(); ?>
        <tr>
          <td><code><?= $h($c['agent_id']) ?></code></td>
          <td><?= $h($c['name'] ?? '') ?></td>
          <td><?= $h(implode(', ', $c['permissions'] ?? [])) ?></td>
          <td><?= $h($c['issued_at'] ?? '') ?></td>
          <td><?= $h($c['expires_at'] ?? '') ?></td>
          <td><?= $expired ? 'Expired' : 'Active' ?></td>
          <td><a class="btn btn-sm btn-secondary" href="?download=<?= urlencode($c['agent_id']) ?>">Download</a></td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table>
  <?php endif; ?>

  <h2 class="h4 mt-4">Waiting for review</h2>
  <?php if (!$view['waiting']): ?>
    <p>None.</p>
  <?php else: ?>
    <ul>
    <?php foreach ($view['waiting'] as $r): ?>
      <li><code><?= $h($r['agent_id']) ?></code> — <?= $h($r['name']) ?> (sent <?= $h($r['requested_at']) ?>)</li>
    <?php endforeach; ?>
    </ul>
  <?php endif; ?>

  <?php if ($view['refused']): ?>
    <h2 class="h4 mt-4">Not approved</h2>
    <ul>
    <?php foreach ($view['refused'] as $r): ?>
      <li><code><?= $h($r['agent_id']) ?></code> — <?= $h($r['name']) ?> (reviewed <?= $h($r['refused_at']) ?>)</li>
    <?php endforeach; ?>
    </ul>
  <?php endif; ?>

  <a href="register-agent.php" class="btn btn-primary mt-3">Register another agent</a>
</div>

<?php require_once $abs_us_root.$us_url_root.'users/includes/html_footer.php'; ?>
