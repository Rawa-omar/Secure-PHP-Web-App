<?php
// Load the application configuration, including database and session settings
require_once __DIR__ . '/config.php';
// Load helper functions used to retrieve external API data
require_once __DIR__ . '/includes/api.php';
// Load security related helpers, such as session and activity checks
require_once __DIR__ . '/includes/security.php'; 

// End the session if it has been inactive for too long
enforce_session_timeout(); 

// Only logged-in users may see this page
if (!isset($_SESSION['user_id'])) {
    header('Location: login.php');
    exit;
}

// Prepare a query to get the current user's profile details from the database
$stmt = db()->prepare('SELECT name, mobile, email, register_day_time FROM users WHERE id = ?');
// Get the user's data using their ID
$stmt->execute([$_SESSION['user_id']]);
// Fetch the user's details as one record
$user = $stmt->fetch();

// Clear the session and redirect to the login page
if (!$user) {               // stale session (account no longer exists): clear it here, then go to login
    $_SESSION = [];
    session_destroy();
    header('Location: login.php');
    exit;
}

// ---- Account activity (security_log) ----
// If it does not exist, use default values
$summary  = $_SESSION['login_summary'] ?? ['previous' => null, 'failed' => 0];
// Get the previous login information
$previous = $summary['previous'];
// Get the number of failed login attempts
$failed   = (int) $summary['failed'];
// Get the latest 10 security events for this user, such as login attempts
$activity = user_activity((int) $_SESSION['user_id'], $user['email'], 10);
// List the events that should show a warning
$warnEvents = ['login_failed', 'login_blocked', 'csrf_failed'];

// ---- REST APIs (results are cached for a few minutes) ----
// Get the top 5 Hacker News stories; cache the result for 10 minutes
$news   = cached('hn',    600, fn() => get_hn_top(5));
// Get the 5 latest critical vulnerabilities from NVD; cache for 15 minutes
$cves   = cached('nvd',   900, fn() => get_nvd_latest(5));
// Get Cloudflare Radar device traffic data only when an API token is configured
// Cache the result for 30 minutes; otherwise, use null to indicate it is unavailable
$radar  = CF_RADAR_TOKEN !== '' ? cached('radar', 1800, fn() => get_radar_devices(CF_RADAR_TOKEN)) : null;

// Set the page title, then include the shared page header.
$pageTitle = 'Profile';
require __DIR__ . '/includes/header.php';
?>
  <!-- Display the logged-in user's profile information -->
<div class="wrap" style="padding: 48px 0;">
  <div class="card">
  <!--Escape user data to prevent XSS attacks-->
    <h1>Welcome, <?= e($user['name']) ?></h1>
    <dl class="info">
      <dt>Name</dt><dd><?= e($user['name']) ?></dd>
      <dt>Mobile</dt><dd><?= e($user['mobile']) ?></dd>
      <dt>Email</dt><dd><?= e($user['email']) ?></dd>
      <dt>Registered on</dt><dd><?= e($user['register_day_time']) ?></dd>
    </dl>
  </div>
   <!-- Show recent account activity and warn the user about failed login attempts -->
  <div class="card" style="margin-top: 24px;">
    <h2>Account activity</h2>

    <!--Show a warning if there are failed login attempts -->
    <?php if ($failed > 0): ?>
      <div class="msg error" role="alert">
        <strong><?= e((string) $failed) ?> failed login attempt<?= $failed === 1 ? '' : 's' ?></strong>
        on your account since your last successful login.
        If this wasn't you, change your password.
      </div>
    <?php endif; ?>

    <!--Display the user's previous login information-->
    <?php if ($previous): ?>
      <p>
        <strong>Previous login:</strong>
        <?= e($previous['created_at']) ?>
        from IP <?= e($previous['ip']) ?>,
        <?= e(device_label($previous['user_agent'])) ?>
      </p>
    <?php else: ?>
      <p class="hint">This is your first recorded login.</p>
    <?php endif; ?>

     <!-- List the most recent security events recorded for this account -->
    <h3 class="sub">Last 10 security events</h3>
    <?php if ($activity): ?>
      <div class="table-scroll">
        <table class="activity">
          <thead>
            <tr><th scope="col">Time</th><th scope="col">Event</th><th scope="col">IP</th><th scope="col">Device</th></tr>
          </thead>
          <tbody>
            <?php foreach ($activity as $row): ?>
              <!--Highlight suspicious security events-->
              <tr<?= in_array($row['event'], $warnEvents, true) ? ' class="warn"' : '' ?>>
                <td><?= e($row['created_at']) ?></td>
                <td><?= e(event_label($row['event'])) ?></td>
                <td><?= e($row['ip']) ?></td>
                <td><?= e(device_label($row['user_agent'])) ?></td>
              </tr>
            <?php endforeach; ?>
          </tbody>
        </table>
      </div>
    <?php else: ?>
      <p class="hint">No security events recorded yet.</p>
    <?php endif; ?>
  </div>

  <!-- Display external cybersecurity and technology information -->
  <div class="card" style="margin-top: 24px;">
    <h2>Security and tech briefing</h2>
    <div class="widgets">

      <!-- Show top technology stories retrieved from the Hacker News API -->
      <section class="widget">
        <h3>Top stories on Hacker News</h3>
        <!--Check if the news data is available -->
        <?php if ($news): ?>
          <ul class="feed">
            <?php foreach ($news as $s): $link = safe_url($s['url']); ?>
              <li>
              <!-- Open external links safely in a new tab -->
                <?php if ($link): ?>
                  <a href="<?= e($link) ?>" target="_blank" rel="noopener noreferrer"><?= e($s['title']) ?></a>
                <?php else: ?>
                  <?= e($s['title']) ?>
                <?php endif; ?>
                <span class="hint"><?= e((string) $s['score']) ?> points, <?= e((string) $s['comments']) ?> comments</span>
              </li>
            <?php endforeach; ?>
          </ul>
        <?php else: ?>
          <p class="hint">Stories are unavailable right now. Please try again later.</p>
        <?php endif; ?>
      </section>

      <!-- Show recent critical vulnerabilities from the National Vulnerability Database -->
      <section class="widget">
        <h3>Newest critical vulnerabilities (NIST NVD)</h3>
        <?php if ($cves === null): ?>
          <p class="hint">The vulnerability database is unavailable right now. Please try again in a minute.</p>
        <?php elseif (!$cves): ?>
          <p class="hint">No critical vulnerabilities were published in the last 7 days.</p>
        <?php else: ?>
          <ul class="feed">
            <?php foreach ($cves as $c): ?>
              <li>
                <a href="https://nvd.nist.gov/vuln/detail/<?= e(rawurlencode($c['id'])) ?>" target="_blank" rel="noopener noreferrer"><?= e($c['id']) ?></a>
                <span class="badge">CVSS <?= e((string) ($c['score'] ?? 'n/a')) ?></span>
                <span class="hint"><?= e($c['desc']) ?></span>
              </li>
            <?php endforeach; ?>
          </ul>
        <?php endif; ?>
      </section>

      <!-- Show the percentage of global web requests coming from mobile, desktop, and other devices -->
      <section class="widget">
        <h3>Global web traffic by device (Cloudflare Radar)</h3>
        <!--Check if the Cloudflare API token is configured -->
        <?php if (CF_RADAR_TOKEN === ''): ?>
          <p class="hint">Add your Cloudflare Radar API token in config.php to show this section.</p>
        <?php elseif ($radar): ?>
          <p class="big"><?= e(number_format((float) ($radar['mobile'] ?? 0), 1)) ?>%</p>
          <p>of requests come from mobile devices</p>
          <p class="hint">Desktop <?= e(number_format((float) ($radar['desktop'] ?? 0), 1)) ?>%, other <?= e(number_format((float) ($radar['other'] ?? 0), 1)) ?>%. Last 7 days, worldwide.</p>
        <?php else: ?>
          <p class="hint">Traffic data is unavailable right now. Check the token and try again later.</p>
        <?php endif; ?>
      </section>

    </div>
  </div>
</div>
<?php 
// Include the shared page footer
require __DIR__ . '/includes/footer.php'; ?>
