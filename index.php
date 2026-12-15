<?php
$pageTitle = 'Home';
require __DIR__ . '/includes/header.php';
require_once __DIR__ . '/includes/security.php';
?>

<!-- ---------- Home Page Content ---------- -->
<section class="hero">
  <div class="wrap hero-grid">
    <div>
      <h1>Your account, kept private and kept yours.</h1>
      <p class="lead">Create an account, sign in, and see your profile alongside live security news and the latest critical vulnerabilities.</p>

      <!-- Show different buttons depending on login status -->
      <div class="actions">
        <?php if (isset($_SESSION['user_id'])): ?>

          <!-- Logged-in users can go directly to their profile -->
          <a class="btn" href="profile.php">Go to your profile</a>
        <?php else: ?>

          <!-- Visitors can create an account or log in -->
          <a class="btn" href="register.php">Create account</a>
          <a class="btn btn-ghost" href="login.php">Log in</a>
        <?php endif; ?>
      </div>
      <p class="byline">By <?= e(AUTHORS) ?></p>
    </div>


    <!-- ---------- Security Information Panel ---------- -->
    <aside class="panel" aria-label="How your data is protected">
      <h2>How we protect your data</h2>
      <dl>
        <dt>Passwords are hashed</dt>
        <dd>We never store your real password, only a one-way hash of it.</dd>
        <dt>Queries are parameterized</dt>
        <dd>Form input can't change what the database is asked to do, which blocks SQL injection.</dd>
        <dt>Output is escaped</dt>
        <dd>Anything you type is displayed as plain text, which blocks cross-site scripting (XSS).</dd>
      </dl>
    </aside>
  </div>
</section>
<?php require __DIR__ . '/includes/footer.php'; ?>
