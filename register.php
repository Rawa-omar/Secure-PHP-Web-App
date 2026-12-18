<?php
// Load the main settings and start the session
require_once __DIR__ . '/config.php';
// Load the security functions used on this page
require_once __DIR__ . '/includes/security.php';
// Load the function used to check passwords against known data breaches
require_once __DIR__ . '/includes/api.php';

// Already logged in? Go to profile
if (isset($_SESSION['user_id'])) {
    header('Location: profile.php');
    exit;
}

// Store any errors found in the form
$errors = [];
// Start with empty values for the form fields
$name = $mobile = $email = '';

// Run this code when the user submits the registration form
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // Get the form values and remove extra spaces
    $name     = trim($_POST['name'] ?? '');
    $mobile   = trim($_POST['mobile'] ?? '');
    $email    = trim($_POST['email'] ?? '');
    $password = $_POST['password'] ?? '';
    $confirm  = $_POST['confirm'] ?? '';
    // Check that the form request is valid and came from this website
    if (!csrf_check()) {
        log_event('csrf_failed', null, $email);
        $errors[] = 'Invalid request. Please reload the page and try again.';
    }

    // ---- Validation (server side) ----
    // Check that the name is not empty and is not too long
    if ($name === '' || mb_strlen($name) > 100) {
        $errors[] = 'Enter your name (up to 100 characters).';
    }
    // Check that the mobile number has a valid number of digits
    if (!preg_match('/^(05[0-9]{8}|\+9665[0-9]{8})$/', $mobile)) {
        $errors[] = 'Enter a valid Saudi mobile number (05XXXXXXXX or +9665XXXXXXXX).';
    }
        //Check that the email address has a valid format
    if (!filter_var($email, FILTER_VALIDATE_EMAIL) || mb_strlen($email) > 150) {
        $errors[] = 'Enter a valid email address.';
    }
    // Make sure the password has at least 8 characters
    if (strlen($password) < 8) {
        $errors[] = 'Your password must be at least 8 characters.';
    }
    // Check that both password fields match
    if ($password !== $confirm) {
        $errors[] = 'The two passwords do not match.';
    }
    // Reject passwords that appeared in known data breaches
    // Check the password only if the other checks passed
    if (!$errors) {
        // Check whether this password has appeared in known data breaches
    $breaches = pwned_count($password);
    if ($breaches > 0) {
        $errors[] = 'This password has appeared in ' . number_format($breaches)
                  . ' data breaches. Please choose a different password.';
    }
    }

    // ---- Save the user ----
    // Save the account only if there are no errors
    if (!$errors) {
        try {
 // Prepared statement: the ? marks keep user input separate from the SQL (stops SQL injection)
            // Check whether this email is already used by another account
            $check = db()->prepare('SELECT id FROM users WHERE email = ?');
            $check->execute([$email]);

            if ($check->fetch()) {
                $errors[] = 'An account with this email already exists.';
            } else {
                // Add the new user's details to the database
                $insert = db()->prepare(
                    'INSERT INTO users (name, mobile, email, password) VALUES (?, ?, ?, ?)'
                );
                // Store a hash, never the real password
                $insert->execute([$name, $mobile, $email, password_hash($password, PASSWORD_DEFAULT)]);
                // Send the user to the login page after successful registration
                header('Location: login.php?registered=1');
                exit;
            }
        // Show a general message if the database operation fails
        } catch (PDOException $ex) {
            $errors[] = 'Something went wrong on our side. Please try again.';
        }
    }
}

// Set the page title and load the shared header
$pageTitle = 'Create account';
require __DIR__ . '/includes/header.php';
?>
<div class="card form-card">
  <h1>Create your account</h1>
  <!-- Show any errors found while checking the form -->
  <?php foreach ($errors as $err): ?>
    <div class="msg error"><?= e($err) ?></div>
  <?php endforeach; ?>
  <!-- Send the registration details to this page using POST -->
  <form method="post" action="register.php" novalidate>
  <!-- Add a security token to help protect the form from CSRF attacks -->
    <?= csrf_field() ?>
    <label for="name">Full name</label>
    <input type="text" id="name" name="name" value="<?= e($name) ?>" required maxlength="100" autocomplete="name">

    <label for="mobile">Mobile number</label>
    <input type="tel" id="mobile" name="mobile" value="<?= e($mobile) ?>" required maxlength="13" autocomplete="tel">
    <p class="hint">05XXXXXXXX or +9665XXXXXXXX</p>
    <label for="email">Email</label>
    <input type="email" id="email" name="email" value="<?= e($email) ?>" required autocomplete="email">
    <!-- Ask the user to create a password and confirm it below -->
    <label for="password">Password</label>
    <input type="password" id="password" name="password" required minlength="8" autocomplete="new-password">
    <p class="hint">At least 8 characters.</p>

    <label for="confirm">Confirm password</label>
    <input type="password" id="confirm" name="confirm" required autocomplete="new-password">

    <button type="submit" class="btn">Create account</button>
  </form>

  <p class="hint">Already registered? <a href="login.php">Log in</a></p>
</div>
<?php 
// Load the shared page footer
require __DIR__ . '/includes/footer.php'; ?>