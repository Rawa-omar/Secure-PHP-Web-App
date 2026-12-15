<?php
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/includes/security.php';


// ---------- Logout ----------

// Record the logout event if the user is logged in
if (isset($_SESSION['user_id'])) {
    log_event('logout', (int) $_SESSION['user_id']);
}

// Clear all session data
$_SESSION = [];

// Delete the session cookie from the browser
if (ini_get('session.use_cookies')) {

    // Get the current session cookie settings
    $p = session_get_cookie_params();

    // Expire the session cookie to remove it from the browser
    setcookie(session_name(), '', time() - 3600, $p['path'], $p['domain'], $p['secure'], $p['httponly']);
}
session_destroy();

// Redirect the user to the login page with a logout message
header('Location: login.php?loggedout=1');
exit;
