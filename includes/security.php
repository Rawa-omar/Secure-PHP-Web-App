<?php


// ---------- Output Escaping (XSS Protection) ----------

// Make user-provided text safe before displaying it in HTML.
function e(?string $text): string {

    // Convert special HTML characters into safe HTML entities.
    return htmlspecialchars($text ?? '', ENT_QUOTES, 'UTF-8');
}


// ---------- CSRF Token Generation ----------
// Generates a CSRF token and stores it in the user's session
function csrf_token(): string {
     // Check if a CSRF token does not exist or is empty.
    if (empty($_SESSION['csrf'])) {
        
        $_SESSION['csrf'] = bin2hex(random_bytes(32));  // if empty generate a secure random token and store it in the session
    }
    // Return the existing or the new generated CSRF token
    return $_SESSION['csrf']; 
}

// ---------- CSRF Form Field ----------
function csrf_field(): string {
     // Get the CSRF token and add it to the hidden input field
    return '<input type="hidden" name="csrf" value="' . e(csrf_token()) . '">'; // داله تحول الاحرف الخاصه الى نص e
}

// ---------- CSRF Token Validation ----------
// Checks if the submitted CSRF token matches the session token
function csrf_check(): bool {
     // Check that both tokens exist, then compare them 
    return isset($_POST['csrf'], $_SESSION['csrf'])
        && is_string($_POST['csrf'])
        && hash_equals($_SESSION['csrf'], $_POST['csrf']);
}

// ---------- Brute force ----------
const MAX_ATTEMPTS = 5;     // عدد المحاولات الفاشلة المسموحة
const LOCK_MINUTES = 10;    // مدة القفل بالدقائق


// ---------- Client IP Address ----------
// gets the user's IP address
function client_ip(): string {
    // return the IP address  if not available return default value 0.0.0.0
    return $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
}

// ---------- Login Lockout Check ---------- 
// checks if the user is currently blocked from logging in
function is_locked_out(string $email): bool { 

    try {
        $stmt = db()->prepare(
            'SELECT COUNT(*) FROM login_lockouts
             WHERE email = ? AND ip = ? AND locked_until > NOW()'
        );
        $stmt->execute([$email, client_ip()]);
        return (int) $stmt->fetchColumn() > 0;
    } catch (PDOException $ex) {
        error_log('is_locked_out failed: ' . $ex->getMessage());
        return true;   // fail closed: if the lockout can't be checked, don't allow the login
    }
}

// ---------- Failed Login Attempts ----------
// records failed login attempts and checks if the user should be locked out
function record_failed_attempt(string $email): void {

     // get the current date and time
    $now = date('Y-m-d H:i:s');

   // save the failed login attempt in the database
    $stmt = db()->prepare(
        'INSERT INTO login_attempts (email, ip, attempted_at)
         VALUES (?, ?, ?)'
    );
    $stmt->execute([$email, client_ip(), $now]);

    // count failed attempts within the 10 minutes ago
    $since = date('Y-m-d H:i:s', time() - LOCK_MINUTES * 60);

    // count failed attempts for this email and IP within the last 10 minutes
    $stmt = db()->prepare(
        'SELECT COUNT(*) FROM login_attempts
         WHERE email = ? AND ip = ? AND attempted_at > ?'
    );
    $stmt->execute([$email, client_ip(), $since]);

    // total number of failed attempts
    $attempts = (int) $stmt->fetchColumn();

    // if the maximum number of attempts is reached lock the user!!
    if ($attempts >= MAX_ATTEMPTS) {
         // 10 minutes from now lockout the user
        $lockedUntil = date(
            'Y-m-d H:i:s',
            time() + LOCK_MINUTES * 60
        );

        // save the lockout time or update the existing lockout record in db
        // db حفظ وقت انتهاء الحظر في 
        $stmt = db()->prepare(
            'INSERT INTO login_lockouts (email, ip, locked_until)
             VALUES (?, ?, ?)
             ON DUPLICATE KEY UPDATE locked_until = VALUES(locked_until)'
        );
        $stmt->execute([$email, client_ip(), $lockedUntil]);

       // after activating the lockout and the user can try again clear failed attempts 
        $stmt = db()->prepare(
            'DELETE FROM login_attempts WHERE email = ? AND ip = ?'
        );
        $stmt->execute([$email, client_ip()]);
    }
}

// ---------- Clear Login Attempts ----------

// clears failed attempts and lockout records after a successful login
//بعد تسجيل الدخول بنجاح يتم حذف سجل المحاولات الفاشله وسجل الحظر 
function clear_attempts(string $email): void {

 // delete failed login attempts for the email and IP
  //حذف سجل المحاولات الفاشله  
    $stmt = db()->prepare(
        'DELETE FROM login_attempts WHERE email = ? AND ip = ?'
    );
    $stmt->execute([$email, client_ip()]);

    // Delete the lockout record for this email and IP
    //حذف سجل الحظر 
    $stmt = db()->prepare(
        'DELETE FROM login_lockouts WHERE email = ? AND ip = ?'
    );
    $stmt->execute([$email, client_ip()]);
}

// ---------- Session idle timeout ----------
const IDLE_TIMEOUT = 15 * 60;   // 15 دقيقة بدون نشاط

// logs out the user after 15 minutes of inactivity
function enforce_session_timeout(): void {
    // check if a user is logged in
    if (!isset($_SESSION['user_id'])) {
        return;
    }
     // Get the current timestamp
    $now = time();

    // check if the user session is not active for long time 
    if (isset($_SESSION['last_activity']) && $now - $_SESSION['last_activity'] > IDLE_TIMEOUT) {

        // Record the session timeout 
        log_event('session_timeout', (int) $_SESSION['user_id']);
        $_SESSION = [];
        if (ini_get('session.use_cookies')) {
            $p = session_get_cookie_params();
            // expire the session cookie
            setcookie(session_name(), '', time() - 3600, $p['path'], $p['domain'], $p['secure'], $p['httponly']);
        }
        session_destroy();
        header('Location: login.php?timeout=1');
        exit;
    }
    $_SESSION['last_activity'] = $now;
}

// ---------- Security event log ----------
// Events: login_success, login_failed, login_blocked, csrf_failed, logout, session_timeout
function log_event(string $event, ?int $userId = null, ?string $email = null): void {

    // get the user's browser information (User-Agent), limited to 255 characters
    $ua = substr((string) ($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 255);

    // set empty emails to null and limit the email length to 150 characters
    $email = ($email === null || $email === '') ? null : mb_substr($email, 0, 150);
    try {

        //save the security event in the database
        $stmt = db()->prepare(
            'INSERT INTO security_log (user_id, email, event, ip, user_agent, created_at) VALUES (?, ?, ?, ?, ?, ?)'
        );
        $stmt->execute([$userId, $email, $event, client_ip(), $ua, date('Y-m-d H:i:s')]);
    } catch (PDOException $ex) {

        error_log('security_log insert failed: ' . $ex->getMessage());
    }
}

// ---------- Device Information ----------

// Identifies the user browser and operating system from the User-Agent e.g. "Chrome on Windows"
function device_label(?string $ua): string {
    $ua = (string) $ua;
    if ($ua === '') {
        return 'Unknown device';
    }
    $browsers = [
     'Edg/' => 'Edge',
     'OPR/' => 'Opera', 
     'Firefox/' => 'Firefox',
     'Chrome/' => 'Chrome',
     'Safari/' => 'Safari'];

    $systems  = [
     'Windows' => 'Windows',
     'Android' => 'Android',
     'iPhone' => 'iPhone',
     'iPad' => 'iPad',
     'Mac OS X' => 'macOS',
     'Linux' => 'Linux'];

    $browser = 'Unknown browser';

    // Search the User-Agent for a matching operating system
    foreach ($browsers as $needle => $name) {
        if (stripos($ua, $needle) !== false) { $browser = $name; break; }
    }
    $system = 'unknown system';

     // Search the User-Agent for a matching browser
    foreach ($systems as $needle => $name) {
        if (stripos($ua, $needle) !== false) { $system = $name; break; }
    }
    return $browser . ' on ' . $system;
}

// Called at login, BEFORE logging the new login_success:
// returns the previous successful login and how many failed attempts happened since then.
function login_summary(int $userId, string $email): array {
    //default values
    $summary = ['previous' => null, 'failed' => 0];
    try {
        // get the most recent successful login details for this user
        $stmt = db()->prepare(
            "SELECT id, ip, user_agent, created_at FROM security_log
             WHERE user_id = ? AND event = 'login_success' ORDER BY id DESC LIMIT 1"
        );
        $stmt->execute([$userId]);

        //store the previous login record
        $prev = $stmt->fetch() ?: null;

         // count failed login attempts that happened after the previous successful login
        $stmt = db()->prepare(
            "SELECT COUNT(*) FROM security_log
             WHERE event = 'login_failed' AND (user_id = ? OR email = ?) AND id > ?"
        );
        $stmt->execute([$userId, $email, $prev ? (int) $prev['id'] : 0]);

        $summary['previous'] = $prev;
        $summary['failed']   = (int) $stmt->fetchColumn();
    } catch (PDOException $ex) {
        error_log('login_summary failed: ' . $ex->getMessage());
    }
    return $summary;
}

// ---------- User Activity ----------
// Latest security events for one account (by user id, or by email for attempts on it)
function user_activity(int $userId, string $email, int $limit = 10): array {
    try {
        // get security events linked to the user ID or email starting with the latest
        $stmt = db()->prepare(
            'SELECT event, ip, user_agent, created_at FROM security_log
             WHERE user_id = ? OR email = ? ORDER BY id DESC LIMIT ' . max(1, $limit)
        );
        $stmt->execute([$userId, $email]);
        return $stmt->fetchAll();
    } catch (PDOException $ex) {
        error_log('user_activity failed: ' . $ex->getMessage());

         // Return an empty array if there is an error
        return [];
    }
}

// ---------- Security Event Labels ----------

// Converts security event names into readable labels
function event_label(string $event): string {
    return [
        'login_success'   => 'Successful login',
        'login_failed'    => 'Failed login',
        'login_blocked'   => 'Login blocked (too many attempts)',
        'csrf_failed'     => 'Rejected request (invalid CSRF token)',
        'logout'          => 'Logged out',
        'session_timeout' => 'Logged out after inactivity',
    ][$event] ?? $event;
}

// ---------- HTTP security headers ----------

// Sends security headers to protect the application and browser
function send_security_headers(): void {
    
    // Content-Security-Policy: scripts only from our own files, no plugins, no framing
    header("Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
         . "img-src 'self' data:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'");

     // Prevent the website from being displayed inside a frame (clickjacking protection)
    header('X-Frame-Options: DENY');    
    
    // Prevent browsers from guessing the content type )(no MIME-type guessing)
    header('X-Content-Type-Options: nosniff');       

    // Control how much referrer information is shared with other websites
    header('Referrer-Policy: strict-origin-when-cross-origin');

    // Disable access to the camera, microphone, and geolocation
    header('Permissions-Policy: camera=(), microphone=(), geolocation=()');
}