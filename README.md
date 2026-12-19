
# SecurePortal: Secure PHP Web App

IT 670, Selected Topics in Information Security.

A PHP and MySQL web application with registration, login, and a profile page that shows live security and tech feeds from REST APIs. The focus of the project is defending against common web attacks.

**Authors:** Ghada Altuwayjiri, Lujain Al-Dawsari, Rawa Almotawa

## Features

- Front page with navigation, hero section, and the authors' names
- Register, login, logout, and profile pages sharing one template (`includes/header.php` and `includes/footer.php`)
- Profile page showing name, mobile, email, and registration date
- REST API widgets on the profile page:
  - Hacker News: top stories
  - NIST NVD: newest critical vulnerabilities (CVEs)
  - Cloudflare Radar: mobile vs desktop traffic (optional, needs a free API token to enable)
  - Pwned Passwords: used at registration to reject breached passwords
- Responsive design (CSS grid and flexbox)
- **Account activity panel** on the profile page: last 10 security events, previous login (time, IP, device) and an alert when someone failed to log in to your account
- **JavaScript helpers** (`js/app.js`): live form validation, password strength meter, show/hide password, and a warning before automatic logout

## Security measures

| Threat | Defense |
|---|---|
| SQL injection | PDO prepared statements with bound parameters on every query |
| XSS | All output escaped with `htmlspecialchars` through the `e()` helper; API links restricted to http/https |
| Password theft | `password_hash()` (bcrypt) and `password_verify()` |
| Session hijacking | `session_regenerate_id(true)` on login, HttpOnly and SameSite=Lax cookie flags |
| Session abuse | Automatic logout after 15 minutes of inactivity |
| CSRF | Random token in the register and login forms, verified on every POST |
| Brute force | 5 failed logins per email and IP lock login for 10 minutes (`login_attempts` counts failures, `login_lockouts` stores the lock end time) |
| User enumeration | One generic login error message for wrong email or wrong password |
| Server-side validation | Email format, Saudi mobile format, password length, and duplicate email checks in PHP |
| Security monitoring | Logins, failed logins, lockouts, CSRF failures, logouts and session timeouts are recorded in `security_log` with IP and device |
| Suspicious login alerts | The profile warns the user about failed login attempts since their last successful login |
| DOM XSS | `js/app.js` writes user-related text with `textContent`, never `innerHTML`; no inline scripts |
| HTTP security headers | CSP, X-Frame-Options DENY, nosniff, Referrer-Policy, Permissions-Policy |
| Breached passwords | Registration checks Have I Been Pwned using only the first 5 characters of the SHA-1 hash |
| Secrets | `config.php` is excluded from the repository; `config.example.php` is the template |

## Requirements

- XAMPP (Apache, MySQL, PHP 8+) or similar
- Internet access for the API widgets
- cURL is used when available. If the extension is missing, the app falls back to `file_get_contents`.

## Setup

1. Copy the project folder to `C:\xampp\htdocs\` (for example `C:\xampp\htdocs\Secure-PHP-Web-App`).
2. Start **Apache** and **MySQL** in the XAMPP control panel.
3. Open `http://localhost/phpmyadmin`, create a database named `secure_app`, then import `secure_app.sql` (it creates all four tables).
4. Copy `config.example.php` to `config.php` and set your values:
   - `APP_NAME` and `AUTHORS`
   - Database settings (XAMPP defaults: user `root`, empty password)
   - `CF_RADAR_TOKEN` (optional). Leave it empty if you do not want to enable the Cloudflare Radar widget. To enable it, provide a valid Cloudflare API token with Radar Read permission.
   **Note:** Each user should configure their own local `config.php`. No shared API token is required to run the main application.
5. Open `http://localhost/Secure-PHP-Web-App/`.

`config.php` is listed in `.gitignore` so credentials and tokens are never committed.

## Project structure

```
├── index.php            Front page
├── register.php         Registration
├── login.php            Login
├── profile.php          Profile and API widgets
├── logout.php           Logout
├── config.example.php   Config template (copy to config.php)
├── secure_app.sql       Database schema
├── css/style.css        Styles
├── js/app.js            Form validation, password meter, show/hide password, timeout warning
└── includes/
    ├── header.php       Shared navbar
    ├── footer.php       Shared footer
    ├── security.php     CSRF, brute-force limiting, session timeout, security event log
    └── api.php          REST API helpers
```

## Database

- `users`: id, name, mobile, email (unique), password (hash), register_day_time
- `login_attempts`: id, email, ip, attempted_at
- `security_log`: id, user_id, email, event, ip, user_agent, created_at
- `login_lockouts`: email, ip, locked_until


## Security testing

- **SQL injection:** `' OR '1'='1` in the login form is rejected with a generic error.
- **XSS:** registering with the name `<script>alert(1)</script>` displays it as plain text.
- **CSRF:** removing the hidden `csrf` field makes the form return "Invalid request".
- **Brute force:** the 6th failed attempt returns "Too many failed attempts", and the lock appears as a row in the `login_lockouts` table (with `locked_until` 10 minutes ahead).
- **Cookies:** `document.cookie` in the browser console does not reveal `PHPSESSID`.
- **Security log:** after the tests above, `security_log` contains `csrf_failed`, `login_failed`, `login_blocked`, `login_success`, `logout` and `session_timeout` rows, and the profile shows them under *Account activity*.
- **Failed login alert:** enter a wrong password twice, then log in correctly: the profile shows "2 failed login attempts on your account since your last successful login".
- **JavaScript is only a convenience:** disable JavaScript and submit invalid data; PHP still rejects it.
