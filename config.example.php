// Copy this file to your config.php and fill in your own values.
<?php

// ===== App info =====
const APP_NAME = '';
const AUTHORS  = '';

// ===== Database connection (XAMPP defaults) =====

//  database server address
const DB_HOST = 'localhost';

// database name
const DB_NAME = 'secure_app';

// database username
const DB_USER = 'root';

// database password (empty by default in XAMPP)
const DB_PASS = '';         


// ===== Cloudflare Radar API token (free) =====

// Paste your token between the quotes. Never commit the real token
// Keep it empty if you are not using the Radar API
const CF_RADAR_TOKEN = '';


// ===== Session Settings =====
// Set the session cookie to be accessible only through HTTP requests
session_set_cookie_params([
    'httponly' => true,

     // Help protect the session cookie from CSRF attacks
    'samesite' => 'Lax',
]);
session_start();


// ===== Database Connection =====

// Connect to the database and reuse the connection if it already exists
function db(): PDO {

    // Store the database connection so it is not created again
    static $pdo = null;

    // Create a new connection only if one does not already exist
    if ($pdo === null) {
        $pdo = new PDO(

             // Set the database host, name, and character encoding
            'mysql:host=' . DB_HOST . ';dbname=' . DB_NAME . ';charset=utf8mb4',

             // Set the database username and password
            DB_USER,
            DB_PASS,

            // Set the database connection options
            [
                PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION, // Show database errors as exceptions
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC, // Return database results as associative arrays
                PDO::ATTR_EMULATE_PREPARES   => false,   // Use real prepared statements instead of emulated ones
            ]
        );
    }
    return $pdo;
}
