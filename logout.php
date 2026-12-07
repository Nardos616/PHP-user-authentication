<?php
// ============================================================
// LOGOUT — Stage 12
// ============================================================

session_start();

// CSRF check — the logout button posts a token so an attacker
// cannot log your users out by tricking them into clicking a link.
if (
    $_SERVER['REQUEST_METHOD'] === 'POST' &&
    hash_equals($_SESSION['csrf_token'] ?? '', $_POST['csrf_token'] ?? '')
) {
    // 1. Clear every value stored in the session array
    $_SESSION = [];

    // 2. Delete the session cookie from the browser
    if (ini_get('session.use_cookies')) {
        $params = session_get_cookie_params();
        setcookie(
            session_name(),
            '',
            time() - 42000,
            $params['path'],
            $params['domain'],
            $params['secure'],
            $params['httponly']
        );
    }

    // 3. Destroy the session on the server
    session_destroy();
}

// Always redirect to login — whether the logout succeeded or not.
// This means someone cannot stay on the dashboard by calling
// logout.php with a bad token; they just land on the login page.
header('Location: login/');
exit;
