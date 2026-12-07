<?php
// Home page — redirect logged-in users to the dashboard,
// everyone else to the login page.
session_start();

if (isset($_SESSION['user_id'])) {
    header('Location: dashboard/');
} else {
    header('Location: login/');
}
exit;
