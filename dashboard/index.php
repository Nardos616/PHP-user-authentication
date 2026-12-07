<?php
// ============================================================
// DASHBOARD — Stage 11
// Protected page: only accessible to logged-in users
// ============================================================

session_start();

// Gate: if there is no user_id in the session, the visitor is
// not logged in. Send them to the login page immediately.
// exit after every header() redirect — without exit, PHP would
// continue executing the rest of the file.
if (!isset($_SESSION['user_id'])) {
    header('Location: ../login/');
    exit;
}

// Read the user's details from the session.
// We stored these when they logged in successfully.
$userId   = $_SESSION['user_id'];
$fullName = $_SESSION['full_name'];
$email    = $_SESSION['email'];

$pageTitle = 'Dashboard';
$cssPath   = '../assets/css/style.css';
require_once '../includes/header.php';
?>

    <div class="card" style="max-width: 520px;">

        <div class="card-header">
            <div class="logo">
                <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">
                    <path d="M12 12c2.7 0 4.8-2.1 4.8-4.8S14.7 2.4 12 2.4 7.2 4.5 7.2 7.2 9.3 12 12 12zm0 2.4c-3.2 0-9.6 1.6-9.6 4.8v2.4h19.2v-2.4c0-3.2-6.4-4.8-9.6-4.8z"/>
                </svg>
            </div>
            <h1>Welcome, <?php echo htmlspecialchars($fullName); ?>!</h1>
            <p>You are successfully logged in</p>
        </div>

        <!-- User information -->
        <table class="info-table">
            <tr>
                <td class="label">Full Name</td>
                <td class="value"><?php echo htmlspecialchars($fullName); ?></td>
            </tr>
            <tr>
                <td class="label">Email</td>
                <td class="value"><?php echo htmlspecialchars($email); ?></td>
            </tr>
            <tr>
                <td class="label">User ID</td>
                <td class="value">#<?php echo htmlspecialchars((string)$userId); ?></td>
            </tr>
        </table>

        <!-- Logout button — posts to logout.php -->
        <form action="../logout.php" method="POST">
            <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars($_SESSION['csrf_token'] ?? ''); ?>">
            <button type="submit" class="btn btn-danger">Log Out</button>
        </form>

    </div>

<?php require_once '../includes/footer.php'; ?>
