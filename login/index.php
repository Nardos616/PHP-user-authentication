<?php
// ============================================================
// LOGIN PAGE
// Stages 8, 9 & 10: form display + authentication + sessions
// ============================================================

session_start();

// Already logged in — go straight to dashboard
if (isset($_SESSION['user_id'])) {
    header('Location: ../dashboard/');
    exit;
}

require_once '../config/database.php';

$errors = [];

// CSRF token
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}
$csrfToken = $_SESSION['csrf_token'];

// ------------------------------------------------------------------
// Handle form submission
// ------------------------------------------------------------------
if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    // 1. CSRF check
    if (!hash_equals($csrfToken, $_POST['csrf_token'] ?? '')) {
        $errors[] = 'Invalid request. Please try again.';
    } else {

        $email    = trim($_POST['email']    ?? '');
        $password = $_POST['password']      ?? '';

        // 2. Basic presence validation
        if ($email === '') {
            $errors[] = 'Email address is required.';
        }
        if ($password === '') {
            $errors[] = 'Password is required.';
        }

        if (empty($errors)) {
            $pdo = connectDB();

            // 3. Look up the user by email
            //    We fetch the full row so we have the hashed password to verify.
            $stmt = $pdo->prepare('SELECT id, full_name, email, password FROM users WHERE email = ? LIMIT 1');
            $stmt->execute([$email]);
            $user = $stmt->fetch();

            // 4. Verify the password.
            //    password_verify() takes the plain-text password the user just
            //    typed and the hash stored in the database, and checks whether
            //    they match — without ever storing or comparing plain text.
            //    We deliberately give the same vague error whether the email
            //    or the password is wrong. Telling the user "email not found"
            //    would let attackers confirm which emails are registered.
            if (!$user || !password_verify($password, $user['password'])) {
                $errors[] = 'Incorrect email or password.';
            } else {

                // 5. Regenerate the session ID before writing anything to it.
                //    This prevents "session fixation" — an attack where someone
                //    plants a known session ID and then hijacks it after login.
                session_regenerate_id(true);

                // 6. Store the user's identity in the session.
                //    $_SESSION is a superglobal PHP array that persists across
                //    page requests for the same browser session. We store only
                //    what we need — never the password.
                $_SESSION['user_id']   = $user['id'];
                $_SESSION['full_name'] = $user['full_name'];
                $_SESSION['email']     = $user['email'];

                // Regenerate CSRF token after login
                $_SESSION['csrf_token'] = bin2hex(random_bytes(32));

                // 7. Send the user to the dashboard
                header('Location: ../dashboard/');
                exit;
            }
        }
    }
}

// ------------------------------------------------------------------
// Render the page
// ------------------------------------------------------------------
$pageTitle = 'Log In';
$cssPath   = '../assets/css/style.css';
require_once '../includes/header.php';
?>

    <div class="card">

        <div class="card-header">
            <div class="logo">
                <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">
                    <path d="M12 12c2.7 0 4.8-2.1 4.8-4.8S14.7 2.4 12 2.4 7.2 4.5 7.2 7.2 9.3 12 12 12zm0 2.4c-3.2 0-9.6 1.6-9.6 4.8v2.4h19.2v-2.4c0-3.2-6.4-4.8-9.6-4.8z"/>
                </svg>
            </div>
            <h1>Welcome Back</h1>
            <p>Log in to your account</p>
        </div>

        <?php if (!empty($errors)): ?>
            <div class="alert alert-error">
                <ul>
                    <?php foreach ($errors as $error): ?>
                        <li><?php echo htmlspecialchars($error); ?></li>
                    <?php endforeach; ?>
                </ul>
            </div>
        <?php endif; ?>

        <form action="" method="POST" novalidate>

            <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars($csrfToken); ?>">

            <div class="form-group">
                <label for="email">Email Address</label>
                <input
                    type="email"
                    id="email"
                    name="email"
                    placeholder="e.g. nardos@email.com"
                    maxlength="150"
                    autocomplete="email"
                    value="<?php echo htmlspecialchars($_POST['email'] ?? ''); ?>"
                >
            </div>

            <div class="form-group">
                <label for="password">Password</label>
                <div class="password-wrapper">
                    <input
                        type="password"
                        id="password"
                        name="password"
                        placeholder="Your password"
                        maxlength="255"
                        autocomplete="current-password"
                    >
                    <!-- Toggle password visibility -->
                    <button type="button" class="toggle-password" aria-label="Toggle password visibility" data-target="password">
                        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                            <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/>
                            <circle cx="12" cy="12" r="3"/>
                        </svg>
                    </button>
                </div>
            </div>

            <button type="submit" class="btn">Log In</button>

        </form>

        <div class="card-footer">
            <p>Don't have an account? <a href="../register/">Register</a></p>
        </div>

    </div>

<?php require_once '../includes/footer.php'; ?>

<script>
    // Toggle password visibility when the eye button is clicked
    document.querySelectorAll('.toggle-password').forEach(function(btn) {
        btn.addEventListener('click', function() {
            var input = document.getElementById(this.dataset.target);
            var isHidden = input.type === 'password';

            input.type = isHidden ? 'text' : 'password';

            // Swap between eye and eye-off icon
            this.innerHTML = isHidden
                ? '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/><path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/><line x1="1" y1="1" x2="23" y2="23"/></svg>'
                : '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>';

            this.setAttribute('aria-label', isHidden ? 'Hide password' : 'Show password');
        });
    });
</script>
