<?php
// ============================================================
// REGISTRATION PAGE
// Stages 5 & 6: form display + backend validation + DB insert
// ============================================================

session_start();

// If the user is already logged in, send them to the dashboard
if (isset($_SESSION['user_id'])) {
    header('Location: ../dashboard/');
    exit;
}

require_once '../config/database.php';

$errors     = [];   // collects every validation problem
$success    = '';   // success message shown after registration
$old        = [];   // re-fills the form fields after a failed submit

// ------------------------------------------------------------------
// CSRF token: generated once per session, embedded in the form as a
// hidden field, and checked on every POST. This stops other websites
// from secretly submitting the form on behalf of your users.
// ------------------------------------------------------------------
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}
$csrfToken = $_SESSION['csrf_token'];

// ------------------------------------------------------------------
// Handle form submission
// ------------------------------------------------------------------
if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    // 1. CSRF check — must be the very first thing we do
    if (!hash_equals($csrfToken, $_POST['csrf_token'] ?? '')) {
        $errors[] = 'Invalid request. Please try again.';
    } else {

        // 2. Collect and sanitize raw input
        //    trim()          removes accidental leading/trailing spaces
        //    htmlspecialchars() is used only at OUTPUT time (in the HTML),
        //    not here — sanitizing on input can corrupt data.
        $fullName        = trim($_POST['full_name']        ?? '');
        $email           = trim($_POST['email']            ?? '');
        $password        = $_POST['password']              ?? '';
        $confirmPassword = $_POST['confirm_password']      ?? '';

        // Keep old values so the form re-fills on error
        $old['full_name'] = $fullName;
        $old['email']     = $email;

        // 3. Validate full name
        if ($fullName === '') {
            $errors[] = 'Full name is required.';
        } elseif (strlen($fullName) > 100) {
            $errors[] = 'Full name must be 100 characters or fewer.';
        }

        // 4. Validate email
        if ($email === '') {
            $errors[] = 'Email address is required.';
        } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            // filter_var with FILTER_VALIDATE_EMAIL is PHP's built-in
            // email format checker — it checks for the @ sign, a domain, etc.
            $errors[] = 'Please enter a valid email address.';
        } elseif (strlen($email) > 150) {
            $errors[] = 'Email must be 150 characters or fewer.';
        }

        // 5. Validate password strength
        if ($password === '') {
            $errors[] = 'Password is required.';
        } elseif (strlen($password) < 8) {
            $errors[] = 'Password must be at least 8 characters.';
        } elseif (!preg_match('/[A-Z]/', $password)) {
            $errors[] = 'Password must contain at least one uppercase letter.';
        } elseif (!preg_match('/[0-9]/', $password)) {
            $errors[] = 'Password must contain at least one number.';
        }

        // 6. Confirm passwords match
        if ($confirmPassword === '') {
            $errors[] = 'Please confirm your password.';
        } elseif ($password !== $confirmPassword) {
            $errors[] = 'Passwords do not match.';
        }

        // 7. Only hit the database if all the above passed
        if (empty($errors)) {
            $pdo = connectDB();

            // Check whether this email is already registered.
            // We use a prepared statement: the ? is a placeholder that PDO
            // fills in safely, so user input never touches the SQL string.
            $stmt = $pdo->prepare('SELECT id FROM users WHERE email = ? LIMIT 1');
            $stmt->execute([$email]);

            if ($stmt->fetch()) {
                $errors[] = 'That email address is already registered. Try logging in.';
            } else {

                // 8. Hash the password.
                //    password_hash() uses bcrypt by default. It is a one-way
                //    operation — you can never reverse it back to the plain text.
                //    This means even if someone steals your database, they cannot
                //    read your users' passwords.
                $hashedPassword = password_hash($password, PASSWORD_DEFAULT);

                // 9. Insert the new user
                $stmt = $pdo->prepare(
                    'INSERT INTO users (full_name, email, password) VALUES (?, ?, ?)'
                );
                $stmt->execute([$fullName, $email, $hashedPassword]);

                // Clear the old input so the form is empty after success
                $old = [];

                // Regenerate the CSRF token so it cannot be reused
                $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
                $csrfToken = $_SESSION['csrf_token'];

                $success = 'Account created successfully! You can now <a href="../login/">log in</a>.';
            }
        }
    }
}

// ------------------------------------------------------------------
// Render the page
// ------------------------------------------------------------------
$pageTitle = 'Create Account';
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
            <h1>Create an Account</h1>
            <p>Fill in the details below to get started</p>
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

        <?php if ($success): ?>
            <div class="alert alert-success">
                <?php echo $success; // Link inside is safe — we wrote it, not the user ?>
            </div>
        <?php endif; ?>

        <form action="" method="POST" novalidate>

            <!-- CSRF hidden field — invisible to the user, checked by PHP -->
            <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars($csrfToken); ?>">

            <div class="form-group">
                <label for="full_name">Full Name</label>
                <input
                    type="text"
                    id="full_name"
                    name="full_name"
                    placeholder="e.g. Nardos Tadesse"
                    maxlength="100"
                    autocomplete="name"
                    value="<?php echo htmlspecialchars($old['full_name'] ?? ''); ?>"
                >
            </div>

            <div class="form-group">
                <label for="email">Email Address</label>
                <input
                    type="email"
                    id="email"
                    name="email"
                    placeholder="e.g. nardos@email.com"
                    maxlength="150"
                    autocomplete="email"
                    value="<?php echo htmlspecialchars($old['email'] ?? ''); ?>"
                >
            </div>

            <div class="form-group">
                <label for="password">Password</label>
                <div class="password-wrapper">
                    <input
                        type="password"
                        id="password"
                        name="password"
                        placeholder="Min. 8 chars, one uppercase, one number"
                        maxlength="255"
                        autocomplete="new-password"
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

            <div class="form-group">
                <label for="confirm_password">Confirm Password</label>
                <div class="password-wrapper">
                    <input
                        type="password"
                        id="confirm_password"
                        name="confirm_password"
                        placeholder="Repeat your password"
                        maxlength="255"
                        autocomplete="new-password"
                    >
                    <!-- Toggle confirm password visibility -->
                    <button type="button" class="toggle-password" aria-label="Toggle password visibility" data-target="confirm_password">
                        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                            <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/>
                            <circle cx="12" cy="12" r="3"/>
                        </svg>
                    </button>
                </div>
            </div>

            <button type="submit" class="btn">Create Account</button>

        </form>

        <div class="card-footer">
            <p>Already have an account? <a href="../login/">Log in</a></p>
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
