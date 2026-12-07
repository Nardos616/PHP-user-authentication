<?php
// LOGIN PAGE — authentication logic

session_start();

if (isset($_SESSION['user_id'])) {
    header('Location: ../dashboard/');
    exit;
}

require_once '../config/database.php';

$loginErrors = [];

// CSRF token
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}
$csrfToken = $_SESSION['csrf_token'];

// Handle login form submission
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['login_submit'])) {

    if (!hash_equals($csrfToken, $_POST['csrf_token'] ?? '')) {
        $loginErrors[] = 'Invalid request. Please try again.';
    } else {

        $email    = trim($_POST['email']    ?? '');
        $password = $_POST['password']      ?? '';

        if ($email === '')    $loginErrors[] = 'Email address is required.';
        if ($password === '') $loginErrors[] = 'Password is required.';

        if (empty($loginErrors)) {
            $pdo  = connectDB();
            $stmt = $pdo->prepare('SELECT id, full_name, email, password FROM users WHERE email = ? LIMIT 1');
            $stmt->execute([$email]);
            $user = $stmt->fetch();

            if (!$user || !password_verify($password, $user['password'])) {
                $loginErrors[] = 'Incorrect email or password.';
            } else {
                session_regenerate_id(true);
                $_SESSION['user_id']   = $user['id'];
                $_SESSION['full_name'] = $user['full_name'];
                $_SESSION['email']     = $user['email'];
                $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
                header('Location: ../dashboard/');
                exit;
            }
        }
    }
}

// Handle register form submission (posted from the left panel)
$regErrors  = [];
$regSuccess = '';
$regOld     = [];

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['register_submit'])) {

    if (!hash_equals($csrfToken, $_POST['csrf_token'] ?? '')) {
        $regErrors[] = 'Invalid request. Please try again.';
    } else {

        $fullName        = trim($_POST['full_name']        ?? '');
        $regEmail        = trim($_POST['reg_email']        ?? '');
        $regPassword     = $_POST['reg_password']          ?? '';
        $confirmPassword = $_POST['confirm_password']      ?? '';

        $regOld['full_name'] = $fullName;
        $regOld['reg_email'] = $regEmail;

        if ($fullName === '')               $regErrors[] = 'Full name is required.';
        elseif (strlen($fullName) > 100)   $regErrors[] = 'Full name must be 100 characters or fewer.';

        if ($regEmail === '')              $regErrors[] = 'Email address is required.';
        elseif (!filter_var($regEmail, FILTER_VALIDATE_EMAIL)) $regErrors[] = 'Please enter a valid email address.';
        elseif (strlen($regEmail) > 150)   $regErrors[] = 'Email must be 150 characters or fewer.';

        if ($regPassword === '')                            $regErrors[] = 'Password is required.';
        elseif (strlen($regPassword) < 8)                  $regErrors[] = 'Password must be at least 8 characters.';
        elseif (!preg_match('/[A-Z]/', $regPassword))      $regErrors[] = 'Password must contain at least one uppercase letter.';
        elseif (!preg_match('/[0-9]/', $regPassword))      $regErrors[] = 'Password must contain at least one number.';

        if ($confirmPassword === '')                        $regErrors[] = 'Please confirm your password.';
        elseif ($regPassword !== $confirmPassword)          $regErrors[] = 'Passwords do not match.';

        if (empty($regErrors)) {
            $pdo  = connectDB();
            $stmt = $pdo->prepare('SELECT id FROM users WHERE email = ? LIMIT 1');
            $stmt->execute([$regEmail]);

            if ($stmt->fetch()) {
                $regErrors[] = 'That email address is already registered. Try logging in.';
            } else {
                $hash = password_hash($regPassword, PASSWORD_DEFAULT);
                $stmt = $pdo->prepare('INSERT INTO users (full_name, email, password) VALUES (?, ?, ?)');
                $stmt->execute([$fullName, $regEmail, $hash]);

                $regOld = [];
                $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
                $csrfToken = $_SESSION['csrf_token'];
                $regSuccess = 'Account created! You can now log in on the right.';
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AuthSystem — Login</title>
    <link rel="stylesheet" href="../assets/css/style.css">
</head>
<body>

<main class="auth-screen">

    <!-- ═══════════════ LEFT — SIGN UP ═══════════════ -->
    <section class="auth-panel auth-panel--register" id="panelRegister">
        <!-- Spotlight overlay — gradient position updated by JS -->
        <div class="spotlight" id="spotRegister"></div>

        <div class="panel-content">

            <div class="panel-header">
                <div class="panel-logo">
                    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">
                        <path d="M12 12c2.7 0 4.8-2.1 4.8-4.8S14.7 2.4 12 2.4 7.2 4.5 7.2 7.2 9.3 12 12 12zm0 2.4c-3.2 0-9.6 1.6-9.6 4.8v2.4h19.2v-2.4c0-3.2-6.4-4.8-9.6-4.8z"/>
                    </svg>
                </div>
                <h1>Create Account</h1>
                <p>Join us — it only takes a minute</p>
            </div>

            <?php if (!empty($regErrors)): ?>
                <div class="alert alert-error">
                    <ul>
                        <?php foreach ($regErrors as $e): ?>
                            <li><?php echo htmlspecialchars($e); ?></li>
                        <?php endforeach; ?>
                    </ul>
                </div>
            <?php endif; ?>

            <?php if ($regSuccess): ?>
                <div class="alert alert-success">
                    <?php echo $regSuccess; ?>
                </div>
            <?php endif; ?>

            <form action="" method="POST" novalidate>
                <input type="hidden" name="csrf_token"      value="<?php echo htmlspecialchars($csrfToken); ?>">
                <input type="hidden" name="register_submit" value="1">

                <div class="form-group">
                    <label for="full_name">Full Name</label>
                    <input type="text" id="full_name" name="full_name"
                        placeholder="e.g. Nardos Tadesse" maxlength="100" autocomplete="name"
                        value="<?php echo htmlspecialchars($regOld['full_name'] ?? ''); ?>">
                </div>

                <div class="form-group">
                    <label for="reg_email">Email Address</label>
                    <input type="email" id="reg_email" name="reg_email"
                        placeholder="e.g. nardos@email.com" maxlength="150" autocomplete="email"
                        value="<?php echo htmlspecialchars($regOld['reg_email'] ?? ''); ?>">
                </div>

                <div class="form-group">
                    <label for="reg_password">Password</label>
                    <div class="password-wrapper">
                        <input type="password" id="reg_password" name="reg_password"
                            placeholder="Min. 8 chars, one uppercase, one number"
                            maxlength="255" autocomplete="new-password">
                        <button type="button" class="toggle-password" data-target="reg_password" aria-label="Toggle password visibility">
                            <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/>
                            </svg>
                        </button>
                    </div>
                </div>

                <div class="form-group">
                    <label for="confirm_password">Confirm Password</label>
                    <div class="password-wrapper">
                        <input type="password" id="confirm_password" name="confirm_password"
                            placeholder="Repeat your password"
                            maxlength="255" autocomplete="new-password">
                        <button type="button" class="toggle-password" data-target="confirm_password" aria-label="Toggle password visibility">
                            <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/>
                            </svg>
                        </button>
                    </div>
                </div>

                <button type="submit" class="btn btn-primary">Create Account</button>
            </form>

            <div class="panel-footer">
                <p>Already have an account? <a href="#panelLogin" class="scroll-to">Log in →</a></p>
            </div>

        </div>
    </section>

    <!-- ═══════════════ RIGHT — LOG IN ═══════════════ -->
    <section class="auth-panel auth-panel--login" id="panelLogin">
        <!-- Spotlight overlay -->
        <div class="spotlight" id="spotLogin"></div>

        <div class="panel-content">

            <div class="panel-header">
                <div class="panel-logo">
                    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">
                        <path d="M12 12c2.7 0 4.8-2.1 4.8-4.8S14.7 2.4 12 2.4 7.2 4.5 7.2 7.2 9.3 12 12 12zm0 2.4c-3.2 0-9.6 1.6-9.6 4.8v2.4h19.2v-2.4c0-3.2-6.4-4.8-9.6-4.8z"/>
                    </svg>
                </div>
                <h1>Welcome Back</h1>
                <p>Log in to your account</p>
            </div>

            <?php if (!empty($loginErrors)): ?>
                <div class="alert alert-error">
                    <ul>
                        <?php foreach ($loginErrors as $e): ?>
                            <li><?php echo htmlspecialchars($e); ?></li>
                        <?php endforeach; ?>
                    </ul>
                </div>
            <?php endif; ?>

            <form action="" method="POST" novalidate>
                <input type="hidden" name="csrf_token"   value="<?php echo htmlspecialchars($csrfToken); ?>">
                <input type="hidden" name="login_submit" value="1">

                <div class="form-group">
                    <label for="email">Email Address</label>
                    <input type="email" id="email" name="email"
                        placeholder="e.g. nardos@email.com"
                        maxlength="150" autocomplete="email"
                        value="<?php echo htmlspecialchars($_POST['email'] ?? ''); ?>">
                </div>

                <div class="form-group">
                    <label for="password">Password</label>
                    <div class="password-wrapper">
                        <input type="password" id="password" name="password"
                            placeholder="Your password"
                            maxlength="255" autocomplete="current-password">
                        <button type="button" class="toggle-password" data-target="password" aria-label="Toggle password visibility">
                            <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/>
                            </svg>
                        </button>
                    </div>
                </div>

                <button type="submit" class="btn btn-primary">Log In</button>
            </form>

            <div class="panel-footer">
                <p>Don't have an account? <a href="#panelRegister" class="scroll-to">Sign up ←</a></p>
            </div>

        </div>
    </section>

</main>

<footer class="site-footer">
    <p>&copy; <?php echo date('Y'); ?> AuthSystem. Built with PHP &amp; MySQL.</p>
</footer>

<script>
    // ── Spotlight effect ──────────────────────────────────────────
    var panels = [
        {
            panel:    document.getElementById('panelRegister'),
            spot:     document.getElementById('spotRegister'),
            // teal glow for the register panel
            color:    'rgba(20, 184, 166, VAL)',
            colorFar: 'rgba(20, 184, 166, 0.04)',
        },
        {
            panel:    document.getElementById('panelLogin'),
            spot:     document.getElementById('spotLogin'),
            // indigo glow for the login panel
            color:    'rgba(99, 102, 241, VAL)',
            colorFar: 'rgba(99, 102, 241, 0.04)',
        }
    ];

    panels.forEach(function(item, idx) {
        var other = panels[1 - idx];

        item.panel.addEventListener('mousemove', function(e) {
            var rect = item.panel.getBoundingClientRect();
            var x    = e.clientX - rect.left;
            var y    = e.clientY - rect.top;
            var pct  = (x / rect.width * 100).toFixed(1) + '% ' + (y / rect.height * 100).toFixed(1) + '%';

            // Radial spotlight centered on the cursor
            item.spot.style.background =
                'radial-gradient(600px circle at ' + pct + ', ' +
                item.color.replace('VAL', '0.22') + ', ' +
                item.color.replace('VAL', '0.1') + ' 40%, ' +
                'transparent 70%)';
        });

        item.panel.addEventListener('mouseenter', function() {
            item.panel.classList.add('is-active');
            item.panel.classList.remove('is-dimmed');
            other.panel.classList.add('is-dimmed');
            other.panel.classList.remove('is-active');
        });

        item.panel.addEventListener('mouseleave', function() {
            item.panel.classList.remove('is-active');
            other.panel.classList.remove('is-dimmed');
        });
    });

    // ── Password visibility toggle ────────────────────────────────
    var eyeOpen  = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>';
    var eyeOff   = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/><path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/><line x1="1" y1="1" x2="23" y2="23"/></svg>';

    document.querySelectorAll('.toggle-password').forEach(function(btn) {
        btn.addEventListener('click', function() {
            var input   = document.getElementById(this.dataset.target);
            var hidden  = input.type === 'password';
            input.type  = hidden ? 'text' : 'password';
            this.innerHTML = hidden ? eyeOff : eyeOpen;
            this.setAttribute('aria-label', hidden ? 'Hide password' : 'Show password');
        });
    });

    // ── Smooth scroll for mobile "Log in →" / "Sign up ←" links ──
    document.querySelectorAll('.scroll-to').forEach(function(link) {
        link.addEventListener('click', function(e) {
            var target = document.querySelector(this.getAttribute('href'));
            if (target) {
                e.preventDefault();
                target.scrollIntoView({ behavior: 'smooth', block: 'start' });
            }
        });
    });
</script>

</body>
</html>
