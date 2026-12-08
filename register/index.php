<?php
// REGISTER PAGE — registration logic

session_start();

if (isset($_SESSION['user_id'])) {
    header('Location: ../dashboard/');
    exit;
}

require_once '../config/database.php';

$regErrors  = [];
$regSuccess = '';
$regOld     = [];

// CSRF token
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}
$csrfToken = $_SESSION['csrf_token'];

// Handle register form submission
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

// Handle login form submission (posted from the right panel)
$loginErrors = [];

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
                $_SESSION['user_id']    = $user['id'];
                $_SESSION['full_name']  = $user['full_name'];
                $_SESSION['email']      = $user['email'];
                $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
                header('Location: ../dashboard/');
                exit;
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
    <title>AuthSystem &mdash; Register</title>
    <link rel="stylesheet" href="../assets/css/style.css">
</head>
<body>

<!-- Global cursor glow (fixed, above everything) -->
<div class="torch-cursor" id="globalCursor"></div>

<main class="auth-screen">

    <!-- ═══════════════ LEFT — SIGN UP ═══════════════ -->
    <section class="auth-panel auth-panel--register" id="panelRegister">
        <div class="panel-content">

            <!-- Header: always visible, sits above the mask -->
            <div class="panel-header">
                <div class="panel-logo">
                    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">
                        <path d="M12 12c2.7 0 4.8-2.1 4.8-4.8S14.7 2.4 12 2.4 7.2 4.5 7.2 7.2 9.3 12 12 12zm0 2.4c-3.2 0-9.6 1.6-9.6 4.8v2.4h19.2v-2.4c0-3.2-6.4-4.8-9.6-4.8z"/>
                    </svg>
                </div>
                <h1>Create Account</h1>
                <p>Join us &mdash; it only takes a minute</p>
            </div>

            <!-- Form area: dark overlay lives here only -->
            <div class="form-torch-wrap">
                <div class="torch-mask" id="maskRegister"></div>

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
                    <div class="alert alert-success"><?php echo $regSuccess; ?></div>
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
                    <p>Already have an account? <a href="#panelLogin" class="scroll-to">Log in &rarr;</a></p>
                </div>
            </div><!-- /.form-torch-wrap -->

        </div><!-- /.panel-content -->
    </section>

    <!-- ═══════════════ RIGHT — LOG IN ═══════════════ -->
    <section class="auth-panel auth-panel--login" id="panelLogin">
        <div class="panel-content">

            <!-- Header: always visible -->
            <div class="panel-header">
                <div class="panel-logo">
                    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">
                        <path d="M12 12c2.7 0 4.8-2.1 4.8-4.8S14.7 2.4 12 2.4 7.2 4.5 7.2 7.2 9.3 12 12 12zm0 2.4c-3.2 0-9.6 1.6-9.6 4.8v2.4h19.2v-2.4c0-3.2-6.4-4.8-9.6-4.8z"/>
                    </svg>
                </div>
                <h1>Welcome Back</h1>
                <p>Log in to your account</p>
            </div>

            <!-- Form area: dark overlay lives here only -->
            <div class="form-torch-wrap">
                <div class="torch-mask" id="maskLogin"></div>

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
                    <p>Don't have an account? <a href="#panelRegister" class="scroll-to">Sign up &larr;</a></p>
                </div>
            </div><!-- /.form-torch-wrap -->

        </div><!-- /.panel-content -->
    </section>

</main>

<footer class="site-footer">
    <p>&copy; <?php echo date('Y'); ?> AuthSystem. Built with PHP &amp; MySQL.</p>
</footer>

<script>
(function () {
    /*
     * FLASHLIGHT PRINCIPLE
     * --------------------
     * A flashlight held at distance D from a surface casts a cone.
     * The lit circle on the surface has radius proportional to D.
     * Inside the cone: fully bright. Edge: thin soft penumbra. Outside: dark.
     *
     * Implementation:
     *   - The mask covers the form area.
     *   - We compute the cursor's distance from the form surface.
     *   - rx (horizontal) = base_r + distance * spread_factor  → cone spread
     *   - ry (vertical)   = base_r                             → tight at source
     *   - When cursor IS on the form: rx = ry = large circle covering everything
     *   - Gradient: transparent 0% → transparent 88% → black 100%
     *     (huge flat lit zone, razor-thin dark edge — real flashlight look)
     */

    var BASE_R   = 900;   /* radius when cursor is on the form — covers all */
    var SPREAD   = 2.8;   /* extra horizontal px per px of distance from form */
    var SPEED    = 22;
    var cursor   = document.getElementById('globalCursor');

    var torches = [
        {
            panel:     document.getElementById('panelRegister'),
            mask:      document.getElementById('maskRegister'),
            r: 0, targetR: 0,
            x: 0, y: 0,
            rx: BASE_R,            /* current horizontal radius */
            targetRX: BASE_R,
            animFrame: null,
            pinned: false
        },
        {
            panel:     document.getElementById('panelLogin'),
            mask:      document.getElementById('maskLogin'),
            r: 0, targetR: 0,
            x: 0, y: 0,
            rx: BASE_R,
            targetRX: BASE_R,
            animFrame: null,
            pinned: false
        }
    ];

    function updateMask(t) {
        if (t.r <= 0) {
            t.mask.style.background = '#000';
            return;
        }
        var ry = Math.round(t.r);
        var rx = Math.round(t.rx);
        /*
         * Large flat transparent zone (88%), then a 12% soft feather to black.
         * This gives the full-brightness cone interior with just a soft edge.
         */
        t.mask.style.background =
            'radial-gradient(ellipse ' + rx + 'px ' + ry + 'px at ' +
            Math.round(t.x) + 'px ' + Math.round(t.y) + 'px, ' +
            'transparent  0%, ' +
            'transparent 86%, ' +
            'rgba(0,0,0,0.6) 93%, ' +
            '#000 100%)';
    }

    function animate(t) {
        t.animFrame = null;
        /* animate both r (ry) and rx together */
        if (t.r < t.targetR)        t.r  = Math.min(t.r  + SPEED, t.targetR);
        else if (t.r > t.targetR)   t.r  = Math.max(t.r  - SPEED, t.targetR);
        if (t.rx < t.targetRX)      t.rx = Math.min(t.rx + SPEED * 2, t.targetRX);
        else if (t.rx > t.targetRX) t.rx = Math.max(t.rx - SPEED * 2, t.targetRX);
        updateMask(t);
        if (t.r !== t.targetR || t.rx !== t.targetRX) {
            t.animFrame = requestAnimationFrame(function () { animate(t); });
        }
    }

    function startAnimate(t) {
        if (!t.animFrame) {
            t.animFrame = requestAnimationFrame(function () { animate(t); });
        }
    }

    /*
     * From client coords, compute:
     *   x, y  — position relative to mask element
     *   dist  — how far the cursor is ABOVE or BELOW the form wrap (0 if on form)
     *   rx    — horizontal radius for cone spread
     */
    function computeBeam(t, clientX, clientY) {
        var mRect = t.mask.getBoundingClientRect();
        var wRect = t.mask.parentElement.getBoundingClientRect();

        var x = clientX - mRect.left;
        var y = clientY - mRect.top;

        var distAbove = wRect.top    - clientY;  /* >0 if cursor above form */
        var distBelow = clientY      - wRect.bottom; /* >0 if below */
        var dist      = Math.max(distAbove, distBelow, 0);

        /* rx grows with distance — the further the torch, the wider the cone */
        var rx = BASE_R + dist * SPREAD;

        return { x: x, y: y, rx: rx };
    }

    function pinToInput(t, inp) {
        var mRect = t.mask.getBoundingClientRect();
        var iRect = inp.getBoundingClientRect();
        t.x  = (iRect.left + iRect.right)  / 2 - mRect.left;
        t.y  = (iRect.top  + iRect.bottom) / 2 - mRect.top;
        t.targetRX = BASE_R;
        t.targetR  = BASE_R;
        startAnimate(t);
    }

    torches.forEach(function (t) {

        t.panel.addEventListener('mouseenter', function (e) {
            if (t.pinned) return;
            cursor.style.opacity = '1';
            var b = computeBeam(t, e.clientX, e.clientY);
            t.x = b.x;  t.y = b.y;
            t.targetRX = b.rx;
            t.targetR  = BASE_R;
            startAnimate(t);
        });

        t.panel.addEventListener('mousemove', function (e) {
            cursor.style.left = e.clientX + 'px';
            cursor.style.top  = e.clientY + 'px';
            if (t.pinned) return;
            var b = computeBeam(t, e.clientX, e.clientY);
            t.x = b.x;  t.y = b.y;
            t.rx = b.rx;         /* update rx directly — no easing on position */
            t.targetRX = b.rx;
            updateMask(t);
        });

        t.panel.addEventListener('mouseleave', function () {
            cursor.style.opacity = '0';
            if (t.pinned) return;
            t.targetR  = 0;
            t.targetRX = 0;
            startAnimate(t);
        });

        /* Focus lock — survives autocomplete dropdown */
        var inputs    = t.panel.querySelectorAll('input');
        var blurTimer = null;

        inputs.forEach(function (inp) {
            inp.addEventListener('focus', function () {
                clearTimeout(blurTimer);
                t.pinned = true;
                cursor.style.opacity = '1';
                pinToInput(t, inp);
            });

            inp.addEventListener('blur', function () {
                blurTimer = setTimeout(function () {
                    t.pinned = false;
                    if (!t.panel.querySelector(':focus')) {
                        t.targetR  = 0;
                        t.targetRX = 0;
                        startAnimate(t);
                    }
                }, 320);
            });
        });
    });

    /* Auto-light on page load when PHP returned errors/success */
    torches.forEach(function (t) {
        var wrap = t.mask.parentElement;
        if (wrap && wrap.querySelector('.alert-error, .alert-success')) {
            var mRect  = t.mask.getBoundingClientRect();
            t.x  = mRect.width  / 2;
            t.y  = mRect.height / 2;
            t.r  = BASE_R;  t.targetR  = BASE_R;
            t.rx = BASE_R;  t.targetRX = BASE_R;
            updateMask(t);
        }
    });

    /* Password toggle */
    var eyeOpen = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>';
    var eyeOff  = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/><path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/><line x1="1" y1="1" x2="23" y2="23"/></svg>';

    document.querySelectorAll('.toggle-password').forEach(function (btn) {
        btn.addEventListener('click', function () {
            var input  = document.getElementById(this.dataset.target);
            var hidden = input.type === 'password';
            input.type = hidden ? 'text' : 'password';
            this.innerHTML = hidden ? eyeOff : eyeOpen;
            this.setAttribute('aria-label', hidden ? 'Hide password' : 'Show password');
        });
    });

    /* Smooth scroll */
    document.querySelectorAll('.scroll-to').forEach(function (link) {
        link.addEventListener('click', function (e) {
            var target = document.querySelector(this.getAttribute('href'));
            if (target) {
                e.preventDefault();
                target.scrollIntoView({ behavior: 'smooth', block: 'start' });
            }
        });
    });

})();
</script>

</body>
</html>
