<?php
require_once __DIR__ . '/auth.php';
ensureSession();

if (isset($_SESSION['user'])) {
    header('Location: dashboard.php');
    exit;
}

$errors = $_SESSION['errors'] ?? [];
unset($_SESSION['errors'], $_SESSION['success']);

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!verifyCsrfToken()) {
        $errors['general'] = 'Invalid security token. Please try again.';
    } else {
        $name = clean($_POST['name'] ?? '');
        $email = clean($_POST['email'] ?? '');
        $password = $_POST['password'] ?? '';
        $confirmPassword = $_POST['confirm_password'] ?? '';
        $_SESSION['old'] = ['name' => $name, 'email' => $email];

        if ($name === '') {
            $errors['name'] = 'Full name is required.';
        } elseif (strlen($name) < 2) {
            $errors['name'] = 'Full name must be at least 2 characters.';
        }

        if ($email === '') {
            $errors['email'] = 'Email address is required.';
        } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            $errors['email'] = 'Enter a valid email address.';
        } elseif (findUserByEmail($email)) {
            $errors['email'] = 'An account already exists with this email.';
        }

        if ($password === '') {
            $errors['password'] = 'Password is required.';
        } elseif (strlen($password) < 8) {
            $errors['password'] = 'Password must be at least 8 characters.';
        } elseif (!preg_match('/[A-Z]/', $password) || !preg_match('/[a-z]/', $password) || !preg_match('/[0-9]/', $password)) {
            $errors['password'] = 'Use uppercase, lowercase, and at least one number.';
        }

        if ($confirmPassword === '') {
            $errors['confirm_password'] = 'Please confirm your password.';
        } elseif ($password !== $confirmPassword) {
            $errors['confirm_password'] = 'Passwords do not match.';
        }

        if (!$errors) {
            $users = readUsers();
            $users[] = [
                'id' => bin2hex(random_bytes(8)),
                'name' => $name,
                'email' => strtolower($email),
                'password' => password_hash($password, PASSWORD_DEFAULT),
                'created_at' => date('c')
            ];

            if (!saveUsers($users)) {
                $errors['general'] = 'Unable to create account. Please try again.';
            } else {
                unset($_SESSION['old']);
                $_SESSION['success'] = 'Account created successfully. Please sign in.';
                header('Location: login.php');
                exit;
            }
        }

        $_SESSION['errors'] = $errors;
        header('Location: register.php');
        exit;
    }
}

$token = csrfToken();
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Create account | Noir</title>
    <link rel="stylesheet" href="assets/css/style.css">
</head>
<body>
    <main class="auth-page">
        <section class="brand-panel" aria-label="Join Noir">
            <a class="brand" href="login.php" aria-label="Noir home"><span>T</span> Test - 001</a>
            <div class="brand-copy">
                <p class="eyebrow">NEW MEMBER</p>
                <h1>Join the<br>edition.</h1>
                <p>Create your account in moments.</p>
            </div>
        </section>

        <section class="form-panel">
            <div class="mobile-brand"><span>T</span> Test - 001</div>
            <div class="form-wrap register-wrap">
                <header class="form-header">
                    <p class="eyebrow">ACCOUNT</p>
                    <h2>Create account</h2>
                </header>

                <?php if (!empty($errors['general'])): ?>
                    <div class="alert alert-error" role="alert"><?= htmlspecialchars($errors['general'], ENT_QUOTES, 'UTF-8') ?></div>
                <?php endif; ?>

                <form method="POST" action="register.php" novalidate>
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($token, ENT_QUOTES, 'UTF-8') ?>">

                    <div class="field">
                        <label for="name">Full name</label>
                        <input id="name" name="name" type="text" autocomplete="name" placeholder="Your full name" value="<?= old('name') ?>" required>
                        <?php if (!empty($errors['name'])): ?><small class="field-error"><?= htmlspecialchars($errors['name'], ENT_QUOTES, 'UTF-8') ?></small><?php endif; ?>
                    </div>

                    <div class="field">
                        <label for="email">Email address</label>
                        <input id="email" name="email" type="email" autocomplete="email" placeholder="name@example.com" value="<?= old('email') ?>" required>
                        <?php if (!empty($errors['email'])): ?><small class="field-error"><?= htmlspecialchars($errors['email'], ENT_QUOTES, 'UTF-8') ?></small><?php endif; ?>
                    </div>

                    <div class="field">
                        <label for="password">Password</label>
                        <div class="password-wrap">
                            <input id="password" name="password" type="password" autocomplete="new-password" placeholder="At least 8 characters" required>
                            <button class="password-toggle" type="button" aria-label="Show password" data-toggle-password="password"><span>SHOW</span></button>
                        </div>
                        <?php if (!empty($errors['password'])): ?><small class="field-error"><?= htmlspecialchars($errors['password'], ENT_QUOTES, 'UTF-8') ?></small><?php endif; ?>
                    </div>

                    <div class="field">
                        <label for="confirm_password">Confirm password</label>
                        <div class="password-wrap">
                            <input id="confirm_password" name="confirm_password" type="password" autocomplete="new-password" placeholder="Repeat your password" required>
                            <button class="password-toggle" type="button" aria-label="Show password" data-toggle-password="confirm_password"><span>SHOW</span></button>
                        </div>
                        <?php if (!empty($errors['confirm_password'])): ?><small class="field-error"><?= htmlspecialchars($errors['confirm_password'], ENT_QUOTES, 'UTF-8') ?></small><?php endif; ?>
                    </div>

                    <button class="primary-button" type="submit">Create account <span aria-hidden="true">→</span></button>
                </form>

                <p class="form-switch">Already have an account? <a href="login.php">Sign in</a></p>
            </div>
        </section>
    </main>
    <script src="assets/js/main.js"></script>
</body>
</html>
