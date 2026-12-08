<?php
require_once __DIR__ . '/auth.php';
ensureSession();

if (isset($_SESSION['user'])) {
    header('Location: dashboard.php');
    exit;
}

$errors = $_SESSION['errors'] ?? [];
$success = $_SESSION['success'] ?? '';
unset($_SESSION['errors'], $_SESSION['success']);

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!verifyCsrfToken()) {
        $errors['general'] = 'Invalid security token. Please try again.';
    } else {
        $email = clean($_POST['email'] ?? '');
        $password = $_POST['password'] ?? '';
        $_SESSION['old'] = ['email' => $email];

        if ($email === '') {
            $errors['email'] = 'Email address is required.';
        } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            $errors['email'] = 'Enter a valid email address.';
        }
        if ($password === '') {
            $errors['password'] = 'Password is required.';
        }

        if (!$errors) {
            $user = findUserByEmail($email);
            if (!$user || !password_verify($password, $user['password'])) {
                $errors['general'] = 'The email or password you entered is incorrect.';
            } else {
                session_regenerate_id(true);
                $_SESSION['user'] = [
                    'id' => $user['id'],
                    'name' => $user['name'],
                    'email' => $user['email']
                ];
                unset($_SESSION['old']);
                header('Location: dashboard.php');
                exit;
            }
        }
        $_SESSION['errors'] = $errors;
        header('Location: login.php');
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
    <title>Sign in | Noir</title>
    <link rel="stylesheet" href="assets/css/style.css">
</head>
<body>
    <main class="auth-page">
        <section class="brand-panel" aria-label="Welcome">
            <a class="brand" href="login.php" aria-label="Noir home"><span>T</span> Test - 001</a>
            <div class="brand-copy">
                <p class="eyebrow">Test Log In</p>
                <h1>Welcome<br>back.</h1>
                <p>Enter your details to continue.</p>
            </div>
        </section>

        <section class="form-panel">
            <div class="mobile-brand"><span>T</span> Test - 001</div>
            <div class="form-wrap">
                <header class="form-header">
                    <p class="eyebrow">ACCOUNT</p>
                    <h2>Sign in</h2>
                </header>

                <?php if (!empty($errors['general'])): ?>
                    <div class="alert alert-error" role="alert"><?= htmlspecialchars($errors['general'], ENT_QUOTES, 'UTF-8') ?></div>
                <?php endif; ?>
                <?php if ($success): ?>
                    <div class="alert alert-success" role="status"><?= htmlspecialchars($success, ENT_QUOTES, 'UTF-8') ?></div>
                <?php endif; ?>

                <form method="POST" action="login.php" novalidate>
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($token, ENT_QUOTES, 'UTF-8') ?>">

                    <div class="field">
                        <label for="email">Email address</label>
                        <input id="email" name="email" type="email" autocomplete="email" placeholder="name@example.com" value="<?= old('email') ?>" required>
                        <?php if (!empty($errors['email'])): ?><small class="field-error"><?= htmlspecialchars($errors['email'], ENT_QUOTES, 'UTF-8') ?></small><?php endif; ?>
                    </div>

                    <div class="field">
                        <div class="label-row"><label for="password">Password</label></div>
                        <div class="password-wrap">
                            <input id="password" name="password" type="password" autocomplete="current-password" placeholder="Enter your password" required>
                            <button class="password-toggle" type="button" aria-label="Show password" data-toggle-password="password"><span>SHOW</span></button>
                        </div>
                        <?php if (!empty($errors['password'])): ?><small class="field-error"><?= htmlspecialchars($errors['password'], ENT_QUOTES, 'UTF-8') ?></small><?php endif; ?>
                    </div>

                    <button class="primary-button" type="submit">Sign in <span aria-hidden="true">→</span></button>
                </form>

                <p class="form-switch">New to Noir? <a href="register.php">Create an account</a></p>
            </div>
        </section>
    </main>
    <script src="assets/js/main.js"></script>
</body>
</html>
