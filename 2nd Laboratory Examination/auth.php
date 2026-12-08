<?php

define('USERS_FILE', __DIR__ . '/data/users.json');

function ensureSession(): void
{
    if (session_status() === PHP_SESSION_NONE) {
        session_start();
    }
}

function csrfToken(): string
{
    ensureSession();
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

function verifyCsrfToken(): bool
{
    ensureSession();
    return isset($_POST['csrf_token'], $_SESSION['csrf_token'])
        && hash_equals($_SESSION['csrf_token'], $_POST['csrf_token']);
}

function readUsers(): array
{
    if (!file_exists(USERS_FILE)) {
        return [];
    }

    $json = file_get_contents(USERS_FILE);
    $users = json_decode($json, true);
    return is_array($users) ? $users : [];
}

function saveUsers(array $users): bool
{
    $directory = dirname(USERS_FILE);
    if (!is_dir($directory)) {
        mkdir($directory, 0775, true);
    }

    $json = json_encode($users, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
    return file_put_contents(USERS_FILE, $json . PHP_EOL, LOCK_EX) !== false;
}

function findUserByEmail(string $email): ?array
{
    foreach (readUsers() as $user) {
        if (hash_equals(strtolower($user['email']), strtolower($email))) {
            return $user;
        }
    }
    return null;
}

function clean(string $value): string
{
    return trim($value);
}

function old(string $key, string $default = ''): string
{
    return isset($_SESSION['old'][$key]) ? htmlspecialchars((string) $_SESSION['old'][$key], ENT_QUOTES, 'UTF-8') : $default;
}

function clearOldInput(): void
{
    ensureSession();
    unset($_SESSION['old'], $_SESSION['errors'], $_SESSION['success']);
}
