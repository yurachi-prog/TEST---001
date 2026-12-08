<?php
session_start();

if (!isset($_SESSION['user'])) {
    header('Location: login.php');
    exit;
}

$user = $_SESSION['user'];
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dashboard | Noir</title>
    <link rel="stylesheet" href="assets/css/style.css">
</head>
<body>
    <main class="dashboard">
        <nav class="dashboard-nav">
            <a class="brand dark-brand" href="dashboard.php"><span>T</span> Test - 001</a>
            <a class="logout-link" href="logout.php">Sign out</a>
        </nav>
        <section class="dashboard-card">
            <p class="eyebrow">MEMBER DASHBOARD</p>
            <h1>Hello, <?= htmlspecialchars($user['name'], ENT_QUOTES, 'UTF-8') ?>.</h1>
            <p>You are signed in as <strong><?= htmlspecialchars($user['email'], ENT_QUOTES, 'UTF-8') ?></strong>.</p>
        </section>
    </main>
</body>
</html>
