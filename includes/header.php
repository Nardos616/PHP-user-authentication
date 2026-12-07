<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?php echo isset($pageTitle) ? htmlspecialchars($pageTitle) . ' — AuthSystem' : 'AuthSystem'; ?></title>
    <link rel="stylesheet" href="<?php echo $cssPath ?? '../assets/css/style.css'; ?>">
</head>
<body>
<div class="page-wrapper">
