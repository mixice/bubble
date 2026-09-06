<?php
// Entry point: serve assets/UI and forward POST to the zero-knowledge relay.
Phar::mapPhar('bubble.phar');

// Private instance — keep crawlers out.
header('X-Robots-Tag: noindex, nofollow');

$root = 'phar://bubble.phar';
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$uri = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);
$rel = ltrim($uri, '/');

$STATIC = [
    'css'  => 'text/css; charset=utf-8',
    'js'   => 'application/javascript; charset=utf-8',
    'mjs'  => 'application/javascript; charset=utf-8',
    'svg'  => 'image/svg+xml',
    'jpg'  => 'image/jpeg',
    'jpeg' => 'image/jpeg',
    'png'  => 'image/png',
    'gif'  => 'image/gif',
    'webp' => 'image/webp',
    'ico'  => 'image/x-icon',
    'mp3'  => 'audio/mpeg',
    'wav'  => 'audio/wav',
    'woff' => 'font/woff',
    'woff2'=> 'font/woff2',
    'ttf'  => 'font/ttf',
    'json' => 'application/json',
];

// chat.js always POSTs to location.pathname.
if ($method === 'POST') {
    require $root . '/app.php';
    exit;
}

// robots.txt so crawlers are told to stay out.
if ($rel === 'robots.txt') {
    header('Content-Type: text/plain; charset=utf-8');
    echo "User-agent: *\nDisallow: /\n";
    exit;
}

// Block path traversal inside the archive.
if (strpos($rel, '..') !== false || strpos($rel, '\\') !== false) {
    http_response_code(400);
    echo 'Bad request';
    exit;
}

$self = basename($rel);
$ext = strtolower(pathinfo($rel, PATHINFO_EXTENSION));
$file = $root . '/' . $rel;

if ($rel !== '' && $self !== 'bubble.phar' && isset($STATIC[$ext]) && is_file($file)) {
    header('Content-Type: ' . $STATIC[$ext]);
    header('Cache-Control: public, max-age=3600');
    header('X-Content-Type-Options: nosniff');
    readfile($file);
    exit;
}

// Fallback: serve the chat UI shell for any GET.
if (is_file($root . '/index.html')) {
    header('Content-Type: text/html; charset=utf-8');
    header('Cache-Control: no-store');
    readfile($root . '/index.html');
    exit;
}

http_response_code(404);
echo 'Bubble: index.html not found in archive';
__HALT_COMPILER();
