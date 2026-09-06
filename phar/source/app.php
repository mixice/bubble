<?php
declare(strict_types=1);

// Legacy rooms inlined base64 chunks and could exceed 128M; give headroom.
@ini_set('memory_limit', '1024M');

// Zero-dependency relay. Rules:
//  - no ext/composer/db; rooms are JSON files under DATA_DIR
//  - payloads are opaque base64; this file never decrypts them
//  - password never reaches the server (only the room name is a key)
//  - a room dies when no peer heartbeats within PEER_TIMEOUT
//  - nothing is logged

// Resolve a writable base dir for rooms (phar-exec vs bundled vs fallback).
$__bubbleBase = null;
$__sf = $_SERVER['SCRIPT_FILENAME'] ?? '';
if (strtolower(substr($__sf, -5)) === '.phar') {
    $__real = realpath($__sf);
    if ($__real) {
        $__bubbleBase = dirname($__real);
    }
}
if ($__bubbleBase === null && class_exists('Phar', false) && \Phar::running()) {
    $__bubbleBase = dirname(\Phar::running(false));
}
if ($__bubbleBase === null) {
    $__bubbleBase = __DIR__;
}
define('DATA_DIR',      $__bubbleBase . '/rooms');
define('PEER_TIMEOUT',  180);       // seconds without a heartbeat before a peer is considered gone
define('BURNED_TTL',    30);        // burn tombstones auto-delete ~30s after write so rooms can be reused quickly
define('PEER_TOUCH_INTERVAL', 20);  // do not rewrite the room file for every poll
// Per-room ring buffer of message refs; attachments live outside the room file.
define('MAX_MSGS',      500);
define('MAX_PAYLOAD',   262144);    // 256 KB per JSON message (base64 ciphertext)
define('MAX_CHUNK',     1048576);   // 1 MB per raw attachment chunk
define('MIN_CHUNK',     4096);      // prevent tiny-chunk metadata / request amplification
define('MAX_PARTS',     16384);
define('SWEEP_INTERVAL', 30);       // seconds between full expiry sweeps
define('POLL_PAGE',      40);       // max messages returned per poll
define('BLOB_TTL',       21600);    // 6h: idle attachment blobs are reclaimed
define('MAX_BLOB',       52428800); // 50 MB hard cap per attachment
define('MAX_ROOM_BLOB_BYTES', 1073741824); // 1 GiB of committed + in-flight blobs per room
define('MAX_ROOM_FILES', 100);      // committed + in-flight attachments per room
define('UPLOAD_TTL',      21600);   // abandoned uploads are reclaimed after 6h
// Compact oversized rooms so polls stay cheap (see compact_room()).
define('COMPACT_CAP',    4 * 1048576);   // soft cap; above this we prune legacy leftovers
define('HARD_CAP',       16 * 1048576);  // only shed legit (non-legacy) messages past this
define('LEGACY_PAYLOAD', 256 * 1024);     // current clients are bounded below this; larger
                                          // entries are leftovers from the old inline-blob era

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store, no-cache, must-revalidate');
header('Referrer-Policy: no-referrer');
header('X-Robots-Tag: noindex, nofollow, noarchive, nosnippet');
header('X-Content-Type-Options: nosniff');

function out(array $payload, int $code = 200): void
{
    http_response_code($code);
    echo json_encode($payload, JSON_UNESCAPED_UNICODE);
    exit;
}

function php_bytes(string $v): int
{
    $v = trim($v);
    if ($v === '') return 0;
    $n = (int) $v;
    $u = strtolower($v[-1] ?? '');
    switch ($u) {
        case 'g': $n *= 1024;
        case 'm': $n *= 1024;
        case 'k': $n *= 1024;
    }
    return $n;
}

function room_path(string $room): string
{
    // Hash the room name so a hostile name can't escape the dir.
    return DATA_DIR . '/' . hash('sha256', $room) . '.json';
}

function blob_dir(string $room): string
{
    return DATA_DIR . '/' . hash('sha256', $room) . '.files';
}

function blob_path(string $room, string $fid): string
{
    // Require the full hex id so two ids can't alias to one file.
    if (!preg_match('/^[a-f0-9]{16,64}$/i', $fid)) {
        return '';
    }
    return blob_dir($room) . '/' . strtolower($fid) . '.bin';
}

function burned_path(string $room): string
{
    return DATA_DIR . '/' . hash('sha256', $room) . '.burned';
}

function burned_time(string $path, int $fallback): int
{
    $raw = @file_get_contents($path);
    $stamp = $raw === false ? 0 : (int) trim($raw);
    if ($stamp > 0) {
        return $stamp;
    }
    $mtime = @filemtime($path);
    return $mtime === false ? $fallback : (int) $mtime;
}

function sweep_burned(): void
{
    if (!is_dir(DATA_DIR)) {
        return;
    }
    $now = time();
    foreach (glob(DATA_DIR . '/*.burned') ?: [] as $file) {
        if (!is_file($file)) {
            continue;
        }
        $stamp = burned_time($file, $now);
        if ($now - $stamp > BURNED_TTL) {
            @unlink($file);
        }
    }
}

function valid_cid(string $cid): bool
{
    return $cid !== '' && preg_match('/^[a-f0-9]{12,64}$/i', $cid) === 1;
}

function valid_mid(string $mid): bool
{
    return $mid !== '' && preg_match('/^[a-f0-9]{8,64}$/i', $mid) === 1;
}

function room_blob_bytes(array $data): int
{
    $total = 0;
    foreach (['blobs', 'uploads'] as $bucket) {
        foreach (($data[$bucket] ?? []) as $item) {
            $total += max(0, (int) ($item['size'] ?? $item['bytes'] ?? 0));
        }
    }
    return $total;
}

function purge_dir(string $dir): void
{
    if (!is_dir($dir)) {
        return;
    }
    foreach (glob($dir . '/*') ?: [] as $f) {
        if (is_file($f)) {
            @unlink($f);
        }
    }
    @rmdir($dir);
}

// Shed oversized/legacy messages so the room JSON stays small.
function compact_room(array $data): array
{
    $msgs = isset($data['msgs']) && is_array($data['msgs']) ? array_values($data['msgs']) : [];
    $size = 0;
    foreach ($msgs as $m) {
        $size += strlen(is_array($m) ? (string) ($m['p'] ?? '') : '') + 48;
    }
    if ($size <= COMPACT_CAP) {
        $data['msgs'] = $msgs;
        return $data;
    }

    // Pass 1: drop oldest legacy messages until under the soft cap.
    while ($size > COMPACT_CAP) {
        $dropped = false;
        foreach ($msgs as $k => $m) {
            $len = strlen(is_array($m) ? (string) ($m['p'] ?? '') : '');
            if ($len > LEGACY_PAYLOAD) {
                $size -= ($len + 48);
                unset($msgs[$k]);
                $dropped = true;
                break; // re-scan for next oldest
            }
        }
        if (!$dropped) {
            break; // nothing legacy left
        }
    }
    $msgs = array_values($msgs);

    // Pass 2: still too big -> drop oldest (ring buffer).
    while ($size > HARD_CAP && count($msgs) > 0) {
        $m = array_shift($msgs);
        $size -= (strlen(is_array($m) ? (string) ($m['p'] ?? '') : '') + 48);
    }

    $data['msgs'] = array_values($msgs);
    return $data;
}

// Reclaim expired blobs and blobs whose room is gone (fetch() refreshes mtime).
function sweep_blobs(): void
{
    if (!is_dir(DATA_DIR)) {
        return;
    }
    $now = time();
    foreach (glob(DATA_DIR . '/*.files') ?: [] as $dir) {
        if (!is_dir($dir)) {
            continue;
        }
        $roomFile = preg_replace('/\.files$/', '.json', (string) $dir) ?: '';
        $orphan   = $roomFile === '' || !is_file($roomFile);
        $lfp = null;
        if (!$orphan) {
            $lfp = @fopen($roomFile . '.lock', 'c+');
            if ($lfp === false || !@flock($lfp, LOCK_EX)) {
                if (is_resource($lfp)) fclose($lfp);
                continue;
            }
            // Room may have been burned before we took the lock; re-check.
            if (!is_file($roomFile)) {
                @flock($lfp, LOCK_UN);
                fclose($lfp);
                $lfp = null;
                $orphan = true;
            }
        }
        foreach (glob($dir . '/*.bin') ?: [] as $b) {
            $mtime = @filemtime($b);
            if ($orphan || $mtime === false || $now - $mtime > BLOB_TTL) {
                @unlink($b);
            }
        }
        if ($orphan) {
            @rmdir($dir);
        }
        if (is_resource($lfp)) {
            @flock($lfp, LOCK_UN);
            fclose($lfp);
        }
    }
}

// Run $fn under an exclusive room lock, then write back.
// $cid is re-stamped alive on each call; peers older than PEER_TIMEOUT are dropped first.
// $burned marks a deliberately destroyed room (stale creates can't recreate it).
function transact(string $room, bool $create, ?string $cid, callable $fn, bool $burned = false): array
{
    if (!is_dir(DATA_DIR) && !@mkdir(DATA_DIR, 0700, true) && !is_dir(DATA_DIR)) {
        out(['error' => 'storage unavailable'], 500);
    }

    $path  = room_path($room);
    $lockp = $path . '.lock';
    // Separate lock file so we can rename/unlink the room file while holding it (Windows-safe).
    $lfp = @fopen($lockp, 'c+');
    if ($lfp === false) {
        out(['error' => 'storage unavailable'], 500);
    }
    @flock($lfp, LOCK_EX);

    $now = time();
    $burnedPath = burned_path($room);
    if ($create && is_file($burnedPath)) {
        if ($now - burned_time($burnedPath, $now) > BURNED_TTL) {
            @unlink($burnedPath);
        } else {
            @flock($lfp, LOCK_UN);
            fclose($lfp);
            @unlink($lockp);
            return [null, ['burned' => true]];
        }
    }

    if (!$create && !is_file($path)) {
        // Room already gone -> release lock and bail.
        @flock($lfp, LOCK_UN);
        fclose($lfp);
        @unlink($lockp);
        return [null, null];
    }

    $raw  = is_file($path) ? @file_get_contents($path) : '';
    $data = ($raw === false || $raw === '') ? null : json_decode($raw, true);

    $fresh = !is_array($data) || !isset($data['created'], $data['seq'], $data['msgs']);
    if ($fresh) {
        $data = ['created' => $now, 'seq' => 0, 'msgs' => [], 'peers' => [], 'uploads' => [], 'blobs' => []];
    } else {
        if (!is_array($data['peers'] ?? null)) {
            $data['peers'] = [];
        }
        if (!is_array($data['uploads'] ?? null)) {
            $data['uploads'] = [];
        }
        if (!is_array($data['blobs'] ?? null)) {
            $data['blobs'] = [];
        }
        foreach ($data['peers'] as $k => $ts) {
            if ($now - (int) $ts > PEER_TIMEOUT) {
                unset($data['peers'][$k]);
            }
        }
        foreach ($data['uploads'] as $fid => $upload) {
            $updated = (int) ($upload['updated'] ?? 0);
            if ($updated <= 0 || $now - $updated > UPLOAD_TTL || !is_file(blob_path($room, (string) $fid))) {
                @unlink(blob_path($room, (string) $fid));
                unset($data['uploads'][$fid]);
            }
        }
        foreach ($data['blobs'] as $fid => $blob) {
            if (!is_file(blob_path($room, (string) $fid))) {
                unset($data['blobs'][$fid]);
            }
        }
    }

    if ($cid !== null && $cid !== '' && valid_cid($cid)) {
        $last = isset($data['peers'][$cid]) ? (int) $data['peers'][$cid] : 0;
        if ($last === 0 || $now - $last >= PEER_TOUCH_INTERVAL) {
            $data['peers'][$cid] = $now;
        }
    }

    if (!$fresh && count($data['peers']) === 0 && !$burned) {
        @unlink($path);
        purge_dir(blob_dir($room));
        @flock($lfp, LOCK_UN);
        fclose($lfp);
        @unlink($lockp);
        return [null, null];
    }

    // Compact BEFORE $fn so poll returns the trimmed set.
    $data = compact_room($data);

    $result = $fn($data);

    if ($data === null) {
        if ($burned) {
            // Create the tombstone while the original lock is still linked.
            @file_put_contents(burned_path($room), (string) time(), LOCK_EX);
        }
        @unlink($path);
        purge_dir(blob_dir($room));
        @flock($lfp, LOCK_UN);
        fclose($lfp);
        @unlink($lockp);
        return [null, $result];
    }

    if (count($data['msgs']) > MAX_MSGS) {
        $data['msgs'] = array_slice($data['msgs'], -MAX_MSGS);
    }
    $json = json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    // Never persist a failed encode (json_encode can return "" on OOM) — keep the old file.
    if (!is_string($json) || $json === '') {
        @flock($lfp, LOCK_UN);
        fclose($lfp);
        out(['error' => 'storage encode failed'], 500);
    }
    // Skip rewriting identical JSON to avoid write amplification on heartbeat polls.
    if (is_string($raw) && hash_equals($raw, $json)) {
        @flock($lfp, LOCK_UN);
        fclose($lfp);
        return [$data, $result];
    }
    // Atomic write via temp file + rename (unlink+rename fallback on Windows).
    $tmp = $path . '.' . getmypid() . '.' . mt_rand(1, 9999999) . '.tmp';
    $tf  = @fopen($tmp, 'w');
    if ($tf === false || @fwrite($tf, $json) === false) {
        @fclose($tf);
        @unlink($tmp);
        @flock($lfp, LOCK_UN);
        fclose($lfp);
        out(['error' => 'storage write failed'], 500);
    }
    fflush($tf);
    fclose($tf);
    if (!@rename($tmp, $path)) {
        @unlink($path);
        if (!@rename($tmp, $path)) {
            @unlink($tmp);
            @flock($lfp, LOCK_UN);
            fclose($lfp);
            out(['error' => 'storage write failed'], 500);
        }
    }
    @flock($lfp, LOCK_UN);
    fclose($lfp);

    return [$data, $result];
}

// Drop rooms with zero live peers; throttled to one pass per SWEEP_INTERVAL.
function sweep_expired(): void
{
    if (!is_dir(DATA_DIR)) {
        return;
    }
    $stamp = DATA_DIR . '/.sweep';
    $now   = time();
    $sraw  = @file_get_contents($stamp);
    $last  = ($sraw === false || $sraw === '') ? 0 : (int) $sraw;
    if ($last > 0 && $now - $last < SWEEP_INTERVAL) {
        return;
    }
    // Stamp first so concurrent requests don't all sweep.
    @file_put_contents($stamp, (string) $now, LOCK_EX);

    sweep_blobs();
    sweep_burned();

    $glob = glob(DATA_DIR . '/*.json');
    foreach ($glob === false ? [] : $glob as $file) {
        $lockp = $file . '.lock';
        // Hold transact()'s lock through the liveness check + delete to avoid races.
        $lfp = @fopen($lockp, 'c+');
        if ($lfp === false) {
            continue;
        }
        if (!@flock($lfp, LOCK_EX)) {
            fclose($lfp);
            continue;
        }
        $raw = is_file($file) ? @file_get_contents($file) : '';

        $data = ($raw === false || $raw === '') ? null : json_decode($raw, true);
        if (!is_array($data)) {
            // Don't delete on a parse failure (a writer may be mid-flight); retry later.
            @flock($lfp, LOCK_UN);
            fclose($lfp);
            continue;
        }
        $peers = is_array($data['peers'] ?? null) ? $data['peers'] : [];
        $alive = false;
        foreach ($peers as $ts) {
            if ($now - (int) $ts <= PEER_TIMEOUT) {
                $alive = true;
                break;
            }
        }
        if (!$alive) {
            @unlink($file);
            purge_dir(preg_replace('/\.json$/', '.files', $file) ?: '');
        }
        @flock($lfp, LOCK_UN);
        fclose($lfp);
        if (!$alive) {
            @unlink($file . '.lock');
        }
    }
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    out(['error' => 'POST only'], 405);
}

// Two flavours: JSON API (action in body) or raw binary (action in query, ciphertext in body).
$action  = (string) ($_GET['a'] ?? '');
$contentLength = (int) ($_SERVER['CONTENT_LENGTH'] ?? 0);
if ($action === 'fpart' && $contentLength > MAX_CHUNK) {
    out(['error' => 'chunk too large'], 413);
}
if ($action === '' && $contentLength > MAX_PAYLOAD + 8192) {
    out(['error' => 'request too large'], 413);
}
$rawBody = (string) file_get_contents('php://input');

if ($action === '') {
    $body = json_decode($rawBody, true);
    if (!is_array($body)) {
        out(['error' => 'bad json'], 400);
    }
    $action = (string) ($body['a'] ?? '');
} else {
    $body = $_GET;
}

$room = (string) ($body['room'] ?? '');
if (!preg_match('/^[A-Za-z0-9_\-\x{4e00}-\x{9fa5}]{1,32}$/u', $room)) {
    out(['error' => 'bad room'], 400);
}

$requestCid = (string) ($body['cid'] ?? '');
if ($requestCid !== '' && !valid_cid($requestCid)) {
    out(['error' => 'bad cid'], 400);
}

sweep_expired();

switch ($action) {

    case 'hello':
        $cid = (string) ($body['cid'] ?? '');
        if (!valid_cid($cid)) {
            out(['error' => 'bad cid'], 400);
        }
        [$data, $info] = transact($room, true, $cid, function (array &$data): array {
            return [
                'seq' => $data['seq'],
            ];
        });
        if ($data === null) {
            out(['gone' => true], 410);
        }
        // Cap body at min(post_max_size, MAX_PAYLOAD); client shrinks chunks below it.
        $maxBody = min(php_bytes((string) ini_get('post_max_size')), MAX_PAYLOAD);
        out([
            'ok'     => true,
            'seq'    => $info['seq'],
            'limit'  => $maxBody,
            'online' => count($data['peers'] ?? []),
        ]);

    case 'post':
        $payload = (string) ($body['payload'] ?? '');
        if ($payload === '' || strlen($payload) > MAX_PAYLOAD) {
            out(['error' => 'bad payload'], 400);
        }
        $cid = (string) ($body['cid'] ?? '');
        $mid = (string) ($body['mid'] ?? '');
        if (!valid_cid($cid) || ($mid !== '' && !valid_mid($mid))) {
            out(['error' => 'bad message id'], 400);
        }
        [$data, $seq] = transact($room, true, $cid, function (array &$data) use ($payload, $mid): int {
            if ($mid !== '') {
                foreach ($data['msgs'] as $existing) {
                    if (is_array($existing) && ($existing['m'] ?? '') === $mid) {
                        return (int) ($existing['i'] ?? 0);
                    }
                }
            }
            $data['seq']++;
            $message = ['i' => $data['seq'], 't' => time(), 'p' => $payload];
            if ($mid !== '') {
                $message['m'] = $mid;
            }
            $data['msgs'][] = $message;
            return $data['seq'];
        });
        if ($data === null) {
            out(['gone' => true], 410);
        }
        out([
            'ok' => true,
            'i'  => $seq,
        ]);

    case 'poll':
        $since = (int) ($body['since'] ?? 0);
        $limit = (int) ($body['limit'] ?? 0);
        $cid   = (string) ($body['cid'] ?? '');
        // Bounded page so rejoining a big room doesn't freeze the UI.
        if ($limit <= 0 || $limit > POLL_PAGE) {
            $limit = POLL_PAGE;
        }
        [$data, $page] = transact($room, false, $cid, function (array &$data) use ($since, $limit): array {
            $fresh = [];
            $more  = false;
            foreach ($data['msgs'] as $msg) {
                if ((int) $msg['i'] <= $since) {
                    continue;
                }
                if (count($fresh) >= $limit) {
                    $more = true;
                    break;
                }
                $fresh[] = $msg;
            }
            return ['msgs' => $fresh, 'more' => $more];
        });
        if ($data === null) {
            out(['gone' => true]);
        }
        out([
            'msgs'   => $page['msgs'],
            'more'   => $page['more'],
            'seq'    => $data['seq'],
            'online' => count($data['peers'] ?? []),
        ]);

    case 'leave':
        // Peer leaving: drop this cid; purge the room if last one out.
        $cid = (string) ($body['cid'] ?? '');
        if (!valid_cid($cid)) {
            out(['error' => 'bad cid'], 400);
        }
        transact($room, false, null, function (array &$data) use ($cid): void {
            unset($data['peers'][$cid]);
            if (count($data['peers']) === 0) {
                $data = null; // last one out — destroy the room now
            }
        });
        out(['ok' => true]);

    case 'clear':
        // Wipe messages for everyone; keep peers so the room stays alive.
        $cid = (string) ($body['cid'] ?? '');
        if (!valid_cid($cid)) {
            out(['error' => 'bad cid'], 400);
        }
        [$data] = transact($room, false, $cid, function (array &$data) use ($room): void {
            $data['seq']   = 0;
            $data['msgs']  = [];
            $data['uploads'] = [];
            $data['blobs'] = [];
            // Hold the lock while purging blobs so an in-flight upload can't append.
            purge_dir(blob_dir($room));
        });
        if ($data === null) {
            out(['gone' => true], 410);
        }
        out(['ok' => true]);

    case 'fbegin':
        // Reserve an attachment slot; bytes stream to a standalone blob, JSON holds only a ref.
        $fid  = (string) ($body['fid'] ?? '');
        $cid  = (string) ($body['cid'] ?? '');
        $size = (int) ($body['size'] ?? 0);
        if (($body['probe'] ?? '') === '1') {
            if (!valid_cid($cid)) {
                out(['error' => 'bad cid'], 400);
            }
            [$data, $info] = transact($room, false, $cid, function (array &$data): array {
                return ['chunk' => max(65536, min(php_bytes((string) ini_get('post_max_size')), MAX_CHUNK) - 8192)];
            });
            if ($data === null) {
                out(['gone' => true], 410);
            }
            out(['ok' => true, 'chunk' => $info['chunk']]);
        }
        $path = blob_path($room, $fid);
        if ($path === '' || !valid_cid($cid) || $size <= 0 || $size > MAX_BLOB) {
            out(['error' => 'bad upload'], 400);
        }
        [$data, $info] = transact($room, false, $cid, function (array &$data) use ($room, $fid, $cid, $size, $path): array {
            if (isset($data['uploads'][$fid]) || isset($data['blobs'][$fid])) {
                return ['error' => 'upload exists'];
            }
            if (count($data['uploads']) + count($data['blobs']) >= MAX_ROOM_FILES || room_blob_bytes($data) + $size > MAX_ROOM_BLOB_BYTES) {
                return ['error' => 'room quota exceeded'];
            }
            $dir = dirname($path);
            if (!is_dir($dir) && !@mkdir($dir, 0700, true) && !is_dir($dir)) {
                return ['error' => 'storage unavailable'];
            }
            // 'wb' truncates, so a retry starts clean.
            $fp = @fopen($path, 'wb');
            if ($fp === false) {
                return ['error' => 'storage unavailable'];
            }
            fclose($fp);
            $data['uploads'][$fid] = [
                'cid' => $cid,
                'size' => $size,
                'bytes' => 0,
                'next' => 0,
                'chunk' => max(65536, min(php_bytes((string) ini_get('post_max_size')), MAX_CHUNK) - 8192),
                'updated' => time(),
                'parts' => [],
            ];
            return ['chunk' => $data['uploads'][$fid]['chunk']];
        });
        if ($data === null) {
            out(['gone' => true], 410);
        }
        if (isset($info['error'])) {
            out(['error' => $info['error']], $info['error'] === 'room quota exceeded' ? 413 : 409);
        }
        out([
            'ok'    => true,
            'chunk' => $info['chunk'],
        ]);

    case 'fpart':
        // Raw ciphertext body: append verbatim; nothing lands in the room file.
        $fid  = (string) ($body['fid'] ?? '');
        $cid  = (string) ($body['cid'] ?? '');
        $seq  = (int) ($body['seq'] ?? -1);
        $path = blob_path($room, $fid);
        if ($path === '' || !valid_cid($cid) || $seq < 0) {
            out(['error' => 'bad upload'], 400);
        }
        if (strlen($rawBody) === 0 || strlen($rawBody) > MAX_CHUNK) {
            out(['error' => 'bad chunk'], 400);
        }
        [$data, $info] = transact($room, false, $cid, function (array &$data) use ($fid, $cid, $seq, $rawBody, $path): array {
            $upload = $data['uploads'][$fid] ?? null;
            if (!is_array($upload) || ($upload['cid'] ?? '') !== $cid || !is_file($path)) {
                return ['error' => 'no slot'];
            }
            $next = (int) ($upload['next'] ?? 0);
            $bytes = (int) ($upload['bytes'] ?? 0);
            $length = strlen($rawBody);
            if ($length < MIN_CHUNK && $bytes + $length < (int) ($upload['size'] ?? 0)) {
                return ['error' => 'chunk too small'];
            }
            if ($next >= MAX_PARTS) {
                return ['error' => 'too many chunks'];
            }
            if ($seq < $next) {
                $part = $upload['parts'][(string) $seq] ?? null;
                $offset = is_array($part) ? (int) ($part['offset'] ?? -1) : -1;
                $partLength = is_array($part) ? (int) ($part['length'] ?? -1) : -1;
                if ($offset < 0 || $partLength !== $length || $offset + $partLength > $bytes) {
                    return ['error' => 'duplicate chunk mismatch'];
                }
                $fp = @fopen($path, 'rb');
                if ($fp === false || fseek($fp, $offset) !== 0) {
                    @fclose($fp);
                    return ['error' => 'storage read failed'];
                }
                $old = fread($fp, $length);
                fclose($fp);
                $expectedHash = is_array($part) ? (string) ($part['hash'] ?? '') : '';
                if (!is_string($old) || $expectedHash === '' || !hash_equals($expectedHash, hash('sha256', $rawBody))) {
                    return ['error' => 'duplicate chunk mismatch'];
                }
                return ['ok' => true, 'duplicate' => true];
            }
            if ($seq !== $next || $bytes !== (int) @filesize($path)) {
                return ['error' => 'out of order', 'expected' => $next];
            }
            if ($bytes + strlen($rawBody) > (int) ($upload['size'] ?? 0) || $bytes + strlen($rawBody) > MAX_BLOB) {
                return ['error' => 'attachment too large'];
            }
            if (@file_put_contents($path, $rawBody, FILE_APPEND | LOCK_EX) === false) {
                return ['error' => 'storage write failed'];
            }
            $data['uploads'][$fid]['bytes'] = $bytes + strlen($rawBody);
            $data['uploads'][$fid]['next'] = $next + 1;
            $data['uploads'][$fid]['updated'] = time();
            $data['uploads'][$fid]['parts'][(string) $seq] = [
                'offset' => $bytes,
                'length' => strlen($rawBody),
                'hash' => hash('sha256', $rawBody),
            ];
            return ['ok' => true];
        });
        if ($data === null) {
            out(['gone' => true], 410);
        }
        if (($info['error'] ?? '') !== '') {
            out($info, ($info['error'] === 'out of order' || $info['error'] === 'no slot') ? 409 : 400);
        }
        out(['ok' => true]);

    case 'fcommit':
        $fid = (string) ($body['fid'] ?? '');
        $cid = (string) ($body['cid'] ?? '');
        $path = blob_path($room, $fid);
        if ($path === '' || !valid_cid($cid)) {
            out(['error' => 'bad upload'], 400);
        }
        [$data, $info] = transact($room, false, $cid, function (array &$data) use ($fid, $cid, $path): array {
            $upload = $data['uploads'][$fid] ?? null;
            if (!is_array($upload) || ($upload['cid'] ?? '') !== $cid || !is_file($path)) {
                return ['error' => 'no slot'];
            }
            $size = (int) ($upload['size'] ?? 0);
            $bytes = (int) ($upload['bytes'] ?? 0);
            if ($bytes !== $size || (int) @filesize($path) !== $size) {
                return ['error' => 'upload incomplete'];
            }
            $data['blobs'][$fid] = [
                'cid' => $cid,
                'size' => $size,
                'updated' => time(),
            ];
            unset($data['uploads'][$fid]);
            return ['ok' => true];
        });
        if ($data === null) {
            out(['gone' => true], 410);
        }
        if (($info['error'] ?? '') !== '') {
            out($info, $info['error'] === 'no slot' ? 409 : 400);
        }
        out(['ok' => true]);

    case 'fetch':
        $fid  = (string) ($body['fid'] ?? '');
        $cid  = (string) ($body['cid'] ?? '');
        $path = blob_path($room, $fid);
        if ($path === '' || !valid_cid($cid)) {
            out(['error' => 'bad request'], 400);
        }
        [$data, $info] = transact($room, false, $cid, function (array &$data) use ($fid, $path, $cid): array {
            // Pre-manifest rooms: keep their written blobs readable.
            if (!is_file($path) || (isset($data['blobs'][$fid]) === false && isset($data['uploads'][$fid]))) {
                return ['error' => 'not found'];
            }
            if (!isset($data['blobs'][$fid])) {
                $data['blobs'][$fid] = ['cid' => '', 'size' => (int) @filesize($path), 'updated' => time()];
            }
            // Refresh mtime so active blobs aren't reaped.
            @touch($path);
            return ['ok' => true, 'size' => (int) @filesize($path)];
        });
        if ($data === null) {
            out(['gone' => true], 410);
        }
        if (($info['error'] ?? '') !== '') {
            out(['error' => $info['error']], 404);
        }
        header('Content-Type: application/octet-stream');
        header('Content-Length: ' . (string) $info['size']);
        @readfile($path);
        exit;

    case 'burn':
        // Destroy the room via transact() (reuses the same purge path); cid=null avoids re-stamping.
        transact($room, false, null, function (array &$data): void {
            $data = null; // unconditional purge regardless of who else is in the room
        }, true);
        out(['ok' => true]);

    default:
        out(['error' => 'unknown action'], 400);
}
