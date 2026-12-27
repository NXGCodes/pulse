<?php
/* Pulse is free software provided as is, without warranty. You use it at your own risk and
 * are responsible for how you use it. Licence: MIT. See LICENSE and DISCLAIMER.md. */
/**
 * Pulse 1.0 by NXG Codes (https://nxgcodes.com).
 * Uptime monitoring with email alerts and a status page. One PHP file. MIT licence.
 */

/* ---- Settings ---------------------------------------------------------- */

// Required. At least 10 characters, or a hash made with:  php -r "echo password_hash('your password', PASSWORD_DEFAULT);"
const PASSWORD = '';
// Where alerts are emailed. Empty means no email.
const ALERT_EMAIL = '';
// The From address for alerts. Empty uses the server's default.
const ALERT_FROM = '';
// Optional: an address that receives a JSON POST when a site goes down or comes back.
const WEBHOOK = '';
// Title of the public status page, also at pulse.php?status
const STATUS_TITLE = 'Service status';
// Where results are kept. Empty means a "pulse-data" folder beside this file.
const STORE = '';
// Sign out after this long without activity.
const IDLE_MINUTES = 60;

/* ---- Bootstrap --------------------------------------------------------- */

const MAX_TRIES = 6;
const LOCK_SECONDS = 300;
const FAILS_BEFORE_DOWN = 2;
const KEEP_DAYS = 90;
const MAX_MONITORS = 100;
const GUARD = "<?php exit; ?>\n";


$cli = PHP_SAPI === 'cli';
$self = (string) ($_SERVER['SCRIPT_NAME'] ?? '/pulse.php');
$https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') || ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https';
$hashed = !empty(password_get_info(PASSWORD)['algo']);
$ready = $hashed || strlen(PASSWORD) >= 10;
$store = rtrim(STORE !== '' ? STORE : __DIR__ . '/pulse-data', '/\\');

function e($s)
{
    return htmlspecialchars((string) $s, ENT_QUOTES, 'UTF-8');
}

function prepare_store()
{
    global $store;
    if (!is_dir($store) && !@mkdir($store, 0700, true)) {
        return false;
    }
    if (!is_file("$store/.htaccess")) {
        @file_put_contents("$store/.htaccess", "Require all denied\n<IfModule !mod_authz_core.c>\n  Deny from all\n</IfModule>\n");
        @file_put_contents("$store/index.html", '');
    }
    return is_writable($store);
}

/* Read, change and write a guarded JSON file under a lock. */
function record($file, $change)
{
    $h = @fopen($file, 'c+');
    if (!$h) {
        return null;
    }
    flock($h, LOCK_EX);
    $data = json_decode(substr((string) stream_get_contents($h), strlen(GUARD)), true) ?: [];
    $before = $data;
    $result = $change($data);
    if ($data !== $before) {
        ftruncate($h, 0);
        rewind($h);
        fwrite($h, GUARD . json_encode($data, JSON_INVALID_UTF8_SUBSTITUTE));
        fflush($h);
    }
    flock($h, LOCK_UN);
    fclose($h);
    return $result;
}



function data_file()
{
    global $store;
    return "$store/monitors.php";
}

function read_data()
{
    $d = json_decode(substr((string) @file_get_contents(data_file()), strlen(GUARD)), true) ?: [];
    return $d + ['monitors' => [], 'key' => '', 'ran' => 0, 'page' => true];
}

/* The secret for running checks from a web address. */
function cron_key()
{
    return record(data_file(), function (&$d) {
        if (empty($d['key'])) {
            $d['key'] = bin2hex(random_bytes(16));
        }
        return $d['key'];
    });
}

/* ---- Checking ---------------------------------------------------------- */

/* Check many monitors at once. Returns id => [ok, milliseconds, reason, certificate days left or null]. */
function probe($monitors)
{
    $results = [];
    $handles = [];
    $multi = function_exists('curl_multi_init') ? curl_multi_init() : null;
    foreach ($monitors as $id => $m) {
        if (strpos($m['url'], 'tcp://') === 0) {
            $start = microtime(true);
            $c = @stream_socket_client($m['url'], $errno, $errstr, 10);
            $results[$id] = [(bool) $c, (int) round((microtime(true) - $start) * 1000), $c ? '' : ($errstr ?: 'No answer'), null];
            if ($c) {
                fclose($c);
            }
            continue;
        }
        if (!$multi) {
            $results[$id] = [false, 0, 'The curl extension is not installed', null];
            continue;
        }
        $h = curl_init($m['url']);
        curl_setopt_array($h, [CURLOPT_RETURNTRANSFER => true, CURLOPT_FOLLOWLOCATION => true, CURLOPT_MAXREDIRS => 5, CURLOPT_TIMEOUT => 15,
            CURLOPT_CONNECTTIMEOUT => 10, CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS, CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_CERTINFO => true, CURLOPT_USERAGENT => 'Pulse uptime monitor', CURLOPT_ENCODING => '']);
        /* only the first two megabytes are needed to look for a word */
        $body = '';
        curl_setopt($h, CURLOPT_WRITEFUNCTION, function ($ch, $part) use (&$handles, $id) {
            if (strlen($handles[$id]['body']) < 2097152) {
                $handles[$id]['body'] .= $part;
            }
            return strlen($part);
        });
        $handles[$id] = ['h' => $h, 'body' => ''];
        curl_multi_add_handle($multi, $h);
    }
    if ($handles) {
        do {
            $status = curl_multi_exec($multi, $running);
            if ($running) {
                curl_multi_select($multi, 1.0);
            }
        } while ($running && $status === CURLM_OK);
        $errors = [];
        while ($info = curl_multi_info_read($multi)) {
            foreach ($handles as $id => $x) {
                if ($x['h'] === $info['handle']) {
                    $errors[$id] = $info['result'];
                }
            }
        }
        foreach ($handles as $id => $x) {
            $h = $x['h'];
            $i = curl_getinfo($h);
            $err = $errors[$id] ?? 0;
            $ok = !$err && $i['http_code'] >= 200 && $i['http_code'] < 400;
            $why = $err ? curl_strerror($err) : ($ok ? '' : 'Status ' . $i['http_code']);
            $word = $monitors[$id]['word'] ?? '';
            if ($ok && $word !== '' && stripos($x['body'], $word) === false) {
                $ok = false;
                $why = 'The expected text was missing';
            }
            $days = null;
            $cert = curl_getinfo($h, CURLINFO_CERTINFO);
            if (!empty($cert[0]['Expire date']) && ($t = strtotime($cert[0]['Expire date']))) {
                $days = (int) floor(($t - time()) / 86400);
            }
            $results[$id] = [$ok, (int) round($i['total_time'] * 1000), $why, $days];
            curl_multi_remove_handle($multi, $h);
        }
        curl_multi_close($multi);
    }
    return $results;
}

function tell($m, $event, $detail)
{
    $subject = ($event === 'down' ? 'Down: ' : ($event === 'up' ? 'Back up: ' : 'Certificate: ')) . $m['name'];
    $text = $subject . "\n" . $m['url'] . "\n" . $detail . "\n" . date('Y-m-d H:i T') . "\n";
    if (ALERT_EMAIL !== '') {
        $head = "Content-Type: text/plain; charset=utf-8" . (ALERT_FROM !== '' ? "\r\nFrom: " . ALERT_FROM : '');
        @mail(ALERT_EMAIL, '=?UTF-8?B?' . base64_encode($subject) . '?=', $text, $head);
    }
    if (WEBHOOK !== '' && function_exists('curl_init')) {
        $h = curl_init(WEBHOOK);
        curl_setopt_array($h, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 8, CURLOPT_POST => true, CURLOPT_HTTPHEADER => ['Content-Type: application/json'],
            CURLOPT_POSTFIELDS => json_encode(['event' => $event, 'name' => $m['name'], 'url' => $m['url'], 'detail' => $detail, 'text' => $text])]);
        curl_exec($h);
    }
}

/* Run all checks (or one), record them and send any alerts. */
function run_checks($only = null)
{
    $monitors = read_data()['monitors'];
    if ($only !== null) {
        $monitors = array_intersect_key($monitors, [$only => 1]);
    }
    $results = probe($monitors);
    $alerts = record(data_file(), function (&$d) use ($results, $only) {
        $alerts = [];
        $now = time();
        $day = date('Y-m-d');
        foreach ($results as $id => [$ok, $ms, $why, $cert]) {
            if (!isset($d['monitors'][$id])) {
                continue;
            }
            $m = &$d['monitors'][$id];
            $m['checked'] = $now;
            $m['ms'] = $ms;
            $m['why'] = $why;
            $m['cert'] = $cert;
            $row = $m['days'][$day] ?? [0, 0];
            $m['days'][$day] = [$row[0] + ($ok ? 1 : 0), $row[1] + 1];
            $m['days'] = array_slice($m['days'], -KEEP_DAYS, null, true);
            $m['recent'] = array_slice(array_merge($m['recent'] ?? [], [$ok ? max(1, $ms) : 0]), -60);
            $m['fails'] = $ok ? 0 : ($m['fails'] ?? 0) + 1;
            /* one failed check is often a blip, so wait for a second */
            if (!$ok && $m['state'] !== 'down' && $m['fails'] >= FAILS_BEFORE_DOWN) {
                $m['state'] = 'down';
                $m['since'] = $now;
                array_unshift($m['incidents'], [$now, 0, $why]);
                $m['incidents'] = array_slice($m['incidents'], 0, 20);
                $alerts[] = [$m, 'down', $why];
            } elseif ($ok && $m['state'] !== 'up') {
                if ($m['state'] === 'down') {
                    $m['incidents'][0][1] = $now;
                    $alerts[] = [$m, 'up', 'It was down for ' . duration($now - $m['since']) . '.'];
                }
                $m['state'] = 'up';
                $m['since'] = $now;
            }
            if ($cert !== null && $cert <= 14 && ($m['warned'] ?? '') !== $day && ($m['warnings'] ?? 0) < 3) {
                $m['warned'] = $day;
                $m['warnings'] = ($m['warnings'] ?? 0) + 1;
                $alerts[] = [$m, 'certificate', "The HTTPS certificate runs out in $cert days."];
            } elseif ($cert !== null && $cert > 14) {
                $m['warnings'] = 0;
            }
            unset($m);
        }
        if ($only === null) {
            $d['ran'] = $now;
        }
        return $alerts;
    });
    foreach ($alerts ?: [] as [$m, $event, $detail]) {
        tell($m, $event, $detail);
    }
    return count($results);
}

function duration($s)
{
    if ($s < 90) {
        return "$s seconds";
    }
    if ($s < 5400) {
        return round($s / 60) . ' minutes';
    }
    return $s < 172800 ? round($s / 3600, 1) . ' hours' : round($s / 86400) . ' days';
}

/* ---- Cron: "php pulse.php" or pulse.php?cron=KEY ------------------------ */

if ($cli) {
    if (!prepare_store()) {
        fwrite(STDERR, "Cannot write to $store\n");
        exit(1);
    }
    echo 'Checked ' . run_checks() . "\n";
    exit;
}
if (isset($_GET['cron'])) {
    header('Content-Type: text/plain');
    header('Cache-Control: no-store');
    $key = read_data()['key'];
    if (!$ready || $key === '' || !is_string($_GET['cron']) || !hash_equals($key, $_GET['cron'])) {
        http_response_code(403);
        exit("Wrong key\n");
    }
    ignore_user_abort(true);
    echo 'Checked ' . run_checks() . "\n";
    exit;
}

/* The status page is public: no session, no cookie, no addresses shown. */
$saved = read_data();
$pageOn = $ready && $saved['page'];
$anyPublic = (bool) array_filter($saved['monitors'], function ($m) {
    return $m['public'];
});
$home = $pageOn && $anyPublic && $_SERVER['REQUEST_METHOD'] === 'GET' && ($_SERVER['QUERY_STRING'] ?? '') === '';
$public = ($pageOn && isset($_GET['status'])) || ($home && !isset($_COOKIE['pulse']));

error_reporting(E_ALL);
ini_set('display_errors', '0');
$nonce = base64_encode(random_bytes(16));
header("Content-Security-Policy: default-src 'none'; style-src 'nonce-$nonce'; script-src 'nonce-$nonce'; img-src data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");
header('X-Frame-Options: DENY');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('X-Robots-Tag: noindex, nofollow');
header('Cache-Control: no-store');


ini_set('session.use_strict_mode', '1');
session_name('pulse');
session_set_cookie_params(['lifetime' => 0, 'path' => $self, 'secure' => $https, 'httponly' => true, 'samesite' => 'Lax']);
if (!$public) {
    session_start();
    if (empty($_SESSION['csrf'])) {
        $_SESSION['csrf'] = bin2hex(random_bytes(32));
    }
}
$fingerprint = hash('sha256', PASSWORD . '|' . __FILE__);
$owner = !$public && $ready && hash_equals($fingerprint, (string) ($_SESSION['auth'] ?? '')) && time() - (int) ($_SESSION['seen'] ?? 0) < IDLE_MINUTES * 60;
if ($owner) {
    $_SESSION['seen'] = time();
}

function csrf_ok()
{
    $sent = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? ($_POST['csrf'] ?? '');
    return is_string($sent) && hash_equals($_SESSION['csrf'] ?? '-', $sent);
}

/* Failed passwords are counted per IP on the server, so clearing cookies does not reset them. */
function attempts($change = null, $kind = '', $max = MAX_TRIES)
{
    global $store;
    $ip = ($_SERVER['REMOTE_ADDR'] ?? '?') . $kind;
    return record("$store/tries.php", function (&$all) use ($ip, $change, $max) {
        $row = $all[$ip] ?? [0, 0];
        if ($row[1] && $row[1] <= time()) {
            $row = [0, 0];
        }
        if ($change === 'fail') {
            $row[0]++;
            if ($row[0] >= $max) {
                $row[1] = time() + LOCK_SECONDS;
            }
            $all[$ip] = $row;
        } elseif ($change === 'clear') {
            unset($all[$ip]);
        }
        return $row;
    }) ?: [0, 0];
}

/* ---- Owner: sign in and out ------------------------------------------- */

$error = '';
$do = $_POST['do'] ?? '';
$storeOk = $ready && prepare_store();
if ($_SERVER['REQUEST_METHOD'] === 'POST' && $do === 'login' && $storeOk) {
    $given = (string) ($_POST['password'] ?? '');
    if (!csrf_ok()) {
        $error = 'That page had expired. Try again.';
    } elseif (attempts()[1] > time()) {
        $error = 'Too many tries. Wait a few minutes.';
    } elseif ($hashed ? password_verify($given, PASSWORD) : hash_equals(PASSWORD, $given)) {
        attempts('clear');
        session_regenerate_id(true);
        $_SESSION = ['auth' => $fingerprint, 'seen' => time(), 'csrf' => bin2hex(random_bytes(32))];
        header('Location: ' . $self);
        exit;
    } else {
        usleep(400000);
        attempts('fail');
        $error = 'Wrong password.';
    }
}
if ($_SERVER['REQUEST_METHOD'] === 'POST' && $do === 'logout' && csrf_ok()) {
    $_SESSION = [];
    session_destroy();
    header('Location: ' . $self);
    exit;
}

/* a visitor whose sign-in has expired sees the public page too */
if ($home && !$owner) {
    $public = true;
}

/* ---- Owner: API -------------------------------------------------------- */

function fail($code, $message)
{
    http_response_code($code);
    echo json_encode(['error' => $message]);
    exit;
}

function address($url)
{
    $url = trim($url);
    if (preg_match('#^tcp://([A-Za-z0-9.-]+|\[[0-9a-fA-F:]+\]):(\d{1,5})$#', $url, $m) && $m[2] > 0 && $m[2] < 65536) {
        return $url;
    }
    if ($url !== '' && !preg_match('#^[a-z][a-z0-9+.-]*:#i', $url)) {
        $url = 'https://' . $url;
    }
    if (strlen($url) > 1000 || !preg_match('#^https?://[^\s/$.?\#][^\s]*$#i', $url) || preg_match('/[\x00-\x20\x7f]/', $url)) {
        fail(400, 'Enter a web address, or tcp://host:port');
    }
    return $url;
}

if (isset($_GET['api'])) {
    header('Content-Type: application/json');
    if (!$owner || !$storeOk) {
        fail(401, 'Signed out. Reload the page to sign in.');
    }
    if ($_SERVER['REQUEST_METHOD'] !== 'POST' || !csrf_ok()) {
        fail(403, 'Your session expired. Reload the page.');
    }
    session_write_close();
    $api = (string) $_GET['api'];
    $in = json_decode((string) file_get_contents('php://input', false, null, 0, 10000), true) ?: [];
    $id = is_string($in['id'] ?? null) ? $in['id'] : '';

    if ($api === 'save') {
        $url = address((string) ($in['url'] ?? ''));
        preg_match('/^.{0,60}/us', trim((string) ($in['name'] ?? '')), $n);
        $name = ($n[0] ?? '') !== '' ? $n[0] : (parse_url($url, PHP_URL_HOST) ?: $url);
        preg_match('/^.{0,200}/us', trim((string) ($in['word'] ?? '')), $w);
        $fields = ['name' => $name, 'url' => $url, 'word' => $w[0] ?? '', 'public' => !empty($in['public'])];
        $saved = record(data_file(), function (&$d) use ($id, $fields) {
            $d += ['monitors' => []];
            if ($id !== '') {
                if (!isset($d['monitors'][$id])) {
                    return null;
                }
                $d['monitors'][$id] = $fields + $d['monitors'][$id];
                return $id;
            }
            if (count($d['monitors']) >= MAX_MONITORS) {
                return false;
            }
            $new = bin2hex(random_bytes(6));
            $d['monitors'][$new] = $fields + ['state' => 'new', 'since' => time(), 'checked' => 0, 'ms' => 0, 'why' => '', 'cert' => null, 'days' => [], 'recent' => [], 'fails' => 0, 'incidents' => []];
            return $new;
        });
        if (!$saved) {
            fail(400, $saved === false ? 'That is the most monitors Pulse keeps.' : 'That monitor no longer exists.');
        }
        run_checks($saved);
        echo json_encode(['id' => $saved]);
        exit;
    }
    if ($api === 'check') {
        echo json_encode(['checked' => run_checks()]);
        exit;
    }
    if ($api === 'page' || $api === 'show') {
        $on = !empty($in['on']);
        record(data_file(), function (&$d) use ($api, $id, $on) {
            if ($api === 'page') {
                $d['page'] = $on;
            } elseif (isset($d['monitors'][$id])) {
                $d['monitors'][$id]['public'] = $on;
            }
        });
        echo json_encode(['ok' => true]);
        exit;
    }
    if ($api === 'delete') {
        record(data_file(), function (&$d) use ($id) {
            unset($d['monitors'][$id]);
        });
        echo json_encode(['ok' => true]);
        exit;
    }
    fail(400, 'Unknown request.');
}

/* ---- Pages ------------------------------------------------------------- */

$data = $storeOk ? read_data() : ['monitors' => [], 'ran' => 0];
$monitors = $data['monitors'];
/* what needs attention comes first */
uasort($monitors, function ($a, $b) {
    return [$a['state'] !== 'down', strtolower($a['name'])] <=> [$b['state'] !== 'down', strtolower($b['name'])];
});
if ($public) {
    $monitors = array_filter($monitors, function ($m) {
        return $m['public'];
    });
}
$down = count(array_filter($monitors, function ($m) {
    return $m['state'] === 'down';
}));

function uptime($days)
{
    $ok = array_sum(array_column($days, 0));
    $all = array_sum(array_column($days, 1));
    if (!$all) {
        return '';
    }
    $p = floor($ok / $all * 10000) / 100;
    return rtrim(rtrim(number_format($p, 2), '0'), '.') . '%';
}

/* one bar per day for 90 days */
function bars($days)
{
    $out = '';
    for ($i = KEEP_DAYS - 1; $i >= 0; $i--) {
        $day = date('Y-m-d', strtotime("-$i days"));
        $row = $days[$day] ?? null;
        $class = !$row ? 'none' : ($row[0] === $row[1] ? 'good' : ($row[0] / $row[1] >= 0.95 ? 'some' : 'bad'));
        $out .= '<rect class="' . $class . '" x="' . ((KEEP_DAYS - 1 - $i) * 4) . '" width="3" height="28" rx="1"><title>' . $day . ': ' . ($row ? floor($row[0] / $row[1] * 100) . '% up' : 'no data') . '</title></rect>';
    }
    return '<svg class="bars" viewBox="0 0 359 28" preserveAspectRatio="none" role="img" aria-label="Uptime over the last 90 days">' . $out . '</svg>';
}

$mark = '<svg class="mark" viewBox="0 0 100 100" aria-hidden="true" fill="currentColor"><path d="M58 2A48 48 0 0 0 58 98C28 80 28 20 58 2Z"/><path d="M58 15A35 35 0 0 1 58 85C92 71 92 29 58 15Z"/></svg>';
$icon = function ($d) {
    return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' . $d . '</svg>';
};
$words = ['up' => 'Up', 'down' => 'Down', 'new' => 'Checking'];
$base = ($https ? 'https://' : 'http://') . preg_replace('/[^A-Za-z0-9.\-:\[\]]/', '', $_SERVER['HTTP_HOST'] ?? 'localhost') . $self;
?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="robots" content="noindex,nofollow">
<?php if ($public) : ?><meta http-equiv="refresh" content="120"><?php endif ?>
<title><?= $public ? e(STATUS_TITLE) : 'Pulse' . ($down ? " · $down down" : ($monitors ? ' · all up' : '')) ?></title>
<link rel="icon" href="data:image/svg+xml,<?= rawurlencode('<svg xmlns="http://www.w3.org/2000/svg" viewBox="-8 -8 116 116"><rect x="-8" y="-8" width="116" height="116" rx="24"/><path fill="#fff" d="M58 2A48 48 0 0 0 58 98C28 80 28 20 58 2Z"/><path fill="#fff" d="M58 15A35 35 0 0 1 58 85C92 71 92 29 58 15Z"/></svg>') ?>">
<style nonce="<?= e($nonce) ?>">
:root{--bg:#fff;--panel:#f6f6f5;--line:#e6e6e3;--ink:#0b0b0b;--soft:#6b6b68;--hover:#ededeb;--on:#0b0b0b;--onink:#fff;--bad:#b42318;color-scheme:light;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
:root[data-theme=dark]{--bg:#0b0b0b;--panel:#121212;--line:#262626;--ink:#f4f4f2;--soft:#9a9a96;--hover:#1d1d1d;--on:#f4f4f2;--onink:#0b0b0b;--bad:#ff8a80;color-scheme:dark}
*{box-sizing:border-box;margin:0;padding:0}
[hidden]{display:none!important}
body{font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--ink);min-height:100vh;min-height:100dvh;display:flex;flex-direction:column}
svg{width:18px;height:18px;flex:none}
button,input,select,textarea{font:inherit;color:inherit}
button,.btn{cursor:pointer;display:inline-flex;align-items:center;justify-content:center;gap:8px;min-height:42px;padding:0 20px;border:1px solid var(--line);border-radius:999px;background:var(--bg);white-space:nowrap;text-decoration:none;color:inherit}
button:hover,.btn:hover{background:var(--hover)}
.primary{background:var(--on)!important;color:var(--onink)!important;border-color:var(--on)!important}
.primary:hover{opacity:.85}
button:disabled{opacity:.4;cursor:default}
button.icon{width:38px;min-height:38px;padding:0;border-color:transparent;background:transparent}
:focus-visible{outline:2px solid var(--ink);outline-offset:2px}
input,select,textarea{width:100%;min-height:42px;padding:8px 14px;border:1px solid var(--line);border-radius:12px;background:var(--bg)}
textarea{resize:vertical;min-height:70px}
.mark{width:22px;height:22px}
.brand{display:flex;align-items:center;gap:10px;font-weight:600;white-space:nowrap}
.brand small{font-weight:400;color:var(--soft)}
header{display:flex;align-items:center;gap:6px;padding:10px 14px;border-bottom:1px solid var(--line)}
header .brand{margin-right:auto}
header form{display:contents}
main{width:100%;max-width:640px;margin:0 auto;padding:36px 16px 60px}
.centre{flex:1;display:flex;flex-direction:column;justify-content:center}
h1{font-size:2rem;letter-spacing:-.035em;line-height:1.15;margin-bottom:8px}
h2{font-size:1.05rem;margin:34px 0 10px}
.lead{color:var(--soft);margin-bottom:22px}
.stack{display:flex;flex-direction:column;gap:12px}
.error{color:var(--bad)}
code{font:13px var(--mono);background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:12px;display:block;overflow-x:auto}
.options{display:grid;grid-template-columns:1fr 1fr;gap:12px}
label{display:flex;flex-direction:column;gap:4px;font-size:.85rem;color:var(--soft)}
label input,label select,label textarea{color:var(--ink);font-size:15px}
.wide{grid-column:1/-1}
label.check{flex-direction:row;align-items:flex-start;gap:10px}
label.check input{width:18px;min-height:18px;height:18px;flex:none;accent-color:var(--on)}
.card{border:1px solid var(--line);border-radius:18px;padding:18px;margin-bottom:12px}
.card .top{display:flex;justify-content:space-between;gap:10px;align-items:baseline}
.card b{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0}
.card p{color:var(--soft);font-size:.9rem}
.row{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}
.row input{flex:1 1 200px;width:auto;font:13px var(--mono)}

:root{--good:#1f9d55;--some:#d99a00}
.status{display:inline-flex;align-items:center;gap:8px;font-size:.9rem}
.status i{width:9px;height:9px;border-radius:50%;background:var(--line);flex:none}
.status.up i{background:var(--good)}
.status.down{color:var(--bad);font-weight:600}
.status.down i{background:var(--bad)}
.banner{border:1px solid var(--line);border-radius:18px;padding:18px 20px;font-size:1.15rem;font-weight:600;margin-bottom:22px}
.hero{display:flex;flex-direction:column;align-items:center;text-align:center;gap:6px;padding:8px 0 30px}
.hero h1{font-size:clamp(1.9rem,6vw,2.9rem);letter-spacing:-.045em;line-height:1.08;margin:0}
.hero p{color:var(--soft)}
.hero .eyebrow{font:600 .75rem var(--mono);text-transform:uppercase;letter-spacing:.16em;margin-top:6px}
.orb{display:grid;place-items:center;width:64px;height:64px;border-radius:50%;background:var(--on);color:var(--onink);margin-bottom:10px}
.orb svg{width:30px;height:30px;stroke-width:2.6}
.hero.up .orb{background:var(--good);color:#fff;box-shadow:0 0 0 10px #1f9d5524}
.hero.down .orb{background:var(--bad);color:var(--bg);box-shadow:0 0 0 10px #b4231824;animation:beat 1.8s ease-in-out infinite}
@keyframes beat{50%{box-shadow:0 0 0 18px #b423180a}}
@media(prefers-reduced-motion:reduce){.orb{animation:none!important}}
.past li{display:flex;gap:14px;flex-wrap:wrap;padding:11px 0;border-bottom:1px solid var(--line);font-size:.93rem}
.past b{flex:1 1 160px}
.past span{color:var(--soft)}
.switch{display:flex;justify-content:space-between;align-items:center;gap:14px;flex-wrap:wrap}
.switch .row{margin:0}
button[data-show][aria-pressed=true]{border-color:var(--good);color:var(--good)}
.bars{display:block;width:100%;height:28px;margin:12px 0 4px}
.bars .none{fill:var(--line)}.bars .good{fill:var(--good)}.bars .some{fill:var(--some)}.bars .bad{fill:var(--bad)}
.card .url{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.card details{margin-top:8px;font-size:.9rem;color:var(--soft)}
.card summary{cursor:pointer}
.head{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;margin:34px 0 10px}
.head h2{margin:0}
@media(max-width:520px){.options{grid-template-columns:1fr}.brand small{display:none}}
</style>
<script nonce="<?= e($nonce) ?>">(function(){var t;try{t=localStorage.getItem('pulse-theme')}catch(e){}document.documentElement.dataset.theme=t||(matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light')})();</script>
</head>
<body>
<header>
  <span class="brand"><?= $mark ?> Pulse <small>by NXG Codes</small></span>
  <button class="icon" id="theme" title="Light or dark" aria-label="Light or dark"><?= $icon('<circle cx="12" cy="12" r="9"/><path d="M12 3v18a9 9 0 0 0 0-18Z" fill="currentColor"/>') ?></button>
  <?php if ($public) : ?><a class="btn" href="<?= e($self) ?>?login">Sign in</a><?php endif ?>
  <?php if ($owner) : ?><form method="post" action="<?= e($self) ?>"><input type="hidden" name="do" value="logout"><input type="hidden" name="csrf" value="<?= e($_SESSION['csrf']) ?>"><button class="icon" title="Sign out" aria-label="Sign out"><?= $icon('<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/>') ?></button></form><?php endif ?>
</header>

<?php if (!$ready) : ?>
<main class="centre stack"><h1>Set a password first</h1><p class="lead">Open this file on your server and fill in the <b>PASSWORD</b> line near the top, with at least 10 characters.</p><code>const PASSWORD = 'choose-a-long-password';</code></main>
<?php elseif ($public) : ?>
<main>
  <div class="hero <?= !$monitors ? '' : ($down ? 'down' : 'up') ?>">
    <span class="orb"><?= $icon($down ? '<path d="M12 7v6M12 17h.01"/>' : '<path d="m6 12.5 4 4 8-9"/>') ?></span>
    <p class="eyebrow"><?= e(STATUS_TITLE) ?></p>
    <h1><?= !$monitors ? 'Nothing is listed yet' : ($down ? e($down === 1 ? 'One service is down' : "$down services are down") : 'All systems are working') ?></h1>
    <?php if ($data['ran']) : ?><p>Checked <?= e(duration(max(1, time() - $data['ran']))) ?> ago</p><?php endif ?>
  </div>
  <?php foreach ($monitors as $m) : ?>
  <div class="card"><div class="top"><b><?= e($m['name']) ?></b><span class="status <?= e($m['state']) ?>"><i></i><?= $words[$m['state']] ?></span></div>
    <?= bars($m['days']) ?><p><?= e(uptime($m['days'])) ?> up over 90 days</p></div>
  <?php endforeach ?>
  <?php
  $past = [];
  foreach ($monitors as $m) {
      foreach ($m['incidents'] as [$from, $to]) {
          $past[] = [$from, $to, $m['name']];
      }
  }
  rsort($past);
  ?>
  <?php if ($monitors) : ?><div class="head"><h2>Recent outages</h2></div>
  <?php if (!$past) : ?><p class="lead">None recorded.</p><?php endif ?>
  <ul class="past"><?php foreach (array_slice($past, 0, 10) as [$from, $to, $name]) : ?><li><b><?= e($name) ?></b><span><?= e(date('j M, H:i', $from)) ?></span><span><?= $to ? 'Fixed after ' . e(duration(max(1, $to - $from))) : 'Ongoing' ?></span></li><?php endforeach ?></ul><?php endif ?>
</main>
<?php elseif (!$storeOk) : ?>
<main class="centre"><h1>Pulse cannot save results</h1><p class="lead">Make the folder that holds this file writable, or set <b>STORE</b> to a folder that is.</p></main>
<?php elseif (!$owner) : ?>
<main class="centre"><form class="stack" method="post" action="<?= e($self) ?>">
  <h1>Know when your site is down</h1>
  <p class="lead">Sign in to see your monitors.</p>
  <input type="hidden" name="do" value="login"><input type="hidden" name="csrf" value="<?= e($_SESSION['csrf']) ?>">
  <input type="password" name="password" placeholder="Password" aria-label="Password" autocomplete="current-password" required autofocus>
  <?php if ($error) : ?><p class="error" role="alert"><?= e($error) ?></p><?php endif ?>
  <button class="primary">Sign in</button>
</form></main>
<?php else : $key = cron_key(); $late = $monitors && $data['ran'] < time() - 900; ?>
<main id="app" data-csrf="<?= e($_SESSION['csrf']) ?>">
  <div class="hero <?= !$monitors ? '' : ($down ? 'down' : 'up') ?>">
    <span class="orb"><?= $icon(!$monitors ? '<path d="M3 12h4l2-6 4 12 2-6h6"/>' : ($down ? '<path d="M12 7v6M12 17h.01"/>' : '<path d="m6 12.5 4 4 8-9"/>')) ?></span>
    <h1><?= !$monitors ? 'Add your first site' : ($down ? e($down === 1 ? 'One site needs you' : "$down sites need you") : (count($monitors) === 1 ? 'Your site is up' : 'All ' . count($monitors) . ' sites are up')) ?></h1>
    <p><?= $monitors ? ($data['ran'] ? 'Last full check ' . e(duration(max(1, time() - $data['ran']))) . ' ago' : 'Not checked on a schedule yet') : 'Pulse tells you when it stops answering.' ?></p>
  </div>
  <form id="make" class="stack">
    <input type="hidden" id="id">
    <input id="url" inputmode="url" placeholder="example.com or tcp://mail.example.com:587" aria-label="Address" autocomplete="off" required>
    <div class="options">
      <label>Name, optional<input id="name" maxlength="60" autocomplete="off"></label>
      <label>Page must contain, optional<input id="word" maxlength="200" autocomplete="off"></label>
      <label class="check wide"><input type="checkbox" id="public"> Show on the public status page (the address is not shown)</label>
    </div>
    <div class="row"><button class="primary" id="save">Add monitor</button><button type="button" id="cancel" hidden>Cancel</button></div>
    <p id="state" class="error" aria-live="polite"></p>
  </form>
  <?php if ($monitors) : ?><div class="head"><h2>Monitors</h2><div class="row"><button id="check">Check now</button></div></div>
  <div class="card switch">
    <div><b>Public page is <?= $data['page'] ? 'on' : 'off' ?></b><p><?= $data['page'] ? 'Anyone can see the sites marked Public. Addresses stay hidden.' : 'Visitors only see the sign-in box.' ?></p></div>
    <div class="row"><?php if ($data['page']) : ?><a class="btn" href="<?= e($self) ?>?status" target="_blank" rel="noopener">View</a><?php endif ?><button id="page" data-on="<?= $data['page'] ? 1 : 0 ?>" class="<?= $data['page'] ? '' : 'primary' ?>">Turn <?= $data['page'] ? 'off' : 'on' ?></button></div>
  </div><?php endif ?>
  <?php foreach ($monitors as $mid => $m) : $up = uptime($m['days']); ?>
  <div class="card" data-id="<?= e($mid) ?>" data-name="<?= e($m['name']) ?>" data-url="<?= e($m['url']) ?>" data-word="<?= e($m['word']) ?>" data-public="<?= $m['public'] ? 1 : 0 ?>">
    <div class="top"><b><?= e($m['name']) ?></b><span class="status <?= e($m['state']) ?>"><i></i><?= $words[$m['state']] ?><?= $m['state'] === 'down' ? ' for ' . e(duration(max(1, time() - $m['since']))) : '' ?></span></div>
    <p class="url"><?= e($m['url']) ?></p>
    <?= bars($m['days']) ?>
    <p><?= $up === '' ? 'No results yet' : e($up) . ' up' ?><?= $m['state'] === 'up' && !$m['why'] ? ' · ' . (int) $m['ms'] . ' ms' : '' ?><?= $m['why'] ? ' · ' . e($m['why']) : '' ?><?= $m['cert'] !== null ? ' · certificate ' . (int) $m['cert'] . ' days' : '' ?></p>
    <?php if ($m['incidents']) : ?><details><summary>Past outages (<?= count($m['incidents']) ?>)</summary><ul><?php foreach (array_slice($m['incidents'], 0, 5) as [$from, $to, $why]) : ?><li><?= e(date('j M, H:i', $from)) ?> · <?= $to ? e(duration(max(1, $to - $from))) : 'ongoing' ?> · <?= e($why) ?></li><?php endforeach ?></ul></details><?php endif ?>
    <div class="row"><button data-show aria-pressed="<?= $m['public'] ? 'true' : 'false' ?>" title="Show on the public page"><?= $m['public'] ? 'Public' : 'Private' ?></button><button data-edit>Edit</button><button data-delete>Delete</button></div>
  </div>
  <?php endforeach ?>
  <div class="card"><b>Run checks automatically</b><p>Add one of these as a cron job every five minutes<?= $late ? '. No check has run in the last 15 minutes.' : '.' ?></p>
    <p><code>*/5 * * * * php <?= e(__FILE__) ?></code></p><p><code>*/5 * * * * curl -fsS "<?= e($base . '?cron=' . $key) ?>"</code></p>
    <p><?= ALERT_EMAIL !== '' ? 'Alerts go to ' . e(ALERT_EMAIL) . '.' : 'Set ALERT_EMAIL in the file to get alerts.' ?></p></div>
</main>
<?php endif ?>

<script nonce="<?= e($nonce) ?>">
'use strict';
(() => {
const $ = id => document.getElementById(id);
$('theme').onclick = () => {
  const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
  document.documentElement.dataset.theme = next;
  try { localStorage.setItem('pulse-theme', next); } catch {}
};
const app = $('app');
if (!app) return;
async function call(api, body) {
  const res = await fetch('?api=' + api, {method: 'POST', body: JSON.stringify(body || {}), headers: {'X-CSRF-Token': app.dataset.csrf, 'Content-Type': 'application/json'}});
  const data = await res.json().catch(() => ({error: 'The server did not answer properly.'}));
  if (!res.ok || data.error) throw new Error(data.error || 'Request failed.');
  return data;
}
const busy = async (button, label, job) => {
  const was = button.textContent;
  button.disabled = true; button.textContent = label; $('state').textContent = '';
  try { await job(); location.reload(); }
  catch (err) { $('state').textContent = err.message; button.disabled = false; button.textContent = was; }
};
$('make').onsubmit = e => {
  e.preventDefault();
  busy($('save'), 'Checking…', () => call('save', {id: $('id').value, url: $('url').value, name: $('name').value, word: $('word').value, public: $('public').checked}));
};
$('cancel').onclick = () => { $('make').reset(); $('id').value = ''; $('save').textContent = 'Add monitor'; $('cancel').hidden = true; };
if ($('page')) $('page').onclick = () => busy($('page'), 'Saving…', () => call('page', {on: $('page').dataset.on !== '1'}));
if ($('check')) $('check').onclick = () => busy($('check'), 'Checking…', () => call('check'));
document.querySelectorAll('.card[data-id]').forEach(card => {
  const d = card.dataset;
  card.querySelector('[data-edit]').onclick = () => {
    $('id').value = d.id; $('url').value = d.url; $('name').value = d.name; $('word').value = d.word; $('public').checked = d.public === '1';
    $('save').textContent = 'Save changes'; $('cancel').hidden = false; window.scrollTo(0, 0); $('url').focus();
  };
  const show = card.querySelector('[data-show]');
  show.onclick = () => busy(show, 'Saving…', () => call('show', {id: d.id, on: d.public !== '1'}));
  let armed;
  card.querySelector('[data-delete]').onclick = async e => {
    if (!armed) { armed = setTimeout(() => { armed = 0; e.target.textContent = 'Delete'; }, 3000); e.target.textContent = 'Delete for good?'; return; }
    try { await call('delete', {id: d.id}); location.reload(); } catch (err) { $('state').textContent = err.message; }
  };
});
})();
</script>
</body>
</html>
