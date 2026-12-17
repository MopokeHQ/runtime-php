<?php

// Tests for the runtime reporter, with no test framework so they run
// anywhere PHP does: php tests/run.php

require __DIR__ . '/../src/Reporter.php';

use MopokeHQ\Runtime\Reporter;

$failures = 0;
function check($ok, $what)
{
    global $failures;
    echo ($ok ? 'ok   ' : 'FAIL ') . $what . PHP_EOL;
    if (!$ok) {
        $failures++;
    }
}

// collect: what this runtime is.
$runtime = Reporter::collect();
check($runtime['php'] === PHP_VERSION, 'collect reports PHP_VERSION');
check($runtime['os'] !== '', 'collect reports the OS: ' . $runtime['os']);
check(count($runtime['extensions']) > 0 && in_array('core ' . PHP_VERSION, $runtime['extensions'], true), 'collect lists extensions with versions');
$sorted = $runtime['extensions'];
sort($sorted);
check($sorted === $runtime['extensions'], 'extensions are sorted');
if (extension_loaded('openssl')) {
    $openssl = preg_grep('/^openssl /', $runtime['extensions']);
    check(count($openssl) === 1 && preg_match('/^openssl \d+\.\d+/', reset($openssl)), 'openssl carries its library version: ' . reset($openssl));
}

// payload: the shape the API takes.
$reporter = new Reporter(['url' => 'http://example.test', 'token' => 'mpk_x', 'environment' => 'production', 'project' => '/agency/shop/', 'subpath' => 'apps/api', 'host' => 'web-1']);
$p = $reporter->payload();
check($p['source'] === ['path' => 'agency/shop', 'subpath' => 'apps/api'], 'payload names the project and subpath');
check($p['environment'] === 'production' && $p['host_label'] === 'web-1', 'payload names the environment and host');
check($p['runtime']['php'] === PHP_VERSION && preg_match('/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/', $p['reported_at']), 'payload carries the runtime and a UTC time');

// fromEnvironment: environment variables, overridden by non-empty config.
putenv('MOPOKE_URL=http://from-env.test');
putenv('MOPOKE_TOKEN=mpk_env');
putenv('MOPOKE_ENV=staging');
putenv('MOPOKE_PROJECT=agency/env');
$p = Reporter::fromEnvironment(['environment' => 'production', 'project' => null])->payload();
check($p['environment'] === 'production' && $p['source']['path'] === 'agency/env', 'config overrides the environment, empty values do not');
check($p['host_label'] === gethostname(), 'host defaults to the hostname');
foreach (['MOPOKE_URL', 'MOPOKE_TOKEN', 'MOPOKE_ENV', 'MOPOKE_PROJECT'] as $name) {
    putenv($name);
}

// report never throws: missing settings, nothing listening.
$r = (new Reporter(['url' => 'http://127.0.0.1:1']))->report();
check(!$r['ok'] && strpos($r['error'], 'MOPOKE_TOKEN') !== false, 'missing settings are reported, not thrown: ' . $r['error']);
$started = microtime(true);
$r = (new Reporter(['url' => 'http://127.0.0.1:1', 'token' => 'mpk_secret_value', 'environment' => 'production', 'project' => 'a/b', 'timeout' => 2]))->report();
check(!$r['ok'] && $r['status'] === 0, 'nothing listening is reported, not thrown: ' . $r['error']);
check(microtime(true) - $started < 5, 'and gives up quickly');
check(strpos(json_encode($r), 'mpk_secret_value') === false, 'the token is never in the outcome');

// A round trip against a stand-in for MopokeHQ.
$record = tempnam(sys_get_temp_dir(), 'mopoke');
$port = 20000 + mt_rand(0, 20000);
$server = proc_open(
    [PHP_BINARY, '-S', '127.0.0.1:' . $port, __DIR__ . '/server.php'],
    [0 => ['pipe', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']],
    $pipes,
    null,
    ['MOPOKE_TEST_RECORD' => $record]
);
for ($i = 0; $i < 50 && !@fsockopen('127.0.0.1', $port); $i++) {
    usleep(100000);
}
$base = ['url' => 'http://127.0.0.1:' . $port . '/', 'environment' => 'production', 'project' => 'agency/shop', 'host' => 'web-1'];
$r = (new Reporter($base + ['token' => 'mpk_good']))->report();
$seen = json_decode((string) file_get_contents($record), true);
check($r['ok'] && $r['status'] === 201, 'reports to MopokeHQ');
check($seen['method'] === 'POST' && $seen['path'] === '/api/v1/ingest/runtime', 'posts to /api/v1/ingest/runtime');
check($seen['authorization'] === 'Bearer mpk_good' && strpos($seen['content_type'], 'application/json') === 0, 'with the token and JSON');
check($seen['body']['runtime']['php'] === PHP_VERSION && $seen['body']['source']['path'] === 'agency/shop', 'with the check-in');
$r = (new Reporter($base + ['token' => 'mpk_bad']))->report();
check(!$r['ok'] && $r['status'] === 401 && strpos($r['error'], 'unknown or was revoked') !== false, 'a refusal carries MopokeHQ\'s message: ' . $r['error']);
// Without curl, PHP streams do the same.
$r = (new Reporter($base + ['token' => 'mpk_good', 'transport' => 'stream']))->report();
$seen = json_decode((string) file_get_contents($record), true);
check($r['ok'] && $r['status'] === 201 && $seen['authorization'] === 'Bearer mpk_good', 'reports over PHP streams without curl');
$r = (new Reporter($base + ['token' => 'mpk_bad', 'transport' => 'stream']))->report();
check(!$r['ok'] && $r['status'] === 401, 'and reads a refusal over streams');
$r = (new Reporter(['url' => 'http://127.0.0.1:1', 'token' => 'mpk_x', 'environment' => 'production', 'project' => 'a/b', 'transport' => 'stream', 'timeout' => 2]))->report();
check(!$r['ok'] && $r['status'] === 0, 'and nothing listening over streams: ' . $r['error']);

// The mopoke-report command, as cron runs it. The stand-in's address is always
// set, so it can never fall back to the real MopokeHQ.
function command(array $args, array $env)
{
    $process = proc_open(
        array_merge([PHP_BINARY, __DIR__ . '/../bin/mopoke-report'], $args),
        [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
        $pipes,
        null,
        $env
    );
    $out = stream_get_contents($pipes[1]);
    $err = stream_get_contents($pipes[2]);
    return [proc_close($process), $out, $err];
}
$env = ['MOPOKE_URL' => 'http://127.0.0.1:' . $port, 'MOPOKE_ENV' => 'production', 'MOPOKE_PROJECT' => 'agency/shop', 'MOPOKE_HOST' => 'web-1'];
list($code, $out) = command(['--dry-run'], $env);
$p = json_decode($out, true);
check($code === 0 && $p['environment'] === 'production' && $p['host_label'] === 'web-1', 'mopoke-report --dry-run prints the check-in');
list($code, $out, $err) = command([], $env + ['MOPOKE_TOKEN' => 'mpk_good']);
check($code === 0 && strpos($out, 'Reported PHP ' . PHP_VERSION) === 0, 'mopoke-report reports: ' . trim($out . $err));
list($code, $out, $err) = command([], $env + ['MOPOKE_TOKEN' => 'mpk_bad']);
check($code === 1 && strpos($err, '401') !== false, 'and exits 1 when it could not: ' . trim($err));
list($code, $out, $err) = command(['--nope'], $env);
check($code === 2 && strpos($err, 'unknown option --nope') !== false, 'and refuses an unknown option');
proc_terminate($server);
proc_close($server);
unlink($record);

echo $failures ? "\n$failures failed\n" : "\nall passed\n";
exit($failures ? 1 : 0);
