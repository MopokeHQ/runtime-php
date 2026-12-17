<?php

// The PHP firewall core without a framework: php tests/firewall-core.php

foreach (['Detect', 'Blocked', 'Firewall', 'Client'] as $c) {
    require __DIR__ . "/../src/Firewall/$c.php";
}

use MopokeHQ\Runtime\Firewall\Blocked;
use MopokeHQ\Runtime\Firewall\Client;
use MopokeHQ\Runtime\Firewall\Firewall;

$fail = 0;
function ok($cond, $what)
{
    global $fail;
    echo ($cond ? 'ok   ' : 'FAIL ') . $what . PHP_EOL;
    if (!$cond) {
        $fail++;
    }
}
function req(Firewall $fw, array $inputs, $path = '/orders', $ua = 'Mozilla/5.0', $ip = '203.0.113.9')
{
    $fw->beginRequest('GET', $path, $ip, $ua, function () use ($inputs) {
        return $inputs;
    });
}

$fw = new Firewall();
req($fw, ['query' => ['id' => '1 OR 1=1', 'q' => 'shoes']]);
$fw->checkSQL('db.pgsql', 'select * from orders where id = 1 OR 1=1');
$fw->checkSQL('db.pgsql', "select * from items where name = 'shoes'");
$t = $fw->takeEvents();
ok(count($t['events']) === 1 && $t['events'][0]['kind'] === 'sql_injection' && $t['events'][0]['source'] === 'query.id' && !$t['events'][0]['blocked'], 'detect mode records the injection, not the plain search');
ok($t['checks'] === 2, 'both queries were checked');

$fw->setConfig(['mode' => 'block']);
$threw = false;
try {
    $fw->checkSQL('db.pgsql', 'select * from orders where id = 1 OR 1=1');
} catch (Blocked $e) {
    $threw = $e->kind === 'sql_injection';
}
ok($threw, 'block mode throws Blocked');

$fw->setConfig(['mode' => 'block', 'routes' => [['method' => 'GET', 'path' => '/orders', 'mode' => 'detect']]]);
$threw = false;
try {
    $fw->checkSQL('db.pgsql', 'select * from orders where id = 1 OR 1=1');
} catch (Blocked $e) {
    $threw = true;
}
ok(!$threw, 'a detect route under a blocking app does not throw');

$det = new Firewall('detect');
$det->setConfig(['mode' => 'block']);
req($det, ['query' => ['id' => '1 OR 1=1']]);
$threw = false;
try {
    $det->checkSQL('db.pgsql', 'select * from t where id = 1 OR 1=1');
} catch (Blocked $e) {
    $threw = true;
}
ok(!$threw, 'MOPOKE_FIREWALL=detect never blocks');

$fw->setConfig(['mode' => 'detect', 'bots' => 'block']);
req($fw, [], '/', 'sqlmap/1.8');
ok($fw->guard(function () { return 1; }) === 403, 'scanner bots are turned away');
req($fw, [], '/', 'MopokeHQ external scan (+https://mopokehq.com/scanner) nuclei');
ok($fw->guard(function () { return 1; }) === 0, "MopokeHQ's own scanner is not");

$fw->setConfig(['mode' => 'block', 'routes' => [['method' => 'POST', 'path' => '/login', 'rate_limit' => ['max' => 2, 'window_seconds' => 60]]]]);
$counts = [];
$codes = [];
for ($i = 0; $i < 4; $i++) {
    $fw->beginRequest('POST', '/login', '203.0.113.9', 'Mozilla/5.0', function () { return []; });
    $codes[] = $fw->guard(function ($key) use (&$counts) {
        return $counts[$key] = (isset($counts[$key]) ? $counts[$key] : 0) + 1;
    });
}
ok($codes === [0, 0, 429, 429], 'rate limits answer 429 past the limit: ' . implode(',', $codes));

$t = $fw->takeEvents();
$limited = array_values(array_filter($t['events'], function ($e) { return $e['kind'] === 'rate_limited'; }));
ok(count($limited) === 1 && $limited[0]['count'] === 2 && $limited[0]['blocked'], 'the two refusals are one event counted twice');

$fw->setConfig(['mode' => 'detect']);
req($fw, ['query' => ['f' => '../../../../etc/passwd'], 'cookies' => ['s' => "x' OR 1=1 --"]], '/files/12345');
$fw->checkPath('fs', '/etc/passwd');
$fw->checkSQL('db.pgsql', "select * from s where id = 'x' OR 1=1 --'");
$t = $fw->takeEvents();
ok(count($t['events']) === 2 && $t['events'][0]['route'] === '/files/:id', 'ids fold out of the route');
ok($t['events'][1]['source'] === 'cookies.s' && $t['events'][1]['payload'] === '', 'cookie values are never sent');

$fw->setConfig(['mode' => 'block']);
req($fw, ['query' => ['url' => 'http://169.254.169.254/latest/meta-data/']]);
$threw = false;
try {
    $fw->checkURL('http_client', 'http://169.254.169.254/latest/meta-data/');
} catch (Blocked $e) {
    $threw = $e->kind === 'ssrf';
}
ok($threw, 'SSRF to cloud metadata from input is blocked');
req($fw, ['query' => ['url' => 'https://example.com/']]);
$fw->checkURL('http_client', 'http://10.0.0.5/internal');
ok(true, 'an internal call the input did not name passes');

// A payload clipped mid-character, or attack input that isn't UTF-8, must
// not lose the whole report.
$fw = new Firewall();
req($fw, ['query' => ['q' => 'a' . str_repeat('é', 150) . "' OR 1=1 --"]]);
$fw->checkSQL('db.pgsql', "select * from t where name = 'a" . str_repeat('é', 150) . "' OR 1=1 --'");
req($fw, ['query' => ['name' => "\xff\xfe' OR 1=1 --"]]);
$fw->checkSQL('db.pgsql', "select * from t where name = '\xff\xfe' OR 1=1 --'");
$taken = $fw->takeEvents();
$json = Client::encode(['environment' => 'production', 'events' => $taken['events']]);
$back = json_decode($json, true);
ok(count($taken['events']) === 2 && json_encode($taken['events']) === false && is_array($back) && count($back['events']) === 2, 'a report with clipped or invalid UTF-8 still encodes');

// Health checks are spotted so they aren't counted as requests.
ok(Firewall::healthCheck('GET', '/anything', 'kube-probe/1.34'), 'a kube-probe request is a health check');
ok(Firewall::healthCheck('GET', '/readyz', 'curl/8.0') && Firewall::healthCheck('HEAD', '/health/', '') && Firewall::healthCheck('get', '/up?x=1', 'Mozilla/5.0'), 'usual health routes are health checks');
ok(!Firewall::healthCheck('GET', '/healthy', 'Mozilla/5.0') && !Firewall::healthCheck('POST', '/health', 'kube-probe/1.34') && !Firewall::healthCheck('GET', '/', 'Mozilla/5.0 kube-probe'), 'other routes, methods and agents are not');

exit($fail ? 1 : 0);
