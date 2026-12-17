<?php

// The shared corpus against the PHP detectors: php tests/firewall-detect.php

require __DIR__ . '/../src/Firewall/Detect.php';

use MopokeHQ\Runtime\Firewall\Detect;

$corpus = json_decode(file_get_contents(__DIR__ . '/../../firewall-corpus.json'), true);
$fail = 0;
$run = function ($group, $got, $case) use (&$fail) {
    if ($got !== $case['attack']) {
        $fail++;
        echo "FAIL $group: {$case['name']} (got " . var_export($got, true) . ")\n";
    }
};
foreach ($corpus['sql'] as $c) {
    $run('sql', Detect::sqlInjection($c['query'], $c['input'], isset($c['dialect']) ? $c['dialect'] : 'postgres'), $c);
}
foreach ($corpus['shell'] as $c) {
    $run('shell', Detect::shellInjection($c['command'], $c['input']), $c);
}
foreach ($corpus['path'] as $c) {
    $run('path', Detect::pathTraversal($c['path'], $c['input']), $c);
}
foreach ($corpus['ssrf'] as $c) {
    $run('ssrf', Detect::ssrf($c['url'], $c['resolved'], $c['input']), $c);
}
foreach (['127.0.0.1', '10.1.2.3', '172.20.0.1', '192.168.0.1', '169.254.169.254', '::1', 'fd00::1', 'fe80::1%en0', '::ffff:10.0.0.1', '::ffff:a00:1', '0.0.0.0', '100.100.100.200'] as $ip) {
    if (!Detect::internalAddress($ip)) {
        $fail++;
        echo "FAIL internal $ip\n";
    }
}
foreach (['8.8.8.8', '172.32.0.1', '2606:4700::1111', 'example.com', ''] as $ip) {
    if (Detect::internalAddress($ip)) {
        $fail++;
        echo "FAIL public $ip\n";
    }
}
$total = count($corpus['sql']) + count($corpus['shell']) + count($corpus['path']) + count($corpus['ssrf']);
echo $fail ? "$fail failed\n" : "ok   $total corpus cases and 17 addresses\n";
exit($fail ? 1 : 0);
