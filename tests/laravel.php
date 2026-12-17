<?php

// The firewall inside a real Laravel HTTP kernel, with no app of its own:
//   php tests/laravel.php /path/to/a/laravel/app/vendor/autoload.php
// It only reads that vendor tree. Skips when no path is given.

if (!isset($argv[1]) || !is_file($argv[1])) {
    echo "skip (give a Laravel vendor/autoload.php)\n";
    exit(0);
}
require $argv[1];
// Prepended, so this checkout wins over a copy of the runtime in that vendor tree.
spl_autoload_register(function ($class) {
    if (strpos($class, 'MopokeHQ\\Runtime\\') === 0) {
        $file = __DIR__ . '/../src/' . str_replace('\\', '/', substr($class, strlen('MopokeHQ\\Runtime\\'))) . '.php';
        if (is_file($file)) {
            require $file;
        }
    }
}, true, true);

use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Route;
use MopokeHQ\Runtime\Firewall\Firewall;
use MopokeHQ\Runtime\Laravel\FirewallMiddleware;

$base = sys_get_temp_dir() . '/mopoke-fw-laravel-' . getmypid();
foreach (['', '/bootstrap/cache', '/storage/framework/cache', '/storage/logs', '/config'] as $d) {
    @mkdir($base . $d, 0777, true);
}
foreach ([
    'APP_KEY' => 'base64:' . base64_encode(random_bytes(32)), 'APP_ENV' => 'testing', 'APP_RUNNING_IN_CONSOLE' => 'false',
    'DB_CONNECTION' => 'sqlite', 'DB_DATABASE' => ':memory:', 'CACHE_STORE' => 'array', 'LOG_CHANNEL' => 'null',
    'MOPOKE_FIREWALL' => 'on',
] as $k => $v) {
    putenv("$k=$v");
    $_ENV[$k] = $_SERVER[$k] = $v;
}

$app = Application::configure(basePath: $base)
    ->withRouting(using: function () {
        Route::get('/orders/{id}', function ($id) {
            return response()->json(DB::select('select * from orders where id = ' . $id));
        });
        Route::get('/search', function (Request $r) {
            return response()->json(DB::select('select * from orders where name = ?', [$r->query('q')]));
        });
        Route::get('/fetch', function (Request $r) {
            return (string) Http::get($r->query('url'))->status();
        });
    })
    ->withProviders([MopokeHQ\Runtime\Laravel\RuntimeServiceProvider::class])
    ->withExceptions(function ($e) {})
    ->create();
$kernel = $app->make(Illuminate\Contracts\Http\Kernel::class);
$app->make(Illuminate\Contracts\Console\Kernel::class)->bootstrap();
DB::statement('create table orders (id integer primary key, name text)');
DB::insert("insert into orders (id, name) values (1, 'shoe'), (2, 'hat')");
Http::fake(['*' => Http::response('ok', 200)]);

$fail = 0;
function ok($cond, $what)
{
    global $fail;
    echo ($cond ? 'ok   ' : 'FAIL ') . $what . PHP_EOL;
    if (!$cond) {
        $fail++;
    }
}
$seen = [];
function call($kernel, $uri, $ua = 'Mozilla/5.0')
{
    global $seen;
    $req = Request::create($uri, 'GET', [], [], [], ['HTTP_USER_AGENT' => $ua, 'REMOTE_ADDR' => '203.0.113.9']);
    $res = $kernel->handle($req);
    $fw = Firewall::current();
    // terminate() would spool and send these; keep them for the asserts.
    $seen = array_merge($seen, $fw->takeEvents()['events']);
    $kernel->terminate($req, $res);
    return $res;
}

$fw = Firewall::current();
ok($fw instanceof Firewall, 'MOPOKE_FIREWALL=on installs the firewall');
$r = call($kernel, '/orders/1');
ok($r->getStatusCode() === 200 && count(json_decode($r->getContent(), true)) === 1, 'a plain id works: ' . $r->getContent());
$r = call($kernel, '/orders/' . rawurlencode('1 OR 1=1'));
ok($r->getStatusCode() === 200 && count(json_decode($r->getContent(), true)) === 2, 'detect mode lets the injection run');
ok(count($seen) === 1 && $seen[0]['kind'] === 'sql_injection' && $seen[0]['source'] === 'params.id' && $seen[0]['route'] === '/orders/{id}' && $seen[0]['operation'] === 'db.sqlite', 'and records it against the route pattern: ' . json_encode($seen[0] ?? null));
$r = call($kernel, '/search?q=' . rawurlencode("x' OR '1'='1"));
ok($r->getStatusCode() === 200 && count($seen) === 1, 'a bound parameter is not an injection');

$fw->setConfig(['mode' => 'block']);
app('cache')->forever(FirewallMiddleware::CONFIG_KEY, ['mode' => 'block', 'bots' => 'block', 'routes' => []]);
$r = call($kernel, '/orders/' . rawurlencode('1 OR 1=1'));
ok($r->getStatusCode() === 403 && trim($r->getContent()) === 'Forbidden.', 'block mode answers 403 before the query runs: ' . $r->getStatusCode());
$r = call($kernel, '/orders/2');
ok($r->getStatusCode() === 200, 'plain requests still work in block mode');
$r = call($kernel, '/fetch?url=' . rawurlencode('http://169.254.169.254/latest/meta-data/'));
ok($r->getStatusCode() === 403, 'SSRF through the HTTP client is blocked: ' . $r->getStatusCode());
$r = call($kernel, '/fetch?url=' . rawurlencode('https://example.com/'));
ok($r->getStatusCode() === 200 && $r->getContent() === '200', 'a public fetch from input works');
$r = call($kernel, '/orders/1', 'sqlmap/1.8');
ok($r->getStatusCode() === 403, 'bots are turned away');

exit($fail ? 1 : 0);
