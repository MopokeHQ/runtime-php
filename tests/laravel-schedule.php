<?php

// The scheduled check-ins inside a real Laravel console app, with no app of
// its own:
//   php tests/laravel-schedule.php /path/to/a/laravel/app/vendor/autoload.php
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
// With --reverb-fails URL, this is the child the Reverb exit case starts.
$reverbFails = ($argv[2] ?? '') === '--reverb-fails';

use Illuminate\Console\Events\CommandStarting;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Foundation\Application;
use Symfony\Component\Console\Input\ArrayInput;
use Symfony\Component\Console\Output\NullOutput;

$base = sys_get_temp_dir() . '/mopoke-schedule-laravel-' . getmypid();
foreach (['', '/bootstrap/cache', '/storage/framework/cache', '/storage/logs', '/config'] as $d) {
    @mkdir($base . $d, 0777, true);
}
foreach ([
    'APP_KEY' => 'base64:' . base64_encode(random_bytes(32)), 'APP_ENV' => $reverbFails ? 'local' : 'testing', // artisan's command events skip tests
    'DB_CONNECTION' => 'sqlite', 'DB_DATABASE' => ':memory:', 'CACHE_STORE' => 'array', 'LOG_CHANNEL' => 'null',
] as $k => $v) {
    putenv("$k=$v");
    $_ENV[$k] = $_SERVER[$k] = $v;
}

if ($reverbFails) {
    // artisan reverb:start with an option it doesn't know, as a pod with a
    // bad command line runs it: it fails before its server starts.
    $app = Application::configure(basePath: $base)
        ->withProviders([MopokeHQ\Runtime\Laravel\RuntimeServiceProvider::class, Laravel\Reverb\ReverbServiceProvider::class])
        ->withExceptions(function ($e) {})
        ->create();
    $kernel = $app->make(Illuminate\Contracts\Console\Kernel::class);
    $kernel->bootstrap();
    config(['mopoke.url' => $argv[3], 'mopoke.token' => 'mpk_good', 'mopoke.environment' => 'production',
        'mopoke.project' => 'agency/shop', 'mopoke.host' => 'reverb-5d8e']);
    $kernel->handle(new Symfony\Component\Console\Input\ArgvInput(['artisan', 'reverb:start', '--no-such-option']), new NullOutput());
    exit(0);
}

// A stand-in for MopokeHQ, so nothing here can reach the real one.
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

$app = Application::configure(basePath: $base)
    ->withProviders([MopokeHQ\Runtime\Laravel\RuntimeServiceProvider::class])
    ->withExceptions(function ($e) {})
    ->create();
$app->make(Illuminate\Contracts\Console\Kernel::class)->bootstrap();
config(['mopoke.url' => 'http://127.0.0.1:' . $port, 'mopoke.token' => 'mpk_good', 'mopoke.environment' => 'production',
    'mopoke.project' => 'agency/shop', 'mopoke.host' => 'scheduler-7f9c']);

$fail = 0;
function ok($cond, $what)
{
    global $fail;
    echo ($cond ? 'ok   ' : 'FAIL ') . $what . PHP_EOL;
    if (!$cond) {
        $fail++;
    }
}
// starting dispatches what artisan does as a command starts, and returns
// the check-in the stand-in got, if any.
function starting($app, $record, $command)
{
    file_put_contents($record, '');
    $app['events']->dispatch(new CommandStarting($command, new ArrayInput([]), new NullOutput()));
    return json_decode((string) file_get_contents($record), true);
}

// Reverb's loop, as reverb:start would run it: this one only records the
// timers it is given. React's own would run itself at exit, timers and all.
$timers = [];
$react = class_exists('React\EventLoop\Loop');
if ($react) {
    React\EventLoop\Loop::set(new class($timers) implements React\EventLoop\LoopInterface {
        private $timers;
        public function __construct(array &$timers) { $this->timers = &$timers; }
        public function addReadStream($stream, $listener) {}
        public function addWriteStream($stream, $listener) {}
        public function removeReadStream($stream) {}
        public function removeWriteStream($stream) {}
        public function addTimer($interval, $callback) { return new React\EventLoop\Timer\Timer($interval, $callback); }
        public function addPeriodicTimer($interval, $callback)
        {
            $this->timers[] = [$interval, $callback];
            return new React\EventLoop\Timer\Timer($interval, $callback, true);
        }
        public function cancelTimer(React\EventLoop\TimerInterface $timer) {}
        public function futureTick($listener) {}
        public function addSignal($signal, $listener) {}
        public function removeSignal($signal, $listener) {}
        public function run() {}
        public function stop() {}
    });
}
// tick runs the loop's one timer, and returns the check-in the stand-in got.
function tick($timers, $record)
{
    if (!isset($timers[0])) {
        return null;
    }
    file_put_contents($record, '');
    ($timers[0][1])();
    return json_decode((string) file_get_contents($record), true);
}

$daily = array_values(array_filter($app->make(Schedule::class)->events(), function ($e) {
    return strpos((string) $e->command, 'mopoke:report') !== false;
}));
ok(count($daily) === 1 && preg_match('/^\d+ [2-5] \* \* \*$/', $daily[0]->expression), 'mopoke:report is scheduled daily: ' . ($daily[0]->expression ?? 'none'));

$seen = starting($app, $record, 'schedule:work');
ok(is_array($seen) && $seen['path'] === '/api/v1/ingest/runtime' && $seen['body']['host_label'] === 'scheduler-7f9c'
    && $seen['body']['runtime']['php'] === PHP_VERSION, 'schedule:work starting reports: ' . json_encode($seen['body']['host_label'] ?? null));
ok($timers === [], 'and leaves the event loop alone');
ok(starting($app, $record, 'schedule:run') === null, 'schedule:run (each minute) does not');
ok(starting($app, $record, 'queue:work') === null, 'nor does any other command');

$seen = starting($app, $record, 'reverb:start');
ok(is_array($seen) && $seen['path'] === '/api/v1/ingest/runtime' && $seen['body']['runtime']['php'] === PHP_VERSION,
    'reverb:start starting reports');
if ($react) {
    ok(count($timers) === 1 && $timers[0][0] === 3600, 'and puts an hourly report on Reverb\'s loop: ' . json_encode(array_column($timers, 0)));
    $again = tick($timers, $record);
    ok(is_array($again) && $again['body']['host_label'] === 'scheduler-7f9c' && $again['body']['runtime']['php'] === PHP_VERSION,
        'which reports again');

    // A MopokeHQ that takes the connection and never answers holds the
    // loop, and every websocket on it, only for the capped timeout.
    $hang = stream_socket_server('tcp://127.0.0.1:0');
    $url = config('mopoke.url');
    config(['mopoke.url' => 'http://' . stream_socket_get_name($hang, false)]);
    $started = microtime(true);
    tick($timers, $record);
    $held = microtime(true) - $started;
    ok($held < 4, sprintf('MopokeHQ hanging holds Reverb\'s loop %.1fs, not the 5s default', $held));
    config(['mopoke.url' => $url]);
    fclose($hang);

    if (class_exists('Laravel\Reverb\ReverbServiceProvider')) {
        // React runs a loop that never ran as PHP exits, timers and all.
        file_put_contents($record, '');
        $child = proc_open(
            [PHP_BINARY, __FILE__, $argv[1], '--reverb-fails', 'http://127.0.0.1:' . $port],
            [0 => ['pipe', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']],
            $childPipes
        );
        $started = microtime(true);
        while (($status = proc_get_status($child))['running'] && microtime(true) - $started < 15) {
            usleep(50000);
        }
        if ($status['running']) {
            proc_terminate($child, 9);
        }
        proc_close($child);
        $seen = json_decode((string) file_get_contents($record), true);
        ok(is_array($seen) && $seen['body']['host_label'] === 'reverb-5d8e', 'a real reverb:start reports as it starts');
        ok(!$status['running'], sprintf('and, failing before its server starts, still exits (%.1fs)', microtime(true) - $started));
    } else {
        echo "skip a real reverb:start (no laravel/reverb in that vendor tree)\n";
    }
} else {
    echo "skip Reverb's loop (no react/event-loop in that vendor tree)\n";
}
$timers = [];
config(['mopoke.schedule' => false]);
ok(starting($app, $record, 'schedule:work') === null, 'MOPOKE_SCHEDULE=false turns it off');
ok(starting($app, $record, 'reverb:start') === null && $timers === [], 'Reverb\'s reports too, timer and all');
config(['mopoke.schedule' => true, 'mopoke.token' => '']);
ok(starting($app, $record, 'schedule:work') === null, 'and so does no token');
config(['mopoke.token' => 'mpk_good', 'mopoke.url' => 'http://127.0.0.1:1', 'mopoke.timeout' => 1]);
$started = microtime(true);
starting($app, $record, 'schedule:work');
ok(microtime(true) - $started < 7, 'MopokeHQ not answering does not stop the scheduler');

proc_terminate($server);
proc_close($server);
unlink($record);
exit($fail ? 1 : 0);
