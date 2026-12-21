<?php

namespace MopokeHQ\Runtime\Laravel;

use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Support\ServiceProvider;
use MopokeHQ\Runtime\Firewall\Blocked;
use MopokeHQ\Runtime\Firewall\Firewall;
use MopokeHQ\Runtime\Reporter;

/**
 * Registers mopoke:report and schedules it once a day, at a time spread by
 * host so a fleet does not report in the same minute, and once more when a
 * long-running scheduler (schedule:work) starts. A Reverb server
 * (reverb:start) reports as it starts and hourly after. Laravel finds this
 * provider through package discovery.
 */
class RuntimeServiceProvider extends ServiceProvider
{
    /** Long-running commands that report as they start. */
    const REPORT_ON_START = ['schedule:work', 'reverb:start'];

    /**
     * How often a Reverb server reports again, in seconds. A pod that
     * outlives a deploy has its earlier report set aside once a new server
     * confirms the deploy, and any report goes stale after a week, so a
     * Reverb pod stuck on an old image must keep saying so.
     */
    const REVERB_REPORT_EVERY = 3600;

    /** The longest Reverb's event loop waits on MopokeHQ, in seconds. */
    const REVERB_REPORT_TIMEOUT = 2;

    public function register()
    {
        $this->mergeConfigFrom(__DIR__ . '/../../config/mopoke.php', 'mopoke');
    }

    public function boot()
    {
        $this->bootFirewall();
        if (!$this->app->runningInConsole()) {
            return;
        }
        $this->commands([ReportCommand::class]);
        $this->publishes([__DIR__ . '/../../config/mopoke.php' => $this->app->configPath('mopoke.php')], 'mopoke-config');

        $scheduled = function () {
            $config = $this->app['config'];
            return filter_var($config->get('mopoke.schedule', true), FILTER_VALIDATE_BOOLEAN) && $config->get('mopoke.token');
        };
        $schedule = function ($schedule) use ($scheduled) {
            if (!$scheduled()) {
                return;
            }
            $schedule->command('mopoke:report')->dailyAt(ReportCommand::dailyTime((string) $this->app['config']->get('mopoke.host')));
        };
        $report = function (array $overrides = []) {
            Reporter::fromEnvironment($overrides + (array) $this->app['config']->get('mopoke', []))->report();
        };
        // A container a deploy starts has a new hostname, so it is a new
        // server to MopokeHQ, which keeps counting what the one it replaced
        // reported until the new one reports. Reporting as the scheduler
        // starts does that within the minute, not at the daily time, which
        // a day of several deploys may never reach. Reverb runs no scheduler,
        // so it reports as it starts and then from its own event loop.
        $this->app['events']->listen('Illuminate\Console\Events\CommandStarting', function ($event) use ($scheduled, $report) {
            if (!in_array($event->command, self::REPORT_ON_START, true) || !$scheduled()) {
                return;
            }
            try {
                $report();
            } catch (\Throwable $e) {
                // reporting never stops the command
            }
            if ($event->command === 'reverb:start') {
                $this->reportFromReverbLoop($report);
            }
        });
        // The scheduler may be resolved before or after this provider boots.
        $this->app->afterResolving(Schedule::class, $schedule);
        if ($this->app->resolved(Schedule::class)) {
            $schedule($this->app->make(Schedule::class));
        }
    }

    /**
     * Reports again on a timer in the event loop reverb:start is about to
     * run (React's global loop, which Reverb runs). The report blocks the
     * loop while it waits, so it waits no longer than
     * REVERB_REPORT_TIMEOUT.
     *
     * The timer goes as the command finishes. React runs a loop that never
     * ran as PHP exits, so a reverb:start that fails before its server
     * starts (a bad option, a port in use) would otherwise wait on this
     * timer for ever, a pod that looks up and serves nothing.
     */
    private function reportFromReverbLoop(callable $report)
    {
        if (!class_exists('React\EventLoop\Loop')) {
            return;
        }
        $timeout = (int) $this->app['config']->get('mopoke.timeout', Reporter::DEFAULT_TIMEOUT);
        $timeout = min(self::REVERB_REPORT_TIMEOUT, $timeout > 0 ? $timeout : Reporter::DEFAULT_TIMEOUT);
        try {
            $loop = \React\EventLoop\Loop::get();
            $timer = $loop->addPeriodicTimer(self::REVERB_REPORT_EVERY, function () use ($report, $timeout) {
                try {
                    $report(['timeout' => $timeout]);
                } catch (\Throwable $e) {
                    // a throw here would stop the websocket server
                }
            });
            $this->app['events']->listen('Illuminate\Console\Events\CommandFinished', function ($event) use ($loop, $timer) {
                if ($event->command === 'reverb:start') {
                    $loop->cancelTimer($timer);
                }
            });
        } catch (\Throwable $e) {
            // Reverb runs without it
        }
    }

    /**
     * The in-app firewall, only with MOPOKE_FIREWALL on (on, or detect to
     * never block). It hooks every database connection before a query
     * runs, the HTTP client before a request goes, and adds its middleware
     * in front of the app. Raw exec(), file and PDO calls outside Laravel's
     * database layer are not hooked; Firewall::shell(), ::path() and ::sql()
     * check those by hand.
     */
    private function bootFirewall()
    {
        $mode = strtolower((string) $this->app['config']->get('mopoke.firewall', ''));
        if (!in_array($mode, ['on', 'true', '1', 'detect'], true)) {
            return;
        }
        try {
            $firewall = new Firewall($mode === 'detect' ? 'detect' : '');
            Firewall::install($firewall);
            $this->app->instance(Firewall::class, $firewall);

            $hooked = [];
            $hook = function ($connection) use ($firewall, &$hooked) {
                $id = spl_object_id($connection);
                if (isset($hooked[$id]) || !method_exists($connection, 'beforeExecuting')) {
                    return;
                }
                $hooked[$id] = true;
                $dialect = in_array($connection->getDriverName(), ['mysql', 'mariadb'], true) ? 'mysql' : 'postgres';
                $operation = 'db.' . $connection->getDriverName();
                $connection->beforeExecuting(function ($query) use ($firewall, $dialect, $operation) {
                    $firewall->checkSQL($operation, (string) $query, $dialect);
                });
            };
            $this->app['events']->listen('Illuminate\Database\Events\ConnectionEstablished', function ($event) use ($hook) {
                $hook($event->connection);
            });
            if ($this->app->resolved('db')) {
                foreach ($this->app['db']->getConnections() as $connection) {
                    $hook($connection);
                }
            }
            $this->app['events']->listen('Illuminate\Routing\Events\RouteMatched', function ($event) use ($firewall) {
                $firewall->setRoute($event->route->uri());
                $firewall->refreshInputs();
            });

            if (class_exists('Illuminate\Http\Client\Factory')) {
                $http = $this->app->make('Illuminate\Http\Client\Factory');
                if (method_exists($http, 'globalRequestMiddleware')) {
                    $http->globalRequestMiddleware(function ($request) use ($firewall) {
                        $firewall->checkURL('http_client', (string) $request->getUri());
                        return $request;
                    });
                }
            }

            $handler = $this->app->make('Illuminate\Contracts\Debug\ExceptionHandler');
            if (method_exists($handler, 'renderable')) {
                $handler->renderable(function (Blocked $e) {
                    return response("Forbidden.\n", 403, ['Content-Type' => 'text/plain; charset=utf-8']);
                });
            }

            $kernel = $this->app->make('Illuminate\Contracts\Http\Kernel');
            if (method_exists($kernel, 'prependMiddleware')) {
                $kernel->prependMiddleware(FirewallMiddleware::class);
            }
        } catch (\Throwable $e) {
            // the app runs without it
        }
    }
}
