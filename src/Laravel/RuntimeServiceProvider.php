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
 * long-running scheduler (schedule:work) starts. Laravel finds this
 * provider through package discovery.
 */
class RuntimeServiceProvider extends ServiceProvider
{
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
        // A container a deploy starts has a new hostname, so it is a new
        // server to MopokeHQ, which keeps counting what the one it replaced
        // reported until the new one reports. Reporting as the scheduler
        // starts does that within the minute, not at the daily time, which
        // a day of several deploys may never reach.
        $this->app['events']->listen('Illuminate\Console\Events\CommandStarting', function ($event) use ($scheduled) {
            if ($event->command !== 'schedule:work' || !$scheduled()) {
                return;
            }
            try {
                Reporter::fromEnvironment((array) $this->app['config']->get('mopoke', []))->report();
            } catch (\Throwable $e) {
                // reporting never stops the scheduler
            }
        });
        // The scheduler may be resolved before or after this provider boots.
        $this->app->afterResolving(Schedule::class, $schedule);
        if ($this->app->resolved(Schedule::class)) {
            $schedule($this->app->make(Schedule::class));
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
