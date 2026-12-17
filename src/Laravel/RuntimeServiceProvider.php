<?php

namespace MopokeHQ\Runtime\Laravel;

use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Support\ServiceProvider;
use MopokeHQ\Runtime\Firewall\Blocked;
use MopokeHQ\Runtime\Firewall\Firewall;

/**
 * Registers mopoke:report and schedules it once a day, at a time spread by
 * host so a fleet does not report in the same minute. Laravel finds this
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

        $schedule = function ($schedule) {
            $config = $this->app['config'];
            if (!filter_var($config->get('mopoke.schedule', true), FILTER_VALIDATE_BOOLEAN) || !$config->get('mopoke.token')) {
                return;
            }
            $schedule->command('mopoke:report')->dailyAt(ReportCommand::dailyTime((string) $config->get('mopoke.host')));
        };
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
