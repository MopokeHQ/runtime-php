<?php

namespace MopokeHQ\Runtime\Laravel;

use Closure;
use Illuminate\Contracts\Cache\Repository as Cache;
use Illuminate\Contracts\Config\Repository as Config;
use MopokeHQ\Runtime\Firewall\Client;
use MopokeHQ\Runtime\Firewall\Firewall;

/**
 * The firewall's global middleware. Before the app runs it tells the
 * firewall about the request and applies bot and rate-limit rules; after
 * the response has gone (terminate) it hands what it saw to MopokeHQ, at
 * most every 10 seconds per app (and checks in once a minute when there's
 * nothing to send), and refreshes the settings once a minute.
 * Settings and the spool live in the app's cache store.
 */
class FirewallMiddleware
{
    const CONFIG_KEY = 'mopoke.firewall.config';
    const SPOOL_KEY = 'mopoke.firewall.spool';

    private $firewall;
    private $cache;
    private $config;

    public function __construct(Firewall $firewall, Cache $cache, Config $config)
    {
        $this->firewall = $firewall;
        $this->cache = $cache;
        $this->config = $config;
    }

    public function handle($request, Closure $next)
    {
        try {
            $settings = $this->cache->get(self::CONFIG_KEY);
            if (is_array($settings)) {
                $this->firewall->setConfig($settings);
            }
            $this->firewall->beginRequest(
                $request->method(),
                '/' . ltrim($request->path(), '/'),
                (string) $request->ip(),
                (string) $request->userAgent(),
                function () use ($request) {
                    return self::inputs($request);
                }
            );
            $cache = $this->cache;
            $status = $this->firewall->guard(function ($key, $window) use ($cache) {
                $k = 'mopoke.firewall.rl.' . sha1($key) . '.' . intdiv(time(), $window);
                $cache->add($k, 0, $window + 1);
                return (int) $cache->increment($k);
            });
            if ($status) {
                return response($status === 429 ? "Too many requests. Try again shortly.\n" : "Forbidden.\n", $status, ['Content-Type' => 'text/plain; charset=utf-8']);
            }
        } catch (\Throwable $e) {
            // fail open
        }
        return $next($request);
    }

    /** inputs: the request's query, body, route parameters (as sent) and cookies. */
    public static function inputs($request)
    {
        $body = $request->request->all();
        if ($request->isJson()) {
            $json = $request->json()->all();
            if (is_array($json)) {
                $body = $body + $json;
            }
        }
        $params = [];
        $route = $request->route();
        if (is_object($route)) {
            $params = method_exists($route, 'originalParameters') ? $route->originalParameters() : $route->parameters();
        }
        return ['query' => $request->query->all(), 'body' => $body, 'params' => $params, 'cookies' => $request->cookies->all()];
    }

    public function terminate($request, $response)
    {
        try {
            $taken = $this->firewall->takeEvents();
            $this->firewall->endRequest();
            // One request in ten adds its counters, times ten: cheap, and
            // close enough to show the firewall is live and what it costs.
            // Health checks never count.
            $health = Firewall::healthCheck($request->method(), '/' . ltrim($request->path(), '/'), (string) $request->userAgent());
            $sample = !$health && mt_rand(1, 10) === 1;
            if ($taken['events'] || $taken['dropped'] || $sample) {
                $spool = $this->cache->get(self::SPOOL_KEY);
                $spool = is_array($spool) ? $spool : ['events' => [], 'requests' => 0, 'checks' => 0, 'check_us' => 0, 'dropped' => 0];
                foreach ($taken['events'] as $e) {
                    $key = implode("\0", [$e['kind'], $e['blocked'] ? 1 : 0, $e['method'], $e['route'], $e['source'], $e['operation']]);
                    if (isset($spool['events'][$key])) {
                        $spool['events'][$key]['count'] += $e['count'];
                        $spool['events'][$key]['last_at'] = $e['last_at'];
                    } elseif (count($spool['events']) < Firewall::MAX_EVENTS) {
                        $spool['events'][$key] = $e;
                    } else {
                        $spool['dropped']++;
                    }
                }
                $spool['dropped'] += $taken['dropped'];
                if ($sample) {
                    $spool['requests'] += 10;
                    $spool['checks'] += 10 * $taken['checks'];
                    $spool['check_us'] += 10 * $taken['check_us'];
                }
                $this->cache->put(self::SPOOL_KEY, $spool, 3600);
            }
            $client = $this->client();
            if (!$client) {
                return;
            }
            if ($this->cache->add('mopoke.firewall.config_fresh', 1, 60)) {
                $c = $client->config($this->project(), $this->subpath(), (string) $this->config->get('mopoke.environment'));
                if (is_array($c)) {
                    $this->cache->forever(self::CONFIG_KEY, $c);
                }
            }
            if ($this->cache->add('mopoke.firewall.flushing', 1, 10)) {
                $spool = $this->cache->pull(self::SPOOL_KEY);
                $due = is_array($spool) && ($spool['events'] || $spool['requests']);
                // With nothing to send, still check in once a minute, so an
                // app that only gets health checks shows as reporting.
                if (!$due && $this->cache->add('mopoke.firewall.heartbeat', 1, 60)) {
                    $spool = ['events' => [], 'requests' => 0, 'checks' => 0, 'check_us' => 0, 'dropped' => is_array($spool) ? $spool['dropped'] : 0];
                    $due = true;
                }
                if ($due) {
                    $client->report([
                        'source' => ['path' => $this->project(), 'subpath' => $this->subpath()],
                        'environment' => (string) $this->config->get('mopoke.environment'),
                        'host_label' => (string) ($this->config->get('mopoke.host') ?: gethostname()),
                        'mode' => $this->firewall->effectiveMode(),
                        'agent' => 'php ' . PHP_VERSION . ', firewall ' . Client::VERSION,
                        'stats' => ['requests' => $spool['requests'], 'checks' => $spool['checks'], 'check_us' => $spool['check_us'], 'dropped' => $spool['dropped']],
                        'events' => array_values($spool['events']),
                    ]);
                }
            }
        } catch (\Throwable $e) {
            // reporting never reaches the app
        }
    }

    private function client()
    {
        $c = new Client((string) $this->config->get('mopoke.url'), (string) $this->config->get('mopoke.token'));
        return $c->configured() && $this->project() !== '' ? $c : null;
    }

    private function project()
    {
        return trim((string) $this->config->get('mopoke.project'), '/');
    }

    private function subpath()
    {
        return trim((string) $this->config->get('mopoke.subpath'), '/');
    }
}
