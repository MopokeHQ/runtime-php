<?php

namespace MopokeHQ\Runtime\Firewall;

/**
 * The in-app firewall's core, framework-free. A framework adapter (see
 * Laravel\FirewallMiddleware) tells it about the current request and calls
 * check() at the places attacks land; this decides whether the request's
 * input changed the query, command, path or address, records it, and in
 * block mode throws Blocked.
 *
 * It fails open: any fault in here lets the call through. Only a deliberate
 * block throws, never in detect mode.
 */
class Firewall
{
    const SCANNER_IP = '115.186.255.201';
    const SCANNER_AGENT = 'MopokeHQ external scan';
    const BOTS = '/sqlmap|nikto|nuclei|masscan|zgrab|wpscan|acunetix|nessus|dirbuster|gobuster|ffuf|feroxbuster|nmap scripting|hydra|havij|openvas|wfuzz|commix|xsstrike/i';
    // Health checks: the orchestrator's probes and load balancer checks.
    // They still pass through the firewall, but they aren't counted as
    // requests, or a quiet app's numbers are all probes.
    const HEALTH_AGENTS = '#^(kube-probe|ELB-HealthChecker|GoogleHC|Consul Health Check|Envoy/HC)\b#i';
    const HEALTH_PATHS = ['/health', '/healthz', '/livez', '/readyz', '/up', '/ping', '/api/health'];
    const MAX_INPUTS = 500;
    const MAX_EVENTS = 200;

    /** @var string '' (follow MopokeHQ) or 'detect' (never block) */
    private $envMode;
    /** @var array{mode: string, bots: string, routes: array} */
    private $config = ['mode' => 'detect', 'bots' => 'off', 'routes' => []];
    /** @var array|null method, route, path, ip, user_agent, exempt, inputs (callable) */
    private $request;
    /** @var array|null */
    private $inputs;
    /** @var array<string, array> */
    private $events = [];
    private $dropped = 0;
    private $checks = 0;
    private $checkMicros = 0.0;

    /** @var Firewall|null the installed firewall, for the static helpers */
    private static $current;

    public static function install(Firewall $f)
    {
        self::$current = $f;
    }

    /** current: the installed firewall, or null when it is off. */
    public static function current()
    {
        return self::$current;
    }

    /** shell, path, sql: check a call the hooks can't see. No-ops when the firewall is off. */
    public static function shell($command)
    {
        if (self::$current) {
            self::$current->checkShell('app', (string) $command);
        }
    }

    public static function path($path)
    {
        if (self::$current) {
            self::$current->checkPath('app', (string) $path);
        }
    }

    public static function sql($query, $dialect = 'postgres')
    {
        if (self::$current) {
            self::$current->checkSQL('app', (string) $query, $dialect);
        }
    }

    public function __construct($envMode = '')
    {
        $this->envMode = $envMode === 'detect' ? 'detect' : '';
    }

    public function setConfig(array $c)
    {
        if (!isset($c['mode']) || !in_array($c['mode'], ['detect', 'block'], true)) {
            return;
        }
        $routes = [];
        foreach (isset($c['routes']) && is_array($c['routes']) ? $c['routes'] : [] as $r) {
            if (is_array($r) && isset($r['path']) && is_string($r['path'])) {
                $routes[] = $r;
            }
        }
        $this->config = [
            'mode' => $c['mode'],
            'bots' => isset($c['bots']) && in_array($c['bots'], ['off', 'detect', 'block'], true) ? $c['bots'] : 'off',
            'routes' => $routes,
        ];
    }

    public function config()
    {
        return $this->config;
    }

    /**
     * beginRequest: the request now running. inputs is called lazily and
     * returns [where => value] pairs; call refreshInputs() when the
     * framework has parsed more (route parameters).
     */
    public function beginRequest($method, $path, $ip, $userAgent, callable $inputs)
    {
        $this->request = [
            'method' => strtoupper((string) $method),
            'path' => (string) $path,
            'route' => self::foldIds((string) $path),
            'ip' => (string) $ip,
            'user_agent' => (string) $userAgent,
            'inputs' => $inputs,
        ];
        $this->request['exempt'] = $this->own();
        $this->inputs = null;
    }

    public function setRoute($pattern)
    {
        if ($this->request && is_string($pattern) && $pattern !== '') {
            $this->request['route'] = '/' . ltrim($pattern, '/');
        }
    }

    public function refreshInputs()
    {
        $this->inputs = null;
    }

    public function endRequest()
    {
        $this->request = null;
        $this->inputs = null;
    }

    /** healthCheck: a GET or HEAD from a probe, or to a usual health route. */
    public static function healthCheck($method, $path, $userAgent)
    {
        $method = strtoupper((string) $method);
        if ($method !== 'GET' && $method !== 'HEAD') {
            return false;
        }
        if (preg_match(self::HEALTH_AGENTS, (string) $userAgent)) {
            return true;
        }
        $path = explode('?', (string) $path, 2)[0];
        $path = strlen($path) > 1 ? rtrim($path, '/') : $path;
        return in_array($path, self::HEALTH_PATHS, true);
    }

    public static function foldIds($path)
    {
        $parts = explode('/', explode('?', $path, 2)[0]);
        foreach ($parts as $i => $s) {
            if (preg_match('/^(\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,}|[A-Za-z0-9_-]{24,})$/i', $s)) {
                $parts[$i] = ':id';
            }
        }
        return implode('/', $parts) ?: '/';
    }

    public static function pathMatches($pattern, $path)
    {
        $p = explode('/', (string) $pattern);
        $s = explode('/', explode('?', (string) $path, 2)[0]);
        foreach ($p as $i => $seg) {
            if ($seg === '*') {
                return true;
            }
            if (!array_key_exists($i, $s)) {
                return false;
            }
            if ($seg !== '' && $seg[0] === ':' || ($seg !== '' && $seg[0] === '{')) {
                if ($s[$i] === '') {
                    return false;
                }
                continue;
            }
            if ($seg !== $s[$i]) {
                return false;
            }
        }
        return count($p) === count($s);
    }

    private function routeConfig()
    {
        if (!$this->request) {
            return null;
        }
        foreach ($this->config['routes'] as $r) {
            $m = isset($r['method']) ? strtoupper((string) $r['method']) : '*';
            if ($m !== '' && $m !== '*' && $m !== $this->request['method']) {
                continue;
            }
            if (self::pathMatches($r['path'], $this->request['path']) || $r['path'] === $this->request['route']) {
                return $r;
            }
        }
        return null;
    }

    private function mode()
    {
        if ($this->envMode === 'detect') {
            return 'detect';
        }
        $r = $this->routeConfig();
        return $r && isset($r['mode']) && in_array($r['mode'], ['detect', 'block'], true) ? $r['mode'] : $this->config['mode'];
    }

    private function own()
    {
        return $this->request['ip'] === self::SCANNER_IP || strpos($this->request['user_agent'], self::SCANNER_AGENT) !== false;
    }

    /** @return array<int, array{0: string, 1: string}> */
    private function inputs()
    {
        if ($this->inputs !== null) {
            return $this->inputs;
        }
        $out = [];
        $walk = function ($value, $where, $depth) use (&$walk, &$out) {
            if (count($out) >= self::MAX_INPUTS || $depth > 8 || $value === null) {
                return;
            }
            if (is_string($value)) {
                $len = strlen($value);
                if ($len >= Detect::MIN_INPUT && $len <= Detect::MAX_INPUT) {
                    $out[] = [$where, $value];
                }
                return;
            }
            if (is_array($value)) {
                foreach ($value as $k => $v) {
                    $walk($v, $where . '.' . $k, $depth + 1);
                }
            }
        };
        try {
            foreach (call_user_func($this->request['inputs']) as $where => $value) {
                $walk($value, $where, 0);
            }
        } catch (\Throwable $e) {
            // whatever was collected
        }
        return $this->inputs = $out;
    }

    private static function clip($s, $n)
    {
        $s = (string) $s;
        return strlen($s) > $n ? substr($s, 0, $n) . '…' : $s;
    }

    public function record(array $e)
    {
        try {
            $key = implode("\0", [$e['kind'], $e['blocked'] ? 1 : 0, $e['method'], $e['route'], $e['source'], $e['operation']]);
            $now = gmdate('Y-m-d\TH:i:s\Z');
            if (isset($this->events[$key])) {
                $this->events[$key]['count']++;
                $this->events[$key]['last_at'] = $now;
                return;
            }
            if (count($this->events) >= self::MAX_EVENTS) {
                $this->dropped++;
                return;
            }
            $this->events[$key] = $e + ['count' => 1, 'first_at' => $now, 'last_at' => $now];
        } catch (\Throwable $ex) {
            // never into the app
        }
    }

    /**
     * check runs test(subject, input) for each input of the current request;
     * on a hit it records it and, in block mode, throws Blocked.
     */
    public function check($kind, $operation, $subject, callable $test)
    {
        if (!$this->request || $this->request['exempt']) {
            return;
        }
        $hit = null;
        $started = microtime(true);
        try {
            foreach ($this->inputs() as $pair) {
                if ($test($subject, $pair[1])) {
                    $hit = $pair;
                    break;
                }
            }
        } catch (\Throwable $e) {
            $hit = null;
        }
        $this->checks++;
        $this->checkMicros += (microtime(true) - $started) * 1e6;
        if (!$hit) {
            return;
        }
        $blocked = false;
        try {
            $blocked = $this->mode() === 'block';
            $this->record([
                'kind' => $kind,
                'blocked' => $blocked,
                'method' => $this->request['method'],
                'route' => $this->request['route'],
                'source' => $hit[0],
                'operation' => $operation,
                'payload' => strpos($hit[0], 'cookies.') === 0 ? '' : self::clip($hit[1], 200),
                'ip' => $this->request['ip'],
                'user_agent' => self::clip($this->request['user_agent'], 200),
            ]);
        } catch (\Throwable $e) {
            $blocked = false;
        }
        if ($blocked) {
            throw new Blocked($kind, $operation);
        }
    }

    public function checkSQL($operation, $query, $dialect = 'postgres')
    {
        $this->check('sql_injection', $operation, $query, function ($q, $v) use ($dialect) {
            return Detect::sqlInjection($q, $v, $dialect);
        });
    }

    public function checkShell($operation, $command)
    {
        $this->check('shell_injection', $operation, $command, [Detect::class, 'shellInjection']);
    }

    public function checkPath($operation, $path)
    {
        $this->check('path_traversal', $operation, $path, [Detect::class, 'pathTraversal']);
    }

    /** hostFromInput: does any input name host? Outbound checks resolve only then. */
    public function hostFromInput($host)
    {
        if (!$this->request || $this->request['exempt'] || !is_string($host) || $host === '') {
            return false;
        }
        foreach ($this->inputs() as $pair) {
            if (strpos($pair[1], $host) !== false) {
                return true;
            }
        }
        return false;
    }

    /** checkURL: an outbound request to url; resolves its host when input named it. */
    public function checkURL($operation, $url)
    {
        $host = parse_url((string) $url, PHP_URL_HOST);
        if (!is_string($host) || !$this->hostFromInput(trim($host, '[]'))) {
            return;
        }
        $bare = trim($host, '[]');
        $addresses = filter_var($bare, FILTER_VALIDATE_IP) ? [$bare] : self::resolve($bare);
        foreach ($addresses as $a) {
            $this->check('ssrf', $operation, $url, function ($u, $v) use ($a) {
                return Detect::ssrf($u, $a, $v);
            });
        }
    }

    private static function resolve($host)
    {
        $out = [];
        $v4 = @gethostbynamel($host);
        if (is_array($v4)) {
            $out = $v4;
        }
        if (function_exists('dns_get_record')) {
            $v6 = @dns_get_record($host, DNS_AAAA);
            foreach (is_array($v6) ? $v6 : [] as $r) {
                if (isset($r['ipv6'])) {
                    $out[] = $r['ipv6'];
                }
            }
        }
        return $out;
    }

    /**
     * guard: scanner bots and route rate limits, before the app runs.
     * counter(key, window seconds) returns the hits in the window so far.
     * Returns the status to answer with when it blocks, else 0.
     */
    public function guard(callable $counter)
    {
        if (!$this->request || $this->request['exempt']) {
            return 0;
        }
        try {
            $agent = $this->request['user_agent'];
            if ($this->config['bots'] !== 'off' && preg_match(self::BOTS, $agent)) {
                $blocked = $this->envMode !== 'detect' && $this->config['bots'] === 'block';
                $this->record(['kind' => 'bot', 'blocked' => $blocked, 'method' => $this->request['method'], 'route' => $this->request['route'],
                    'source' => 'headers.user-agent', 'operation' => 'request', 'payload' => self::clip($agent, 200), 'ip' => $this->request['ip'], 'user_agent' => self::clip($agent, 200)]);
                if ($blocked) {
                    return 403;
                }
            }
            $r = $this->routeConfig();
            if ($r && isset($r['rate_limit']['max']) && (int) $r['rate_limit']['max'] > 0) {
                $window = max(1, (int) (isset($r['rate_limit']['window_seconds']) ? $r['rate_limit']['window_seconds'] : 60));
                $key = (isset($r['method']) ? $r['method'] : '*') . ' ' . $r['path'] . ' ' . $this->request['ip'];
                $n = (int) $counter($key, $window);
                if ($n > (int) $r['rate_limit']['max']) {
                    $blocked = $this->mode() === 'block';
                    $this->record(['kind' => 'rate_limited', 'blocked' => $blocked, 'method' => $this->request['method'], 'route' => $r['path'],
                        'source' => '', 'operation' => 'request', 'payload' => '', 'ip' => $this->request['ip'], 'user_agent' => self::clip($agent, 200)]);
                    if ($blocked) {
                        return 429;
                    }
                }
            }
        } catch (\Throwable $e) {
            // fail open
        }
        return 0;
    }

    /** takeEvents empties what was gathered: events, dropped count, checks and their time. */
    public function takeEvents()
    {
        $out = ['events' => array_values($this->events), 'dropped' => $this->dropped, 'checks' => $this->checks, 'check_us' => (int) $this->checkMicros];
        $this->events = [];
        $this->dropped = 0;
        $this->checks = 0;
        $this->checkMicros = 0.0;
        return $out;
    }

    public function effectiveMode()
    {
        return $this->envMode === 'detect' ? 'detect' : $this->config['mode'];
    }
}
