<?php

namespace MopokeHQ\Runtime;

/**
 * Reports the PHP runtime this server really runs to MopokeHQ: the PHP
 * version, the loaded extensions with their library versions, and the OS.
 * MopokeHQ treats a check-in as proof of what is live in that environment
 * for seven days, in place of the version a Dockerfile names.
 *
 * Nothing here throws into the application: report() catches everything and
 * returns the outcome. It has no dependencies and runs on PHP 7.2 and later,
 * so it can report on the old servers that need it most.
 */
final class Reporter
{
    const VERSION = '0.1.1';

    /** Seconds to wait for MopokeHQ, connecting and in total. */
    const DEFAULT_TIMEOUT = 5;

    /** @var array<string, mixed> */
    private $config;

    /**
     * @param array<string, mixed> $config url, token, environment, project,
     *        subpath, host and timeout. Empty values are filled from the
     *        environment variables by fromEnvironment().
     */
    public function __construct(array $config)
    {
        $this->config = $config + [
            'url' => '',
            'token' => '',
            'environment' => '',
            'project' => '',
            'subpath' => '',
            'host' => '',
            'timeout' => self::DEFAULT_TIMEOUT,
            'transport' => '', // 'stream' skips curl, as on servers without ext-curl
        ];
    }

    /**
     * Reads MOPOKE_URL, MOPOKE_TOKEN, MOPOKE_ENV and MOPOKE_PROJECT, and the
     * optional MOPOKE_SUBPATH (a directory in a monorepo) and MOPOKE_HOST (a
     * label for this server; the hostname by default). Non-empty $overrides
     * win, which is how the Laravel config file passes its values.
     *
     * @param array<string, mixed> $overrides
     */
    public static function fromEnvironment(array $overrides = []): self
    {
        $config = [
            'url' => self::env('MOPOKE_URL', 'https://app.mopokehq.com'),
            'token' => self::env('MOPOKE_TOKEN'),
            'environment' => self::env('MOPOKE_ENV'),
            'project' => self::env('MOPOKE_PROJECT'),
            'subpath' => self::env('MOPOKE_SUBPATH'),
            'host' => self::env('MOPOKE_HOST'),
            'timeout' => self::DEFAULT_TIMEOUT,
        ];
        foreach ($overrides as $key => $value) {
            if ($value !== null && $value !== '') {
                $config[$key] = $value;
            }
        }
        return new self($config);
    }

    /**
     * What this PHP runtime is. Never throws.
     *
     * @return array{php: string, os: string, extensions: list<string>}
     */
    public static function collect(): array
    {
        $extensions = [];
        try {
            foreach (get_loaded_extensions() as $name) {
                $name = strtolower($name);
                $version = self::libraryVersion($name);
                if ($version === '') {
                    $version = (string) phpversion($name);
                }
                $extensions[] = trim($name . ' ' . $version);
            }
            sort($extensions);
        } catch (\Throwable $e) {
            // An odd extension must not stop the report.
        }
        return [
            'php' => PHP_VERSION,
            'os' => self::os(),
            'extensions' => array_values(array_unique($extensions)),
        ];
    }

    /**
     * The JSON body MopokeHQ's /api/v1/ingest/runtime takes.
     *
     * @return array<string, mixed>
     */
    public function payload(): array
    {
        $runtime = self::collect();
        $host = (string) $this->config['host'];
        if ($host === '') {
            $host = (string) gethostname();
        }
        return [
            'source' => [
                'path' => trim((string) $this->config['project'], '/'),
                'subpath' => trim((string) $this->config['subpath'], '/'),
            ],
            'environment' => (string) $this->config['environment'],
            'runtime' => $runtime,
            'host_label' => $host,
            'reported_at' => gmdate('Y-m-d\TH:i:s\Z'),
        ];
    }

    /**
     * Sends the check-in. Never throws.
     *
     * @return array{ok: bool, status: int, error: string}
     */
    public function report(): array
    {
        try {
            $missing = [];
            foreach (['url' => 'MOPOKE_URL', 'token' => 'MOPOKE_TOKEN', 'environment' => 'MOPOKE_ENV', 'project' => 'MOPOKE_PROJECT'] as $key => $name) {
                if ((string) $this->config[$key] === '') {
                    $missing[] = $name;
                }
            }
            if ($missing) {
                return self::result(false, 0, 'Set ' . implode(', ', $missing) . ' to report to MopokeHQ.');
            }
            $body = json_encode($this->payload());
            if ($body === false) {
                return self::result(false, 0, 'Could not encode the check-in as JSON.');
            }
            $url = rtrim((string) $this->config['url'], '/') . '/api/v1/ingest/runtime';
            $headers = [
                'Content-Type: application/json',
                'Accept: application/json',
                'Authorization: Bearer ' . $this->config['token'],
                'User-Agent: mopokehq-runtime-php/' . self::VERSION,
            ];
            $timeout = max(1, (int) $this->config['timeout']);
            list($status, $response, $error) = function_exists('curl_init') && $this->config['transport'] !== 'stream'
                ? self::postCurl($url, $headers, $body, $timeout)
                : self::postStream($url, $headers, $body, $timeout);
            if ($status >= 200 && $status < 300) {
                return self::result(true, $status, '');
            }
            if ($status === 0) {
                return self::result(false, 0, 'MopokeHQ did not answer: ' . $error);
            }
            $decoded = json_decode((string) $response, true);
            $message = is_array($decoded) && isset($decoded['message']) ? (string) $decoded['message'] : '';
            return self::result(false, $status, trim('MopokeHQ answered ' . $status . '. ' . $message));
        } catch (\Throwable $e) {
            return self::result(false, 0, 'The check-in failed: ' . get_class($e));
        }
    }

    /** @return array{ok: bool, status: int, error: string} */
    private static function result(bool $ok, int $status, string $error): array
    {
        return ['ok' => $ok, 'status' => $status, 'error' => $error];
    }

    /**
     * @param list<string> $headers
     * @return array{0: int, 1: string, 2: string}
     */
    private static function postCurl(string $url, array $headers, string $body, int $timeout): array
    {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => $body,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT => $timeout,
            CURLOPT_TIMEOUT => $timeout,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
        ]);
        $response = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $error = curl_error($ch);
        curl_close($ch);
        return [$status, is_string($response) ? $response : '', $error];
    }

    /**
     * @param list<string> $headers
     * @return array{0: int, 1: string, 2: string}
     */
    private static function postStream(string $url, array $headers, string $body, int $timeout): array
    {
        $context = stream_context_create(['http' => [
            'method' => 'POST',
            'header' => implode("\r\n", $headers),
            'content' => $body,
            'timeout' => $timeout,
            'ignore_errors' => true,
            'follow_location' => 0,
        ]]);
        $response = @file_get_contents($url, false, $context);
        // PHP 8.4 added a function for the headers; older versions fill
        // $http_response_header in this scope.
        $lines = function_exists('http_get_last_response_headers')
            ? http_get_last_response_headers()
            : (isset($http_response_header) ? $http_response_header : null);
        $status = 0;
        if (is_array($lines) && isset($lines[0]) && preg_match('#^HTTP/\S+\s+(\d{3})#', $lines[0], $m)) {
            $status = (int) $m[1];
        }
        $error = '';
        if ($response === false && $status === 0) {
            $last = error_get_last();
            $error = $last ? preg_replace('/^file_get_contents\([^)]*\):\s*/', '', $last['message']) : 'no answer';
        }
        return [$status, $response === false ? '' : $response, (string) $error];
    }

    /** The version of the library behind an extension, where PHP says. */
    private static function libraryVersion(string $extension): string
    {
        $raw = '';
        switch ($extension) {
            case 'openssl':
                $raw = defined('OPENSSL_VERSION_TEXT') ? OPENSSL_VERSION_TEXT : '';
                break;
            case 'curl':
                if (function_exists('curl_version')) {
                    $v = curl_version();
                    $raw = is_array($v) && isset($v['version']) ? $v['version'] : '';
                }
                break;
            case 'libxml':
                $raw = defined('LIBXML_DOTTED_VERSION') ? LIBXML_DOTTED_VERSION : '';
                break;
            case 'intl':
                $raw = defined('INTL_ICU_VERSION') ? INTL_ICU_VERSION : '';
                break;
            case 'gd':
                $raw = defined('GD_VERSION') ? GD_VERSION : '';
                break;
            case 'sodium':
                $raw = defined('SODIUM_LIBRARY_VERSION') ? SODIUM_LIBRARY_VERSION : '';
                break;
            case 'pcre':
                $raw = defined('PCRE_VERSION') ? PCRE_VERSION : '';
                break;
            case 'zlib':
                $raw = defined('ZLIB_VERSION') ? ZLIB_VERSION : '';
                break;
            case 'mbstring':
                $raw = defined('MB_ONIGURUMA_VERSION') ? MB_ONIGURUMA_VERSION : '';
                break;
            case 'pgsql':
            case 'pdo_pgsql':
                $raw = defined('PGSQL_LIBPQ_VERSION') ? PGSQL_LIBPQ_VERSION : '';
                break;
            case 'sqlite3':
                if (class_exists('SQLite3')) {
                    $v = \SQLite3::version();
                    $raw = isset($v['versionString']) ? $v['versionString'] : '';
                }
                break;
            case 'zip':
                $raw = defined('ZipArchive::LIBZIP_VERSION') ? constant('ZipArchive::LIBZIP_VERSION') : '';
                break;
        }
        if ($raw !== '' && preg_match('/\d+(\.\d+)+[a-z]?/i', $raw, $m)) {
            return $m[0];
        }
        return '';
    }

    /** "debian 12" from /etc/os-release, else the kernel. */
    private static function os(): string
    {
        $file = '/etc/os-release';
        if (@is_readable($file)) {
            $vars = [];
            foreach ((array) @file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $line) {
                $parts = explode('=', (string) $line, 2);
                if (count($parts) === 2) {
                    $vars[$parts[0]] = trim($parts[1], "\"' ");
                }
            }
            if (!empty($vars['ID'])) {
                return trim(strtolower($vars['ID']) . ' ' . (isset($vars['VERSION_ID']) ? $vars['VERSION_ID'] : ''));
            }
        }
        $family = defined('PHP_OS_FAMILY') ? PHP_OS_FAMILY : PHP_OS;
        return trim(strtolower($family) . ' ' . php_uname('r'));
    }

    private static function env(string $name, string $default = ''): string
    {
        $value = getenv($name);
        if ($value === false || $value === '') {
            $value = isset($_ENV[$name]) ? $_ENV[$name] : (isset($_SERVER[$name]) ? $_SERVER[$name] : '');
        }
        return is_string($value) && $value !== '' ? $value : $default;
    }
}
