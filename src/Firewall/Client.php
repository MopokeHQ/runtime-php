<?php

namespace MopokeHQ\Runtime\Firewall;

/**
 * Talks to MopokeHQ for the firewall: reads its settings and sends what it
 * saw. Short timeouts, never throws, and only ever called after the
 * response has gone (Laravel's terminate), so it never slows a request.
 */
class Client
{
    const VERSION = '0.1.3';

    private $url;
    private $token;
    private $timeout;

    public function __construct($url, $token, $timeout = 3)
    {
        $this->url = rtrim((string) $url, '/');
        $this->token = (string) $token;
        $this->timeout = (int) $timeout;
    }

    public function configured()
    {
        return $this->url !== '' && $this->token !== '';
    }

    /** config: the firewall settings for this app, or null. */
    public function config($path, $subpath, $environment)
    {
        $q = http_build_query(['path' => $path, 'subpath' => $subpath, 'environment' => $environment]);
        list($status, $body) = $this->send('GET', '/api/v1/ingest/firewall/config?' . $q, null);
        if ($status !== 200) {
            return null;
        }
        $c = json_decode($body, true);
        return is_array($c) ? $c : null;
    }

    /** report: send events and counters. Returns the HTTP status (0 when nothing answered). */
    public function report(array $payload)
    {
        list($status) = $this->send('POST', '/api/v1/ingest/firewall', self::encode($payload));
        return $status;
    }

    /**
     * encode: the report as JSON. Payloads are clipped by bytes and attack
     * input need not be valid UTF-8, so bad bytes become U+FFFD rather than
     * failing the whole report.
     */
    public static function encode(array $payload)
    {
        $json = json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
        return $json === false ? '{}' : $json;
    }

    private function send($method, $path, $body)
    {
        try {
            $headers = [
                'Accept: application/json',
                'Content-Type: application/json',
                'Authorization: Bearer ' . $this->token,
                'User-Agent: mopokehq-firewall-php/' . self::VERSION,
            ];
            if (function_exists('curl_init')) {
                $ch = curl_init($this->url . $path);
                $opts = [
                    CURLOPT_CUSTOMREQUEST => $method,
                    CURLOPT_HTTPHEADER => $headers,
                    CURLOPT_RETURNTRANSFER => true,
                    CURLOPT_CONNECTTIMEOUT => $this->timeout,
                    CURLOPT_TIMEOUT => $this->timeout,
                    CURLOPT_FOLLOWLOCATION => false,
                    CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
                ];
                if ($body !== null) {
                    $opts[CURLOPT_POSTFIELDS] = $body;
                }
                curl_setopt_array($ch, $opts);
                $out = curl_exec($ch);
                $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
                curl_close($ch);
                return [$status, is_string($out) ? $out : ''];
            }
            $context = stream_context_create(['http' => [
                'method' => $method, 'header' => implode("\r\n", $headers), 'content' => (string) $body,
                'timeout' => $this->timeout, 'ignore_errors' => true, 'follow_location' => 0,
            ]]);
            $out = @file_get_contents($this->url . $path, false, $context);
            $lines = function_exists('http_get_last_response_headers') ? http_get_last_response_headers() : (isset($http_response_header) ? $http_response_header : null);
            $status = is_array($lines) && isset($lines[0]) && preg_match('#^HTTP/\S+\s+(\d{3})#', $lines[0], $m) ? (int) $m[1] : 0;
            return [$status, $out === false ? '' : $out];
        } catch (\Throwable $e) {
            return [0, ''];
        }
    }
}
