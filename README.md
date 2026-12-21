# mopokehq/runtime

Reports the PHP runtime a server really runs to [MopokeHQ](https://mopokehq.com): the PHP version, every loaded extension with its library version (`openssl 3.0.15`, `curl 8.10.1`), and the OS (`debian 12`).

MopokeHQ normally learns your PHP version from the Dockerfile or a CI flag. A check-in replaces that with what is actually live, for that environment, so a PHP security release shows as **confirmed live** on the servers still running the old version, and the fix is verified the day the servers report the new one. A check-in counts for seven days; after that MopokeHQ falls back to the deployed SBOM.

No dependencies. PHP 7.2 or later. It never throws into your app: every failure comes back as a result, and a call gives up after five seconds.

## Install

```sh
composer require mopokehq/runtime
```

Create a **runtime token** in MopokeHQ (Settings, Tokens, kind Runtime check-in). A runtime token can only report check-ins and firewall events, and read the app's firewall settings, so it is safe on production servers; a CI token works too but can do much more.

Set these in the server's environment:

| Variable | What |
|---|---|
| `MOPOKE_TOKEN` | the runtime token |
| `MOPOKE_ENV` | the environment, as GitLab names it: `production`, `staging` |
| `MOPOKE_PROJECT` | the GitLab project path, e.g. `agency/client-portal` |
| `MOPOKE_URL` | optional, defaults to `https://app.mopokehq.com` |
| `MOPOKE_SUBPATH` | optional, the app's directory in a monorepo |
| `MOPOKE_HOST` | optional, a label for this server; defaults to the hostname |

## Laravel

Package discovery registers everything. `mopoke:report` runs once a day from the scheduler (between 02:00 and 06:00, a fixed minute per host), as long as `MOPOKE_TOKEN` is set. A long-running scheduler (`php artisan schedule:work`) also reports as it starts, so a container a deploy just started says what it runs within the minute. A Reverb server (`php artisan reverb:start`) runs no scheduler: it reports as it starts and then hourly from its own event loop, so a Reverb container a deploy left on an old image still shows up. That report waits on MopokeHQ for at most 2 seconds, since every websocket on the server waits with it.

```sh
php artisan mopoke:report            # report now
php artisan mopoke:report --dry-run  # print what would be sent
php artisan vendor:publish --tag=mopoke-config   # optional: config/mopoke.php
```

The scheduler runs on one server in most setups. When several servers serve the app, run the command from each one's cron (below) or set `MOPOKE_SCHEDULE=false` and do it in your deploy.

## Any PHP app

From cron, once a day:

```cron
17 3 * * * cd /var/www/app && vendor/bin/mopoke-report
```

`vendor/bin/mopoke-report --dry-run` prints the check-in. The exit code is 1 when the report failed.

From code:

```php
$result = \MopokeHQ\Runtime\Reporter::fromEnvironment()->report();
// ['ok' => true, 'status' => 201, 'error' => '']
```

## Firewall (beta, Laravel)

An in-app firewall that checks every database query and outbound HTTP request for request input that changes what the call does (SQL injection, SSRF to private addresses), and reports it to MopokeHQ. It starts in detect only; blocking is switched on per app or per route from MopokeHQ, Runtime, Firewall. Full guide: https://docs.mopokehq.com/firewall

Switch it on in the app's environment, next to `MOPOKE_TOKEN`, `MOPOKE_PROJECT` and `MOPOKE_ENV`:

```sh
MOPOKE_FIREWALL=on      # follow MopokeHQ; detect never blocks; off or empty installs nothing
```

The service provider hooks every database connection (`beforeExecuting`), the HTTP client (global request middleware) and every request (a middleware it prepends, which also turns away known attack tools and applies rate limits). Routes are reported by their pattern. The client IP is Laravel's `$request->ip()`, so set up TrustProxies behind a load balancer. Events are spooled in the cache and sent after the response, at most every ten seconds; settings are fetched every minute.

Calls Laravel doesn't make (plain `exec()`, file functions, PDO outside Laravel) aren't hooked. Check them:

```php
use MopokeHQ\Runtime\Firewall\Firewall;

Firewall::shell($command);
Firewall::path($path);
Firewall::sql($query);
```

A blocked call throws `MopokeHQ\Runtime\Firewall\Blocked`, which renders as 403. If the firewall itself fails, the call goes ahead. Octane and Swoole aren't supported yet.

Overhead, measured on PHP 8.4: about 1 µs for a check where no input is in the call, 10 µs for one that finds an attack.

## Which PHP is reported

The PHP that runs the command. On most servers the CLI and PHP-FPM are the same version from the same packages, but their extensions can differ (`/etc/php/8.3/cli` and `/etc/php/8.3/fpm`). The version is what MopokeHQ matches against php.net security releases; extensions are shown with the exposure and are not matched.

## What is sent

`POST {MOPOKE_URL}/api/v1/ingest/runtime` with the token as `Authorization: Bearer`:

```json
{
  "source": {"path": "agency/client-portal", "subpath": ""},
  "environment": "production",
  "runtime": {"php": "8.3.12", "os": "debian 12", "extensions": ["curl 8.10.1", "openssl 3.0.15"]},
  "host_label": "web-1",
  "reported_at": "2026-10-23T03:17:00Z"
}
```

Nothing else: no code, no configuration, no environment variables.

## Tests

```sh
php tests/run.php
php tests/firewall-detect.php
php tests/firewall-core.php
php tests/laravel.php /path/to/a/laravel/app/vendor/autoload.php
```
