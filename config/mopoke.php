<?php

// MopokeHQ runtime check-in. Publish with:
//   php artisan vendor:publish --tag=mopoke-config
// Values come from the environment so config:cache keeps working.
return [
    // Where MopokeHQ is.
    'url' => env('MOPOKE_URL', 'https://app.mopokehq.com'),

    // A runtime token from MopokeHQ (Settings, Tokens, Runtime check-in).
    'token' => env('MOPOKE_TOKEN'),

    // The environment this server runs, as GitLab names it: production, staging.
    'environment' => env('MOPOKE_ENV'),

    // The GitLab project path, e.g. agency/client-portal, and for a monorepo
    // the directory of this app inside it.
    'project' => env('MOPOKE_PROJECT'),
    'subpath' => env('MOPOKE_SUBPATH', ''),

    // A label for this server. Defaults to the hostname.
    'host' => env('MOPOKE_HOST'),

    // Report once a day from the scheduler, as schedule:work starts, and
    // from a Reverb server as it starts and hourly. Off: run mopoke:report
    // yourself.
    'schedule' => env('MOPOKE_SCHEDULE', true),

    // The in-app firewall: off unless set. "on" follows MopokeHQ's settings
    // (detect-only until you switch blocking on there); "detect" never
    // blocks, whatever MopokeHQ says. Client addresses come from Laravel's
    // TrustProxies setup, so set that up behind a load balancer.
    'firewall' => env('MOPOKE_FIREWALL', ''),
];
