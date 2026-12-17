<?php

namespace MopokeHQ\Runtime\Laravel;

use Illuminate\Console\Command;
use MopokeHQ\Runtime\Reporter;

class ReportCommand extends Command
{
    protected $signature = 'mopoke:report {--dry-run : Print the check-in instead of sending it}';

    protected $description = "Report this server's PHP runtime to MopokeHQ";

    public function handle()
    {
        $reporter = Reporter::fromEnvironment((array) $this->laravel['config']->get('mopoke', []));
        if ($this->option('dry-run')) {
            $this->line((string) json_encode($reporter->payload(), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
            return 0;
        }
        $result = $reporter->report();
        if ($result['ok']) {
            $this->info('Reported PHP ' . PHP_VERSION . ' to MopokeHQ.');
            return 0;
        }
        $this->warn('MopokeHQ runtime check-in failed. ' . $result['error']);
        return 1;
    }

    /** A daily time between 02:00 and 05:59, fixed per host. */
    public static function dailyTime(string $host = ''): string
    {
        $hash = crc32($host !== '' ? $host : (string) gethostname());
        return sprintf('%02d:%02d', 2 + intdiv($hash, 60) % 4, $hash % 60);
    }
}
