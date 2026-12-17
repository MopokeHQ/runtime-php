<?php

namespace MopokeHQ\Runtime\Firewall;

/** Thrown when the firewall, in block mode, stops a call before it runs. */
class Blocked extends \RuntimeException
{
    /** @var string sql_injection, shell_injection, path_traversal or ssrf */
    public $kind;

    public function __construct($kind, $operation)
    {
        parent::__construct('MopokeHQ firewall blocked a ' . str_replace('_', ' ', $kind) . ' in ' . $operation);
        $this->kind = $kind;
    }
}
