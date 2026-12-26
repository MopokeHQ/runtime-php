<?php

namespace MopokeHQ\Runtime\Firewall;

/**
 * Detection for the in-app firewall, a port of the Node package's
 * firewall/detect.cjs; both run packages/firewall-corpus.json. Each check
 * answers one question: did a piece of the request's input change the
 * structure of a SQL query, a shell command or a file path, or send an
 * outbound request to an internal address? Input that sits wholly inside
 * one literal, word or name is data, not an attack.
 *
 * Offsets are bytes; any byte at or above 0x80 counts as part of a word.
 */
class Detect
{
    const MIN_INPUT = 2;
    const MAX_INPUT = 4096;

    // ------------------------------------------------------------ SQL

    /** @return array<int, array{0: string, 1: int, 2: int}> type, start, end */
    public static function sqlTokens($q, $dialect = 'postgres')
    {
        $out = [];
        $n = strlen($q);
        $i = 0;
        $mysql = $dialect === 'mysql';
        while ($i < $n) {
            $c = $q[$i];
            $start = $i;
            $next = $i + 1 < $n ? $q[$i + 1] : '';
            if (ctype_space($c)) {
                $i++;
                continue;
            }
            if (($c === '-' && $next === '-') || ($c === '#' && $mysql)) {
                $end = strpos($q, "\n", $i);
                $i = $end === false ? $n : $end;
                $out[] = ['comment', $start, $i];
                continue;
            }
            if ($c === '/' && $next === '*') {
                $end = strpos($q, '*/', $i + 2);
                $i = $end === false ? $n : $end + 2;
                $out[] = ['comment', $start, $i];
                continue;
            }
            if ($c === "'" || (($c === 'E' || $c === 'e') && $next === "'")) {
                $backslash = $c !== "'" || $mysql;
                $i += $c === "'" ? 1 : 2;
                while ($i < $n) {
                    if ($backslash && $q[$i] === '\\') {
                        $i += 2;
                        continue;
                    }
                    if ($q[$i] === "'") {
                        if ($i + 1 < $n && $q[$i + 1] === "'") {
                            $i += 2;
                            continue;
                        }
                        $i++;
                        break;
                    }
                    $i++;
                }
                $out[] = ['string', $start, min($i, $n)];
                continue;
            }
            if ($c === '"' || $c === '`') {
                $i++;
                while ($i < $n) {
                    if ($mysql && $c === '"' && $q[$i] === '\\') {
                        $i += 2;
                        continue;
                    }
                    if ($q[$i] === $c) {
                        if ($i + 1 < $n && $q[$i + 1] === $c) {
                            $i += 2;
                            continue;
                        }
                        $i++;
                        break;
                    }
                    $i++;
                }
                $out[] = ['quoted', $start, min($i, $n)];
                continue;
            }
            if ($c === '$') {
                if (!$mysql && preg_match('/\G\$([A-Za-z_][A-Za-z0-9_]*)?\$/', $q, $m, 0, $i)) {
                    $end = strpos($q, $m[0], $i + strlen($m[0]));
                    $i = $end === false ? $n : $end + strlen($m[0]);
                    $out[] = ['string', $start, $i];
                    continue;
                }
                if (preg_match('/\G\$\d+/', $q, $m, 0, $i)) {
                    $i += strlen($m[0]);
                    $out[] = ['param', $start, $i];
                    continue;
                }
            }
            if (ctype_digit($c)) {
                while ($i < $n && strpos('0123456789.eE', $q[$i]) !== false) {
                    $i++;
                }
                $out[] = ['number', $start, $i];
                continue;
            }
            if (self::wordByte($c, false)) {
                while ($i < $n && self::wordByte($q[$i], true)) {
                    $i++;
                }
                $out[] = ['word', $start, $i];
                continue;
            }
            if ($c === '?' || ($c === ':' && preg_match('/[A-Za-z_]/', $next) && ($i === 0 || $q[$i - 1] !== ':'))) {
                $i++;
                while ($c === ':' && $i < $n && preg_match('/[A-Za-z0-9_]/', $q[$i])) {
                    $i++;
                }
                $out[] = ['param', $start, $i];
                continue;
            }
            $ops = '=<>!|&+-*/%^~';
            if (strpos($ops, $c) !== false) {
                while ($i < $n && strpos($ops, $q[$i]) !== false
                    && !($q[$i] === '-' && $i + 1 < $n && $q[$i + 1] === '-')
                    && !($q[$i] === '/' && $i + 1 < $n && $q[$i + 1] === '*')) {
                    $i++;
                }
                if ($i === $start) {
                    $i++;
                }
                $out[] = ['operator', $start, $i];
                continue;
            }
            $i++;
            $out[] = ['punct', $start, $i];
        }
        return $out;
    }

    private static function wordByte($c, $inside)
    {
        $o = ord($c);
        return $o >= 0x80 || ctype_alpha($c) || $c === '_' || ($inside && (ctype_digit($c) || $c === '$'));
    }

    /** @return array<int, array{0: int, 1: int}> */
    private static function occurrences($text, $s)
    {
        $out = [];
        $at = strpos($text, $s);
        while ($at !== false && count($out) < 32) {
            $out[] = [$at, $at + strlen($s)];
            $at = strpos($text, $s, $at + 1);
        }
        return $out;
    }

    private static function spans(array $tokens, $start, $end)
    {
        $touched = 0;
        $inside = false;
        foreach ($tokens as $t) {
            if ($t[2] <= $start || $t[1] >= $end) {
                continue;
            }
            $touched++;
            if ($t[1] <= $start && $t[2] >= $end) {
                $inside = true;
            }
        }
        if ($touched === 0) {
            return false;
        }
        return $touched > 1 || !$inside;
    }

    private static function usable($input)
    {
        return is_string($input) && strlen($input) >= self::MIN_INPUT && strlen($input) <= self::MAX_INPUT;
    }

    /** sqlInjection: input occurs in the query and is not wholly inside one token where it does. */
    public static function sqlInjection($query, $input, $dialect = 'postgres')
    {
        // Whitespace at the ends of the input is not a token and can't change
        // the query, so only the trimmed core is judged: a rich-text node of
        // ", " or " (" must not match the query's own "$1, " or "WHERE (".
        // The set is what sqlTokens skips (ctype_space).
        if (!is_string($query) || !is_string($input)) {
            return false;
        }
        $core = trim($input, " \t\n\r\v\f");
        if (!self::usable($core) || preg_match('/^[\p{L}\p{N}_.@]+$/u', $core)) {
            return false;
        }
        // Nor can input with no letter or digit do harm unless it closes a
        // string, ends the statement, starts a comment, selects * or compares
        // two empty strings. Rich text is full of the rest (a node of `, "`
        // before a bold word), and a query's own `"a", "b"` or `= ?` matches
        // it. So: brackets, commas and name quotes, or brackets, commas and
        // operators, never quotes and operators together.
        if (preg_match('/^(?:(?:\(\*\)|[\s,.:?()[\]{}"`])+|(?:(?!--)[\s,.:?()[\]{}<>=!|&+%^~-])+)$/D', $core)) {
            return false;
        }
        $found = self::occurrences($query, $core);
        if (!$found) {
            return false;
        }
        $tokens = self::sqlTokens($query, $dialect);
        foreach ($found as $o) {
            if (self::spans($tokens, $o[0], $o[1])) {
                return true;
            }
        }
        return false;
    }

    // ------------------------------------------------------------ shell

    /** @return array<int, array{0: string, 1: int, 2: int}> */
    public static function shellTokens($cmd)
    {
        $out = [];
        $n = strlen($cmd);
        $i = 0;
        while ($i < $n) {
            $c = $cmd[$i];
            $start = $i;
            if ($c === ' ' || $c === "\t") {
                $i++;
                continue;
            }
            if ($c === "'") {
                $end = strpos($cmd, "'", $i + 1);
                $i = $end === false ? $n : $end + 1;
                $out[] = ['single', $start, $i];
                continue;
            }
            if ($c === '"') {
                $i++;
                while ($i < $n && $cmd[$i] !== '"') {
                    $i += $cmd[$i] === '\\' ? 2 : 1;
                }
                $i = min($n, $i + 1);
                $out[] = ['double', $start, $i];
                continue;
            }
            if ($c === '$' && $i + 1 < $n && $cmd[$i + 1] === '(') {
                $depth = 0;
                while ($i < $n) {
                    if ($cmd[$i] === '(') {
                        $depth++;
                    }
                    if ($cmd[$i] === ')' && --$depth === 0) {
                        $i++;
                        break;
                    }
                    $i++;
                }
                $out[] = ['expansion', $start, $i];
                continue;
            }
            if ($c === '`') {
                $end = strpos($cmd, '`', $i + 1);
                $i = $end === false ? $n : $end + 1;
                $out[] = ['expansion', $start, $i];
                continue;
            }
            if (strpos(";&|<>()\n", $c) !== false) {
                while ($i < $n && strpos(';&|<>', $cmd[$i]) !== false && $i - $start < 2) {
                    $i++;
                }
                if ($i === $start) {
                    $i++;
                }
                $out[] = ['operator', $start, $i];
                continue;
            }
            while ($i < $n && strpos(" \t\n;&|<>()'\"`", $cmd[$i]) === false && !($cmd[$i] === '$' && $i + 1 < $n && $cmd[$i + 1] === '(')) {
                $i += $cmd[$i] === '\\' ? 2 : 1;
            }
            $out[] = ['word', $start, min($i, $n)];
        }
        return $out;
    }

    /** shellInjection: input spans shell tokens, reaches an operator or expansion, or carries one. */
    public static function shellInjection($cmd, $input)
    {
        if (!is_string($cmd) || !self::usable($input) || preg_match('/^[\p{L}\p{N}_.@\/:,+=%?\-]+$/u', $input)) {
            return false;
        }
        $found = self::occurrences($cmd, $input);
        if (!$found) {
            return false;
        }
        $tokens = self::shellTokens($cmd);
        foreach ($found as $o) {
            $touching = [];
            foreach ($tokens as $t) {
                if ($t[2] > $o[0] && $t[1] < $o[1]) {
                    $touching[] = $t;
                }
            }
            if (count($touching) !== 1) {
                if (count($touching) > 1) {
                    return true;
                }
                continue;
            }
            $t = $touching[0];
            if ($t[1] > $o[0] || $t[2] < $o[1] || $t[0] === 'operator' || $t[0] === 'expansion') {
                return true;
            }
            if ($t[0] === 'double' && preg_match('/[$`\\\\"]/', $input)) {
                return true;
            }
            if ($t[0] === 'word' && preg_match('/[\s;&|<>()$`\'"\\\\]/', $input)) {
                return true;
            }
        }
        return false;
    }

    // ------------------------------------------------------------ paths

    const TRAVERSAL = '#(^|[\\\\/])\.\.([\\\\/]|$)#';
    const ABSOLUTE = '#^(/[^/]+/?|[A-Za-z]:[\\\\/])#';

    /** pathTraversal: input with a ../ segment steers the path, or the path starts with an absolute path from input. */
    public static function pathTraversal($path, $input)
    {
        if (!is_string($path) || !self::usable($input)) {
            return false;
        }
        if (preg_match(self::TRAVERSAL, $input)) {
            if (strpos($path, $input) !== false) {
                return true;
            }
            // realpath and joins fold the ../ away; the tail still ends the path.
            $tail = preg_replace('#^(?:\.{1,2}/)+#', '', str_replace('\\', '/', $input));
            $p = str_replace('\\', '/', $path);
            if (strlen($tail) >= 2 && !preg_match(self::TRAVERSAL, $tail) && substr($p, -strlen($tail) - 1) === '/' . $tail) {
                return true;
            }
        }
        if (preg_match(self::ABSOLUTE, $input)) {
            if (strlen($input) > 3 && preg_match('#[\\\\/].*[\\\\/]|^[A-Za-z]:#', $input) && strpos($path, $input) === 0) {
                return true;
            }
            if ($path === $input) {
                return true;
            }
        }
        return false;
    }

    // ------------------------------------------------------------ SSRF

    private static function v4Internal($ip)
    {
        $p = explode('.', $ip);
        if (count($p) !== 4) {
            return false;
        }
        foreach ($p as $x) {
            if (!ctype_digit($x) || (int) $x > 255) {
                return false;
            }
        }
        $a = (int) $p[0];
        $b = (int) $p[1];
        return $a === 0 || $a === 10 || $a === 127 || ($a === 169 && $b === 254) || ($a === 172 && $b >= 16 && $b <= 31)
            || ($a === 192 && $b === 168) || ($a === 100 && $b >= 64 && $b <= 127) || ($a === 198 && ($b === 18 || $b === 19));
    }

    /** internalAddress: loopback, private, link-local (cloud metadata) or unspecified. */
    public static function internalAddress($ip)
    {
        if (!is_string($ip)) {
            return false;
        }
        $a = strtolower(trim($ip, " []"));
        $zone = strpos($a, '%');
        if ($zone !== false) {
            $a = substr($a, 0, $zone);
        }
        if (filter_var($a, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return self::v4Internal($a);
        }
        if (!filter_var($a, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            return false;
        }
        $bin = inet_pton($a);
        if ($bin === false) {
            return false;
        }
        // ::ffff:a.b.c.d in any spelling.
        if (substr($bin, 0, 12) === str_repeat("\0", 10) . "\xff\xff") {
            return self::v4Internal(inet_ntop(substr($bin, 12)));
        }
        if ($bin === str_repeat("\0", 16) || $bin === str_repeat("\0", 15) . "\1") {
            return true;
        }
        $first = ord($bin[0]);
        $second = ord($bin[1]);
        return ($first & 0xfe) === 0xfc || ($first === 0xfe && ($second & 0xc0) === 0x80);
    }

    /** ssrf: the host of url came from input and resolved to an internal address. */
    public static function ssrf($url, $address, $input)
    {
        if (!self::usable($input) || !is_string($url) || !self::internalAddress($address)) {
            return false;
        }
        $host = parse_url($url, PHP_URL_HOST);
        if (!is_string($host) || $host === '') {
            return false;
        }
        return strpos($input, trim($host, '[]')) !== false;
    }
}
