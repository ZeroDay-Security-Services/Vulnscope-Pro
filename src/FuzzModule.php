<?php
/**
 * VulnScope Pro — Module 2: directory & sensitive-file fuzzer (curl_multi).
 */
declare(strict_types=1);


/**
 * MODULE 2 — Web directory / file bruteforcer (curl_multi, threaded equivalent).
 * Probes high-value paths: .env, .git, config.php, backup archives, /admin, etc.
 */
function vs_module2_fuzz(string $host, int $port, bool $tls, int $max_conc = 20, string $cookie = ''): array {
    $base = ($tls ? 'https' : 'http') . "://{$host}:{$port}";
    $cookie_hdr = vs_sanitize_cookie($cookie);

    // Baseline: seed session cookie, then fingerprint the target's own
    // miss-page (random path). Covers BOTH real-404 servers (miss returns
    // 404 + HTML body) and soft-404 servers (miss returns 200 + template).
    $bl   = vs_http_baseline($base, $cookie_hdr ? [CURLOPT_COOKIE => $cookie_hdr] : []);
    $miss_code = 0;
    $miss_len  = null;
    $miss_body = '';
    {
        $probe = md5((string)microtime(true));
        $ch = curl_init($base . '/' . $probe);
        curl_setopt_array($ch, vs_curl_defaults());
        curl_setopt($ch, CURLOPT_HEADER, true);
        curl_setopt($ch, CURLOPT_FOLLOWLOCATION, false);
        if ($cookie_hdr) { curl_setopt($ch, CURLOPT_COOKIE, $cookie_hdr); }
        $praw = curl_exec($ch);
        $miss_code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        if (is_string($praw) && $praw !== '') {
            $sep = strpos($praw, "\r\n\r\n");
            $miss_body = ($sep !== false) ? substr($praw, $sep + 4) : $praw;
            $miss_len = strlen($miss_body);
        }
    }
    $normBody = static function (string $s): string {
        $s = strip_tags(substr($s, 0, 4096));
        return strtolower(trim((string)preg_replace('/\s+/', ' ', $s)));
    };
    $miss_norm = $miss_body !== '' ? $normBody($miss_body) : '';

    /**
     * Sensitive artifacts should never look like the site's HTML shell or WAF
     * challenge. Verify a small content signature before reporting a hit so a
     * catch-all/soft-404 server cannot turn every probe into an exposure finding.
     */
    $isSensitivePath = static function (string $path): bool {
        $p = ltrim($path, '/');
        return (bool)preg_match(
            '/^(?:\.env(?:\.|$)|\.git\/|\.svn\/|\.DS_Store|\.htpasswd|wp-config\.php|configuration\.php|config\.php|settings\.py|database\.yml|dump\.sql|db\.sqlite3|(?:backup|site)\.(?:zip|tar\.gz)|composer\.json|package\.json|phpinfo\.php|info\.php|server-status|.*\.(?:sql|bak|old|zip|tar\.gz|sqlite3?|env|ini|log))$/i',
            $p
        );
    };
    $verifySensitive = static function (string $path, string $body, string $contentType) use ($isSensitivePath): bool {
        if (!$isSensitivePath($path)) {
            return true;
        }
        if (trim($body) === '') {
            return false;
        }
        $p = strtolower(ltrim($path, '/'));
        $ct = strtolower($contentType);
        $looksHtml = (bool)preg_match('/^\s*(?:<!doctype|<html|<head|<body)/i', $body)
            || str_contains($ct, 'text/html');
        if (in_array($p, ['phpinfo.php', 'info.php'], true)) {
            return (bool)preg_match('/phpinfo\(\)|PHP Version|php\.ini|PHP Credits/i', $body);
        }
        if ($p === 'server-status') {
            return (bool)preg_match('/Apache Server Status|Server Version:|Server Status/i', $body);
        }
        if ($looksHtml) {
            return false;
        }
        if ($p === '.env' || str_starts_with($p, '.env.')) {
            return (bool)preg_match('/^[A-Z0-9_]{2,}\s*=\s*\S/mi', $body);
        }
        if ($p === '.git/head') {
            return (bool)preg_match('/^(?:ref:|[0-9a-f]{40})/mi', $body);
        }
        if ($p === '.git/config') {
            return stripos($body, '[core]') !== false;
        }
        if (str_ends_with($p, '.sql') || $p === 'dump.sql') {
            return (bool)preg_match('/CREATE\s+TABLE|INSERT\s+INTO|DROP\s+TABLE|--/i', $body);
        }
        if (str_contains($p, 'sqlite')) {
            return str_starts_with($body, "SQLite format 3");
        }
        if (str_ends_with($p, '.zip')) {
            return str_starts_with($body, "PK\x03\x04") || str_contains($ct, 'zip') || str_contains($ct, 'octet-stream');
        }
        if (str_ends_with($p, '.tar.gz')) {
            return str_starts_with($body, "\x1f\x8b") || str_contains($ct, 'gzip') || str_contains($ct, 'octet-stream');
        }
        if ($p === '.htpasswd') {
            return (bool)preg_match('/:\$apr1\$|:\$2[aby]\$|:\{SHA\}|:\$5\$|:\$6\$/i', $body);
        }
        if ($p === '.ds_store') {
            return str_contains($body, 'Bud1');
        }
        if (str_ends_with($p, '.php')) {
            return str_contains($body, '<?php');
        }
        if ($p === 'database.yml') {
            return (bool)preg_match('/\b(?:adapter|database|password|username)\s*:/i', $body);
        }
        if ($p === 'settings.py') {
            return (bool)preg_match('/SECRET_KEY|DATABASES|INSTALLED_APPS|ALLOWED_HOSTS/i', $body);
        }
        if ($p === 'composer.json' || $p === 'package.json') {
            $j = json_decode($body, true);
            return is_array($j) && (isset($j['name']) || isset($j['require']) || isset($j['dependencies']));
        }
        return strlen(trim($body)) > 0;
    };

    // Passive path harvesting from robots.txt — real-app custom paths at zero cost.
    $rbl = vs_http_baseline($base . '/robots.txt', $cookie_hdr
        ? [CURLOPT_COOKIE => $cookie_hdr, CURLOPT_FOLLOWLOCATION => false]
        : [CURLOPT_FOLLOWLOCATION => false]);
    $targets = [
        '.env', '.env.bak', '.git/HEAD', '.git/config', '.svn/entries', '.DS_Store',
        'config.php', 'configuration.php', 'wp-config.php', 'settings.py', 'database.yml',
        'backup.zip', 'backup.tar.gz', 'site.tar.gz', 'dump.sql', 'db.sqlite3',
        'admin', 'admin/', 'admin.php', 'administrator', 'phpmyadmin/', 'wp-admin/',
        'robots.txt', 'sitemap.xml', 'composer.json', 'package.json', '.htaccess',
        'web.config', 'server-status', 'phpinfo.php', 'info.php', 'cgi-bin/',
        'uploads/', 'tmp/', 'backup/', 'old/', 'test/', 'api/', '.well-known/security.txt',
    ];
    foreach (preg_split('/\r\n|\r|\n/', $rbl['body']) as $line) {
        if (preg_match('~^(?:Dis)?allow:\s*/(\S+)~i', trim($line), $m)) {
            $p = rtrim($m[1], '/');
            if ($p !== '' && !in_array($p, $targets, true)) { $targets[] = $p; }
        }
    }
    $targets = array_slice(array_unique($targets), 0, 90);
    $results  = [];
    $queue    = $targets;
    $deadline = microtime(true) + 25.0;   // hard ceiling for whole probe run

    while ($queue && microtime(true) < $deadline) {
        $batch = array_splice($queue, 0, $max_conc);
        $mh = curl_multi_init();
        $handles = [];
        foreach ($batch as $path) {
            $url = $base . '/' . ltrim($path, '/');
            $ch = curl_init($url);
            curl_setopt_array($ch, vs_curl_defaults());
            curl_setopt_array($ch, [
                CURLOPT_HEADER         => true,
                CURLOPT_NOBODY         => false,
                CURLOPT_TIMEOUT_MS     => 8000,
                CURLOPT_FOLLOWLOCATION => false,
                CURLOPT_COOKIE         => $cookie_hdr,
            ]);
            curl_multi_add_handle($mh, $ch);
            $handles[$path] = $ch;
        }
        do {
            curl_multi_exec($mh, $running);
            if (microtime(true) > $deadline) { break; }
            curl_multi_select($mh, 0.2);
        } while ($running > 0);

        foreach ($handles as $path => $ch) {
            $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
            $size = (int)curl_getinfo($ch, CURLINFO_CONTENT_LENGTH_DOWNLOAD_T);
            $resp = curl_multi_getcontent($ch);
            // Separate headers and body explicitly. CONTENT_LENGTH is -1 on
            // chunked responses; strlen($resp) would include header bytes.
            $hdr = '';
            $body = '';
            if (is_string($resp) && $resp !== '') {
                $sep = strpos($resp, "\r\n\r\n");
                $hdr  = ($sep !== false) ? substr($resp, 0, $sep) : substr($resp, 0, 4096);
                $body = ($sep !== false) ? substr($resp, $sep + 4) : $resp;
            }
            $body_len = strlen($body);
            if ($size === -1 || $size === 0) { $size = $body_len; }
            $contentType = (string)vs_extract_header($hdr, 'Content-Type');
            curl_multi_remove_handle($mh, $ch);
            curl_close($ch);

            // Only confirmed content responses (200/206) are hits. Redirects,
            // 403/407/5xx and WAF challenge pages are not proof of a resource
            // and previously produced false exposure findings on CDN/WAF sites.
            if ($code !== 200 && $code !== 206) {
                continue;
            }
            // Soft-404 filter: compare against the random-miss baseline both by
            // status+length and by normalized body content.
            $soft404 = ($code === $miss_code && $miss_len !== null
                    && abs($body_len - $miss_len) <= max(48, (int)round($miss_len * 0.03)));
            if (!$soft404 && $miss_norm !== '' && $body !== ''
                && $normBody($body) === $miss_norm) {
                $soft404 = true;
            }
            if ($soft404) {
                continue;
            }
            if (!$verifySensitive($path, $body, $contentType)) {
                continue;
            }
            $results[] = [
                'path'           => '/' . ltrim($path, '/'),
                'status'         => $code,
                'length'         => $size,
                'server_header'  => vs_extract_header($hdr, 'Server'),
                'content_type'   => $contentType,
                'sensitive_verified' => $isSensitivePath($path),
            ];
        }
        curl_multi_close($mh);
    }

    usort($results, fn($a, $b) => ($a['status'] <=> $b['status']) ?: strcmp($a['path'], $b['path']));
    return ['base_url' => $base, 'paths_tested' => count($targets), 'hits' => $results, 'baseline_status' => $bl['code']];
}

