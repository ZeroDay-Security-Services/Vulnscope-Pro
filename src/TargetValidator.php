<?php
/**
 * VulnScope Pro — target validation, resolution & port-scan engines.
 */
declare(strict_types=1);


/**
 * Accept a user-supplied Cookie header value (authenticated scans).
 */
function vs_sanitize_cookie(string $cookie): string {
    $cookie = str_replace(["\r", "\n"], '', $cookie);
    return (strlen($cookie) > 1200) ? substr($cookie, 0, 1200) : $cookie;
}



/**
 * Validate and resolve a target with a user-facing failure reason.
 *
 * @return array{ok:bool,error?:string,host?:string,ip?:string,port?:?int}
 */
function vs_target_validate(string $target): array {
    $target = trim($target);
    if ($target === '') {
        return ['ok' => false, 'error' => 'Enter a target hostname, IP address, or URL.'];
    }
    if (preg_match('/[\s\x00-\x1F\x7F]/', $target)) {
        return ['ok' => false, 'error' => 'Invalid target: remove spaces from the hostname or URL.'];
    }
    if (preg_match('#^[a-z][a-z0-9+.\-]*://#i', $target) && !preg_match('#^https?://#i', $target)) {
        return ['ok' => false, 'error' => 'Invalid URL: only http:// and https:// targets are supported.'];
    }

    $hostPart = preg_replace('#^https?://#i', '', $target);
    $hostPart = preg_split('~[/?#]~', (string)$hostPart, 2)[0] ?? '';
    if ($hostPart === '') {
        return ['ok' => false, 'error' => 'Invalid hostname or URL. Enter a valid domain or IPv4 address.'];
    }
    if (str_contains($hostPart, '@')) {
        return ['ok' => false, 'error' => 'Invalid target: remove credentials from the URL.'];
    }
    if (str_starts_with($hostPart, '[') || substr_count($hostPart, ':') > 1) {
        return ['ok' => false, 'error' => 'Invalid hostname or URL. Enter a domain name or IPv4 address.'];
    }

    $portSpecified = null;
    if (str_contains($hostPart, ':')) {
        [$hostPart, $portRaw] = explode(':', $hostPart, 2);
        if ($portRaw === '' || !ctype_digit($portRaw) || (int)$portRaw < 1 || (int)$portRaw > 65535) {
            return ['ok' => false, 'error' => 'Invalid port: use a number between 1 and 65535.'];
        }
        $portSpecified = (int)$portRaw;
    }

    $host = rtrim($hostPart, '.');
    if ($host === '' || strlen($host) > 253) {
        return ['ok' => false, 'error' => 'Invalid hostname or URL. Enter a valid domain or IPv4 address.'];
    }

    $isIpv4 = filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
    if (!$isIpv4) {
        $label = '[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?';
        if (!preg_match('/^(?:' . $label . '\.)+' . $label . '$/', $host)) {
            return ['ok' => false, 'error' => 'Invalid hostname or URL. Enter a valid domain (for example example.com) or IPv4 address.'];
        }
        $resolved = @gethostbyname($host);
        if (!is_string($resolved) || !filter_var($resolved, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return ['ok' => false, 'error' => 'Hostname could not be resolved. Check the spelling of the hostname or URL and try again.'];
        }
        $ip = $resolved;
    } else {
        $ip = $host;
    }

    if (!ALLOW_INTERNAL_SCAN) {
        $private = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8'];
        foreach ($private as $range) {
            [$subnet, $mask] = explode('/', $range);
            if ((ip2long($ip) & ~((1 << (32 - $mask)) - 1)) === ip2long($subnet)) {
                return ['ok' => false, 'error' => 'Private or internal addresses are not allowed for scanning.'];
            }
        }
    }

    return ['ok' => true, 'host' => $host, 'ip' => $ip, 'port' => $portSpecified];
}

function validate_target(string $target): array|false {
    $result = vs_target_validate($target);
    if (empty($result['ok'])) return false;
    return ['host' => $result['host'], 'ip' => $result['ip'], 'port' => $result['port'] ?? null];
}

/**
 * Shared API helper: validate target or emit a JSON 400 with the public reason.
 * Returns the validated target array.
 */
function vs_api_require_target(string $targetRaw): array {
    $result = vs_target_validate($targetRaw);
    if (empty($result['ok'])) {
        http_response_code(400);
        echo json_encode([
            'success' => false,
            'message' => (string)($result['error'] ?? 'Invalid or unreachable target.'),
        ], JSON_UNESCAPED_UNICODE);
        exit;
    }
    return [
        'host' => (string)$result['host'],
        'ip'   => (string)$result['ip'],
        'port' => $result['port'] ?? null,
    ];
}



/**
 * Fallback port probe used only when Nmap is unavailable (or disabled).
 *
 * This is deliberately honest: the port number supplies the conventional
 * service name, but product/version are only reported when a real banner or
 * protocol response contains them. It never invents "Apache httpd" just
 * because port 80 is open. The XML keeps the same shape as Nmap so the rest
 * of the scanner can parse either engine.
 */
function php_socket_scan(string $host, string $ip): string {
    // Conventional service names by port (IANA assignments). No product names.
    $service_names = [
        21 => 'ftp', 22 => 'ssh', 23 => 'telnet', 25 => 'smtp', 53 => 'domain',
        80 => 'http', 110 => 'pop3', 111 => 'rpcbind', 135 => 'msrpc',
        139 => 'netbios-ssn', 143 => 'imap', 443 => 'https', 445 => 'microsoft-ds',
        465 => 'smtps', 514 => 'shell', 587 => 'submission', 631 => 'ipp',
        993 => 'imaps', 995 => 'pop3s', 1433 => 'ms-sql-s', 1521 => 'oracle',
        2049 => 'nfs', 2375 => 'docker', 2376 => 'docker-tls', 3000 => 'http',
        3306 => 'mysql', 3389 => 'ms-wbt-server', 4848 => 'glassfish',
        5432 => 'postgresql', 5601 => 'kibana', 5900 => 'vnc', 5985 => 'wsman',
        6379 => 'redis', 6443 => 'kubernetes', 7001 => 'weblogic', 8008 => 'http',
        8080 => 'http', 8081 => 'http', 8443 => 'https', 8888 => 'http',
        9000 => 'http', 9090 => 'http', 9200 => 'http', 9300 => 'elasticsearch',
        10250 => 'kubelet', 11211 => 'memcached', 15672 => 'http',
        27017 => 'mongodb', 50070 => 'http',
    ];
    $http_ports = [80, 443, 2375, 2376, 3000, 4848, 5601, 6443, 7001, 8008, 8080, 8081,
                   8443, 8888, 9000, 9090, 9200, 10250, 15672, 50070];
    $tls_ports  = [443, 2376, 8443, 6443];

    // 1. Fast asynchronous connect probe.
    $sockets = [];
    foreach ($service_names as $port => $svc) {
        $ctx = stream_context_create(['socket' => ['so_reuseaddr' => true]]);
        $sock = @stream_socket_client(
            "tcp://{$ip}:{$port}", $errno, $errstr, 1.2,
            STREAM_CLIENT_ASYNC_CONNECT | STREAM_CLIENT_CONNECT,
            $ctx
        );
        if ($sock !== false) {
            stream_set_blocking($sock, false);
            $sockets[$port] = $sock;
        }
    }

    $open_ports = [];
    if ($sockets) {
        $read = null;
        $write = array_values($sockets);
        $except = null;
        $ready = @stream_select($read, $write, $except, 1, 500000);
        if ($ready) {
            foreach ($sockets as $port => $sock) {
                // A completed connect has a peer name; a refused non-blocking
                // connection does not. This avoids reporting filtered ports.
                $peer = @stream_socket_get_name($sock, true);
                if (is_string($peer) && $peer !== '') {
                    $open_ports[$port] = $peer;
                }
            }
        }
    }

    // 2. Read real protocol banners for open ports.
    $banners = [];
    foreach ($open_ports as $port => $peer) {
        $sock = $sockets[$port];
        stream_set_blocking($sock, true);
        stream_set_timeout($sock, 2);

        if (in_array($port, $tls_ports, true)) {
            @stream_socket_enable_crypto($sock, true, STREAM_CRYPTO_METHOD_TLS_CLIENT);
        }

        $banner = '';
        if (in_array($port, $http_ports, true)) {
            @fwrite($sock, "GET / HTTP/1.0\r\nHost: {$host}\r\nUser-Agent: VulnScope-Pro/6.0\r\nConnection: close\r\n\r\n");
            $banner = (string)@stream_get_contents($sock, 4096);
            if ($port === 2375 || $port === 2376) {
                @fclose($sock);
                $sock = @stream_socket_client(($port === 2376 ? 'tls' : 'tcp') . "://{$ip}:{$port}", $e1, $e2, 2);
                if ($sock) {
                    @fwrite($sock, "GET /version HTTP/1.0\r\nHost: {$host}\r\nConnection: close\r\n\r\n");
                    $banner = (string)@stream_get_contents($sock, 4096);
                }
            }
        } elseif ($port === 6379) {
            @fwrite($sock, "INFO server\r\n");
            $banner = (string)@stream_get_contents($sock, 2048);
        } elseif ($port === 11211) {
            @fwrite($sock, "version\r\n");
            $banner = (string)@stream_get_contents($sock, 512);
        } elseif ($port === 3306) {
            $banner = (string)@fread($sock, 128);
        } else {
            $banner = (string)@fgets($sock, 512);
            // SMTP/POP3/IMAP greetings are single lines; FTP/SSH too.
        }
        if ($sock) { @fclose($sock); }
        $banners[$port] = trim(preg_replace('/[^\x20-\x7E\r\n\t]/', '', $banner));
    }

    // 3. Derive product/version only from the observed banner/response.
    $xml_ports = '';
    foreach ($service_names as $port => $svcname) {
        if (!isset($open_ports[$port])) {
            if (isset($sockets[$port])) { @fclose($sockets[$port]); }
            continue;
        }
        [$product, $version] = vs_banner_product($port, $banners[$port] ?? '');
        $attrs = ' name="' . htmlspecialchars($svcname, ENT_XML1 | ENT_QUOTES, 'UTF-8') . '"'
            . ' method="probed"';
        if ($product !== '') {
            $attrs .= ' product="' . htmlspecialchars($product, ENT_XML1 | ENT_QUOTES, 'UTF-8') . '"';
        }
        if ($version !== '') {
            $attrs .= ' version="' . htmlspecialchars($version, ENT_XML1 | ENT_QUOTES, 'UTF-8') . '"';
        }
        $xml_ports .= '<port protocol="tcp" portid="' . $port . '">'
            . '<state state="open" reason="tcp-connect"/>'
            . '<service' . $attrs . '/>'
            . '</port>' . "\n";
    }

    return '<?xml version="1.0" encoding="UTF-8"?>' . "\n"
        . '<nmaprun scanner="php-socket-fallback" args="php_socket_scan" version="6.0" xmloutputversion="1.05">' . "\n"
        . '<host><status state="up" reason="user-set"/>'
        . '<address addr="' . htmlspecialchars($ip, ENT_XML1 | ENT_QUOTES, 'UTF-8') . '" addrtype="ipv4"/>'
        . '<ports>' . $xml_ports . '</ports></host>' . "\n"
        . '</nmaprun>';
}

/**
 * Parse product/version evidence out of a real service response.
 * Returns ['', ''] when the response contains no reliable fingerprint.
 */
function vs_banner_product(int $port, string $banner): array {
    $banner = trim($banner);
    if ($banner === '') {
        return ['', ''];
    }

    // HTTP response: use the Server header (and Docker's JSON version API).
    if (preg_match('/^HTTP\/\d\.\d\s+\d+/i', $banner) || stripos($banner, 'HTTP/') !== false) {
        $server = '';
        if (preg_match('/^Server:\s*(.+)$/mi', $banner, $m)) {
            $server = trim($m[1]);
        }
        if (($port === 2375 || $port === 2376) && preg_match('/"Version"\s*:\s*"([^"]+)"/', $banner, $m)) {
            return ['Docker Engine', $m[1]];
        }
        if ($server !== '') {
            // "Apache/2.4.49 (Ubuntu)" -> product Apache httpd, version 2.4.49.
            if (preg_match('/^(Apache)\/?([0-9][0-9A-Za-z.\-]*)?/i', $server, $m)) {
                return ['Apache httpd', $m[2] ?? ''];
            }
            if (preg_match('/^(nginx)\/?([0-9][0-9A-Za-z.\-]*)?/i', $server, $m)) {
                return ['nginx', $m[2] ?? ''];
            }
            if (preg_match('/^(Microsoft-IIS)\/?([0-9][0-9A-Za-z.\-]*)?/i', $server, $m)) {
                return ['Microsoft IIS httpd', $m[2] ?? ''];
            }
            if (preg_match('/^(LiteSpeed)\/?([0-9][0-9A-Za-z.\-]*)?/i', $server, $m)) {
                return ['LiteSpeed', $m[2] ?? ''];
            }
            if (preg_match('/^(Caddy)\/?([0-9][0-9A-Za-z.\-]*)?/i', $server, $m)) {
                return ['Caddy', $m[2] ?? ''];
            }
            return [$server, ''];
        }
        if (preg_match('/"version"\s*:\s*"([0-9][^"]*)"/i', $banner, $m)) {
            return ['Elasticsearch', $m[1]];
        }
        return ['', ''];
    }

    // SSH identification string: SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5
    if (preg_match('/^SSH-([0-9.]+)-(\S+)/', $banner, $m)) {
        $software = $m[2];
        $version = '';
        if (preg_match('/^(.+?)[_-]v?([0-9][0-9A-Za-z.\-]*)$/', $software, $vm)) {
            $software = $vm[1];
            $version = $vm[2];
        }
        return [$software !== '' ? $software : 'SSH', $version];
    }

    // FTP/other greeting: 220 (vsFTPd 3.0.3)
    if (preg_match('/^(?:220[- ])?\(?([A-Za-z][A-Za-z0-9 ._\-]{1,40}?)\s+v?([0-9][0-9A-Za-z.\-]*)\)?\s*$/i', $banner, $m)) {
        return [trim($m[1]), $m[2]];
    }
    if (preg_match('/^(?:220[- ])?([A-Za-z][A-Za-z0-9._\-]{1,40})\s+v?([0-9][0-9A-Za-z.\-]*)/i', $banner, $m)) {
        return [trim($m[1]), $m[2]];
    }

    // MySQL handshake contains "5.7.42-0ubuntu0.18.04.1" as printable text.
    if ($port === 3306 && preg_match('/([0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.\-_]*)/', $banner, $m)) {
        return ['MySQL', $m[1]];
    }

    // Redis INFO: redis_version:7.0.11
    if ($port === 6379 && preg_match('/redis_version:([0-9][0-9A-Za-z.\-]*)/i', $banner, $m)) {
        return ['Redis', $m[1]];
    }

    // Memcached: VERSION 1.6.9
    if ($port === 11211 && preg_match('/^VERSION\s+([0-9][0-9A-Za-z.\-]*)/i', $banner, $m)) {
        return ['Memcached', $m[1]];
    }

    return ['', ''];
}


/**
 * Backwards-compatible entry point. New code calls vs_nmap_scan(); this
 * wrapper keeps the legacy endpoint working and always prefers the real Nmap
 * engine when it is installed.
 */
function run_nmap(string $target): string {
    $scan = vs_nmap_scan($target, ['profile' => 'service', 'fallback' => true, 'timeout' => 240]);
    if (!empty($scan['xml']) && is_string($scan['xml'])) {
        return $scan['xml'];
    }
    // Reconstruct a minimal document when Nmap failed before producing XML.
    $ip = filter_var($target, FILTER_VALIDATE_IP) ? $target : @gethostbyname($target);
    if (!is_string($ip) || !filter_var($ip, FILTER_VALIDATE_IP)) {
        throw new Exception("DNS resolution failed for: {$target}");
    }
    return php_socket_scan($target, $ip);
}
