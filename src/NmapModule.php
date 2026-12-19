<?php
/**
 * VulnScope Pro — real Nmap engine.
 *
 * Responsibilities:
 *   - locate/validate the Nmap binary (PATH, NMAP_PATH, common install dirs)
 *   - run bounded scans without a shell (proc_open argument array)
 *   - parse Nmap XML into services, CPEs, NSE scripts and OS matches
 *   - convert NSE vulnerability scripts into scanner findings
 *   - provide an explicit native-socket fallback when Nmap is unavailable
 *
 * There is intentionally no "pretend Nmap" mode: if the binary is missing the
 * result says so, and the fallback is labelled as a fallback in the response.
 */
declare(strict_types=1);

/**
 * Is the Nmap engine enabled by configuration?
 *
 * NMAP_ENABLE=0 is useful for hardened deployments that only allow the native
 * socket probe. Unset/empty means enabled.
 */
function vs_nmap_enabled(): bool
{
    $value = getenv('NMAP_ENABLE');
    if ($value === false || trim((string)$value) === '') {
        return true;
    }
    return filter_var($value, FILTER_VALIDATE_BOOLEAN);
}

/** Browser user agent used for NSE HTTP checks (CDN WAFs reject Nmap's default UA). */
function vs_nmap_browser_useragent(): string
{
    return 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36';
}

/** NSE script-args: browser UA plus vhost/SNI arguments when scanning a hostname. */
function vs_nmap_script_args(string $target = ''): string
{
    // Single-quote the UA so Nmap's comma-separated script-args parser keeps
    // the comma inside "(KHTML, like Gecko)" intact.
    $parts = ["http.useragent='" . vs_nmap_browser_useragent() . "'"];
    $host = trim($target);
    if ($host !== '' && !filter_var($host, FILTER_VALIDATE_IP)) {
        $safeHost = preg_replace('/[^A-Za-z0-9.\-]/', '', $host);
        if ($safeHost !== '') {
            $parts[] = 'http.host=' . $safeHost;
            $parts[] = 'tls.servername=' . $safeHost;
        }
    }
    return implode(',', $parts);
}

/**
 * Run a command with an argument array (no shell interpolation), collecting
 * stdout/stderr and enforcing a wall-clock timeout.
 *
 * @return array{ok:bool,code:int,stdout:string,stderr:string,timed_out:bool,duration_ms:int,error:string}
 */
function vs_proc_run(array $args, int $timeout = 60): array
{
    $started = microtime(true);
    $result = [
        'ok'         => false,
        'code'       => -1,
        'stdout'     => '',
        'stderr'     => '',
        'timed_out'  => false,
        'duration_ms'=> 0,
        'error'      => '',
    ];

    if (!function_exists('proc_open')) {
        $result['error'] = 'proc_open() is disabled in this PHP build.';
        return $result;
    }
    if (!$args) {
        $result['error'] = 'Empty command.';
        return $result;
    }

    $descriptors = [
        1 => ['pipe', 'w'],
        2 => ['pipe', 'w'],
    ];

    // Passing an array means PHP opens the process directly (no shell), which
    // removes quoting/injection issues for targets and script expressions.
    $proc = @proc_open($args, $descriptors, $pipes, null, null, ['bypass_shell' => true]);
    if (!is_resource($proc)) {
        // Older PHP/OS combinations occasionally reject array commands; fall
        // back to a correctly escaped string.
        $cmd = implode(' ', array_map('escapeshellarg', $args));
        $proc = @proc_open($cmd, $descriptors, $pipes);
    }
    if (!is_resource($proc)) {
        $result['error'] = 'Unable to start the process.';
        return $result;
    }

    stream_set_blocking($pipes[1], false);
    stream_set_blocking($pipes[2], false);

    $exitCode = -1;
    $timedOut = false;
    while (true) {
        $status = proc_get_status($proc);

        $chunk = stream_get_contents($pipes[1]);
        if (is_string($chunk) && $chunk !== '') {
            $result['stdout'] .= $chunk;
        }
        $chunk = stream_get_contents($pipes[2]);
        if (is_string($chunk) && $chunk !== '') {
            $result['stderr'] .= $chunk;
        }

        if (!$status['running']) {
            $exitCode = (int)$status['exitcode'];
            break;
        }
        if ((microtime(true) - $started) > $timeout) {
            $timedOut = true;
            @proc_terminate($proc, 9);
            break;
        }
        usleep(50000);
    }

    // Drain anything buffered after termination.
    $chunk = stream_get_contents($pipes[1]);
    if (is_string($chunk) && $chunk !== '') {
        $result['stdout'] .= $chunk;
    }
    $chunk = stream_get_contents($pipes[2]);
    if (is_string($chunk) && $chunk !== '') {
        $result['stderr'] .= $chunk;
    }
    @fclose($pipes[1]);
    @fclose($pipes[2]);
    $closed = @proc_close($proc);
    if ($exitCode < 0 && is_int($closed)) {
        $exitCode = $closed;
    }

    $result['code']       = $exitCode;
    $result['timed_out']  = $timedOut;
    $result['ok']         = !$timedOut && $exitCode === 0;
    $result['duration_ms']= (int)((microtime(true) - $started) * 1000);
    return $result;
}

/** Read and validate a candidate Nmap binary; return version string or null. */
function vs_nmap_probe_version(string $binary): ?string
{
    $run = vs_proc_run([$binary, '--version'], 12);
    $text = $run['stdout'] . "\n" . $run['stderr'];
    if (preg_match('/Nmap version\s+([0-9][0-9A-Za-z.\-]*)/i', $text, $m)) {
        return $m[1];
    }
    return null;
}

/** Locate a working Nmap binary once per request. */
function vs_nmap_binary(): ?string
{
    static $resolved = null;
    static $checked  = false;
    if ($checked) {
        return $resolved;
    }
    $checked = true;

    if (!vs_nmap_enabled()) {
        return null;
    }

    $candidates = [];
    $configured = trim((string)(defined('NMAP_PATH') ? NMAP_PATH : getenv('NMAP_PATH')));
    if ($configured !== '') {
        $candidates[] = $configured;
    }

    if (DIRECTORY_SEPARATOR === '\\') {
        $candidates = array_merge($candidates, [
            'C:\\Program Files\\Nmap\\nmap.exe',
            'C:\\Program Files\\Nmap\\bin\\nmap.exe',
            'C:\\Program Files (x86)\\Nmap\\nmap.exe',
            'C:\\Program Files (x86)\\Nmap\\bin\\nmap.exe',
        ]);
        $pf   = (string)getenv('ProgramFiles');
        $pf86 = (string)getenv('ProgramFiles(x86)');
        $lad  = (string)getenv('LOCALAPPDATA');
        if ($pf !== '') {
            $candidates[] = $pf . '\\Nmap\\nmap.exe';
            $candidates[] = $pf . '\\Nmap\\bin\\nmap.exe';
        }
        if ($pf86 !== '') {
            $candidates[] = $pf86 . '\\Nmap\\nmap.exe';
            $candidates[] = $pf86 . '\\Nmap\\bin\\nmap.exe';
        }
        if ($lad !== '') {
            $candidates[] = $lad . '\\Programs\\Nmap\\nmap.exe';
            $candidates[] = $lad . '\\Programs\\Nmap\\bin\\nmap.exe';
        }
        if (function_exists('shell_exec')) {
            $where = @shell_exec('where.exe nmap 2>NUL');
            if (!is_string($where) || trim($where) === '') {
                $where = @shell_exec('where nmap 2>NUL');
            }
            if (is_string($where)) {
                foreach (preg_split('/\r?\n/', $where) as $line) {
                    if (trim($line) !== '') {
                        $candidates[] = trim($line);
                    }
                }
            }
            // Windows installers register Nmap under the uninstall key with an
            // InstallLocation value; read it in case PATH was never refreshed.
            foreach ([
                'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Nmap',
                'HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Nmap',
            ] as $regKey) {
                $out = @shell_exec('reg query "' . $regKey . '" /v InstallLocation 2>NUL');
                if (is_string($out) && preg_match('/InstallLocation\s+REG_\w+\s+(.+)/i', $out, $m)) {
                    $loc = rtrim(trim($m[1]), "\\/");
                    if ($loc !== '') {
                        $candidates[] = $loc . '\\nmap.exe';
                        $candidates[] = $loc . '\\bin\\nmap.exe';
                    }
                }
            }
        }
    } else {
        $candidates = array_merge($candidates, [
            '/usr/bin/nmap',
            '/usr/local/bin/nmap',
            '/bin/nmap',
            '/opt/homebrew/bin/nmap',
        ]);
        if (function_exists('shell_exec')) {
            $which = @shell_exec('command -v nmap 2>/dev/null');
            if (is_string($which)) {
                foreach (preg_split('/\r?\n/', $which) as $line) {
                    if (trim($line) !== '') {
                        $candidates[] = trim($line);
                    }
                }
            }
        }
    }

    foreach (array_unique($candidates) as $candidate) {
        if ($candidate === '' || !@is_file($candidate)) {
            continue;
        }
        if (DIRECTORY_SEPARATOR !== '\\' && !@is_executable($candidate)) {
            continue;
        }
        if (vs_nmap_probe_version($candidate) !== null) {
            $resolved = $candidate;
            return $resolved;
        }
    }
    return null;
}

function vs_nmap_version(): ?string
{
    static $version = false;
    if ($version !== false) {
        return $version;
    }
    $binary = vs_nmap_binary();
    $version = $binary ? vs_nmap_probe_version($binary) : null;
    return $version;
}

/** Count bundled NSE scripts (used by status endpoint and UI). */
function vs_nmap_script_count(): int
{
    $binary = vs_nmap_binary();
    if ($binary === null) {
        return 0;
    }
    $base = dirname($binary);
    $dirs = [
        $base . DIRECTORY_SEPARATOR . 'scripts',
        $base . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'share' . DIRECTORY_SEPARATOR . 'nmap' . DIRECTORY_SEPARATOR . 'scripts',
        $base . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'nmap' . DIRECTORY_SEPARATOR . 'scripts',
        '/usr/share/nmap/scripts',
    ];
    foreach (array_unique($dirs) as $dir) {
        if (@is_dir($dir)) {
            $files = @glob(rtrim($dir, '/\\') . DIRECTORY_SEPARATOR . '*.nse');
            return is_array($files) ? count($files) : 0;
        }
    }
    return 0;
}

/**
 * Locate the installed NSE script directory.
 *
 * Nmap is usually installed as either `<prefix>/bin/nmap` + `<prefix>/share/nmap`
 * (Linux/macOS) or with a sibling `scripts/` folder (Windows). If the directory
 * cannot be found we return an empty list and skip capability filtering rather
 * than dropping valid scripts.
 */
function vs_nmap_script_dirs(): array
{
    static $dirs = null;
    if ($dirs !== null) {
        return $dirs;
    }
    $dirs = [];
    $binary = vs_nmap_binary();
    if ($binary !== null) {
        $binDir = dirname($binary);
        if (DIRECTORY_SEPARATOR === '\\') {
            $dirs[] = $binDir . DIRECTORY_SEPARATOR . 'scripts';
        } else {
            $dirs[] = $binDir . '/scripts';
            $dirs[] = dirname($binDir) . '/share/nmap/scripts';
            $dirs[] = $binDir . '/../share/nmap/scripts';
        }
    }
    if (DIRECTORY_SEPARATOR === '\\') {
        $dirs[] = 'C:\\Program Files\\Nmap\\scripts';
        $dirs[] = 'C:\\Program Files (x86)\\Nmap\\scripts';
    } else {
        $dirs[] = '/usr/share/nmap/scripts';
        $dirs[] = '/usr/local/share/nmap/scripts';
        $dirs[] = '/opt/homebrew/share/nmap/scripts';
        $dirs[] = '/snap/nmap/current/usr/share/nmap/scripts';
    }
    $dirs = array_values(array_unique(array_filter($dirs, fn($d) => @is_dir($d))));
    return $dirs;
}

/** Does the installed Nmap ship this NSE script? */
function vs_nmap_script_exists(string $script): bool
{
    $dirs = vs_nmap_script_dirs();
    if (!$dirs) {
        return true; // Cannot validate; let Nmap decide.
    }
    foreach ($dirs as $dir) {
        if (is_file($dir . DIRECTORY_SEPARATOR . $script . '.nse')) {
            return true;
        }
    }
    return false;
}

/**
 * Drop explicit NSE scripts that this Nmap build does not ship.
 *
 * Nmap aborts the whole scan (exit=error, zero hosts) when a requested script
 * file is missing. Categories, wildcards and +/− modifiers are left intact;
 * plain script names are checked against the installed script directory.
 */
function vs_nmap_filter_scripts(string $scripts, array &$dropped = []): string
{
    $scripts = trim($scripts);
    if ($scripts === '') {
        return '';
    }
    $categories = [
        'all', 'auth', 'broadcast', 'brute', 'default', 'discovery', 'dos',
        'exploit', 'external', 'fuzzer', 'intrusive', 'malware', 'safe',
        'version', 'vuln',
    ];
    $kept = [];
    foreach (preg_split('/\s*,\s*/', $scripts) as $part) {
        $part = trim($part);
        if ($part === '') {
            continue;
        }
        $bare = ltrim($part, '+-');
        if (in_array(strtolower($bare), $categories, true)) {
            $kept[] = $part;
            continue;
        }
        $dirs = vs_nmap_script_dirs();
        if (!$dirs) {
            $kept[] = $part;
            continue;
        }
        $matched = false;
        if (strpbrk($bare, '*?[') !== false) {
            foreach ($dirs as $dir) {
                if (glob($dir . DIRECTORY_SEPARATOR . $bare . '.nse')) {
                    $matched = true;
                    break;
                }
            }
        } else {
            $matched = vs_nmap_script_exists($bare);
        }
        if ($matched) {
            $kept[] = $part;
        } else {
            $dropped[] = $part;
        }
    }
    return implode(',', $kept);
}

/**
 * A conservative NSE set used by the normal deep profile. These scripts are
 * read-only checks (no exploit payloads or denial-of-service probes). The list
 * is filtered against the installed Nmap package so a missing optional script
 * can never abort the whole scan.
 */
function vs_nmap_safe_scripts(): string
{
    static $cached = null;
    if ($cached !== null) {
        return $cached;
    }
    $base = [
        'ftp-anon',
        'http-headers',
        'http-trace',
        'http-default-accounts',
        'http-shellshock',
        'http-vuln-cve2017-5638',
        'http-vuln-cve2014-3704',
        'http-vuln-cve2012-1823',
        'http-vuln-cve2015-1635',
        'http-vuln-cve2013-0156',
        'smb-vuln-ms17-010',
        'smb-vuln-ms08-067',
        'smb-vuln-conficker',
        'smb-vuln-cve2009-3103',
        'ssl-heartbleed',
        'ssl-poodle',
        'ssl-drown',
        'ssl-ccs-injection',
        'rdp-vuln-ms12-020',
        'mysql-empty-password',
        'ms-sql-empty-password',
    ];
    if (vs_nmap_script_dirs()) {
        $base = array_values(array_filter($base, 'vs_nmap_script_exists'));
    }
    $cached = implode(',', $base);
    return $cached;
}

/** Internal engine status (may include deployment diagnostics). */
function vs_nmap_status(): array
{
    $binary = vs_nmap_binary();
    $version = vs_nmap_version();
    return [
        'available'    => $binary !== null,
        'engine'       => $binary !== null ? 'nmap' : 'socket-fallback',
        'binary'       => $binary,
        'version'      => $version,
        'script_count' => vs_nmap_script_count(),
        'enabled'      => vs_nmap_enabled(),
        'install_hint' => $binary !== null
            ? 'Nmap is installed and ready.'
            : (DIRECTORY_SEPARATOR === '\\'
                ? 'Nmap was not found. Install it with "winget install Insecure.Nmap" (or the official installer), then restart PHP/your shell; or run VulnScope Pro with Docker, which bundles Nmap; or set NMAP_PATH to nmap.exe. Without Nmap the scanner uses the labelled PHP socket fallback.'
                : 'Nmap was not found. Install it with "apt-get install nmap" (or your package manager) or set NMAP_PATH; the Docker image bundles Nmap. Without Nmap the scanner uses the labelled PHP socket fallback.'),
    ];
}

/**
 * Public engine status. Deliberately omits binary paths, install commands and
 * process diagnostics: the browser only needs to know whether the engine is
 * usable.
 */
function vs_nmap_status_public(): array
{
    $status = vs_nmap_status();
    return [
        'available'    => (bool)$status['available'],
        'engine'       => (string)$status['engine'],
        'version'      => (string)($status['version'] ?? ''),
        'script_count' => (int)$status['script_count'],
        'enabled'      => (bool)$status['enabled'],
    ];
}

/** Sanitise a port list (`80,443,8000-8100` or `all`). */
function vs_nmap_sanitize_ports(string $ports): string
{
    $ports = trim($ports);
    if ($ports === '' || strtolower($ports) === 'default') {
        return '';
    }
    if (strtolower($ports) === 'all') {
        return 'all';
    }
    if (strlen($ports) > 500 || !preg_match('/^[0-9,\-]+$/', $ports)) {
        return '';
    }
    return $ports;
}

/** Sanitise an NSE script expression. */
function vs_nmap_sanitize_scripts(string $scripts): string
{
    $scripts = trim($scripts);
    if ($scripts === '' || strlen($scripts) > 300) {
        return '';
    }
    if (!preg_match('/^[A-Za-z0-9_,.*+\- ()]+$/', $scripts)) {
        return '';
    }
    return $scripts;
}

/**
 * Normalise Nmap's CPE 2.2 URIs (`cpe:/a:vendor:product:1.2`) to the CPE 2.3
 * formatted-string syntax used by NVD and Vulnerability-Lookup.
 */
function vs_cpe_normalize(string $cpe): string
{
    $cpe = trim($cpe);
    if ($cpe === '') {
        return '';
    }
    if (stripos($cpe, 'cpe:2.3:') === 0) {
        return $cpe;
    }
    if (stripos($cpe, 'cpe:/') !== 0) {
        return '';
    }
    $parts = explode(':', substr($cpe, 5));
    $part = $parts[0] ?? '';
    if (!in_array($part, ['a', 'o', 'h'], true)) {
        return '';
    }
    $fields = array_slice($parts, 1);
    $vendor = $fields[0] ?? '*';
    $product = $fields[1] ?? '*';
    $version = $fields[2] ?? '*';
    $update = $fields[3] ?? '*';
    $edition = $fields[4] ?? '*';
    $language = $fields[5] ?? '*';
    $fields = [$part, $vendor, $product, $version, $update, $edition, $language, '*', '*', '*', '*'];
    $fields = array_map(fn($v) => ($v === '') ? '*' : $v, $fields);
    return 'cpe:2.3:' . implode(':', $fields);
}

/** Extract vendor/product from either CPE syntax; returns [vendor, product]. */
function vs_cpe_vendor_product(string $cpe): array
{
    $cpe = trim($cpe);
    if (stripos($cpe, 'cpe:2.3:') === 0) {
        $parts = explode(':', substr($cpe, 8));
        return [$parts[1] ?? '', $parts[2] ?? ''];
    }
    if (stripos($cpe, 'cpe:/') === 0) {
        $parts = explode(':', substr($cpe, 5));
        return [$parts[1] ?? '', $parts[2] ?? ''];
    }
    return ['', ''];
}

/** True when a CPE pins an explicit version (not a wildcard/range marker). */
function vs_cpe_has_version(string $cpe): bool
{
    if (stripos($cpe, 'cpe:2.3:') === 0) {
        $parts = explode(':', substr($cpe, 8));
        $version = $parts[3] ?? '*';
    } elseif (stripos($cpe, 'cpe:/') === 0) {
        $parts = explode(':', substr($cpe, 5));
        $version = $parts[3] ?? '*';
    } else {
        return false;
    }
    return $version !== '' && $version !== '*' && strtolower($version) !== 'any';
}

/**
 * Resolve every IPv4 address for a hostname. Used only for bounded
 * fingerprint retries against the same authorized target.
 */
function vs_nmap_resolve_ipv4(string $host, bool $includeDoh = false): array
{
    $host = trim($host);
    if ($host === '') return [];
    if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) return [$host];
    if (filter_var($host, FILTER_VALIDATE_IP)) return [];
    $ips = [];
    $records = @dns_get_record($host, DNS_A);
    if (is_array($records)) {
        foreach ($records as $rec) {
            $ip = (string)($rec['ip'] ?? '');
            if ($ip !== '' && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) $ips[] = $ip;
        }
    }
    if (!$ips) {
        $list = @gethostbynamel($host);
        if (is_array($list)) {
            foreach ($list as $ip) {
                if (is_string($ip) && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) $ips[] = $ip;
            }
        }
    }
    if ($includeDoh && function_exists('curl_multi_init')) {
        // Rotating CDN A records can pin the local resolver to one edge. Also
        // ask public DNS-over-HTTPS resolvers (bounded, best-effort) so the
        // fallback pass can reach other edges of the same authorized hostname.
        $urls = [
            'https://dns.google/resolve?name=' . rawurlencode($host) . '&type=A',
            'https://cloudflare-dns.com/dns-query?name=' . rawurlencode($host) . '&type=A',
            'https://dns.adguard-dns.com/resolve?name=' . rawurlencode($host) . '&type=A',
        ];
        $mh = curl_multi_init();
        $handles = [];
        foreach ($urls as $i => $url) {
            $ch = @curl_init($url);
            if ($ch === false) continue;
            @curl_setopt_array($ch, [
                CURLOPT_RETURNTRANSFER    => true,
                CURLOPT_CONNECTTIMEOUT_MS => 1500,
                CURLOPT_TIMEOUT_MS        => 2500,
                CURLOPT_FOLLOWLOCATION    => true,
                CURLOPT_MAXREDIRS         => 2,
                CURLOPT_SSL_VERIFYPEER    => true,
                CURLOPT_HTTPHEADER        => ['Accept: application/dns-json'],
                CURLOPT_USERAGENT         => vs_nmap_browser_useragent(),
            ]);
            curl_multi_add_handle($mh, $ch);
            $handles[$i] = $ch;
        }
        if ($handles) {
            $running = null;
            do {
                $status = curl_multi_exec($mh, $running);
                if ($running) {
                    @curl_multi_select($mh, 0.25);
                }
            } while ($running && $status === CURLM_OK);
            foreach ($handles as $ch) {
                $body = curl_multi_getcontent($ch);
                $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
                curl_multi_remove_handle($mh, $ch);
                curl_close($ch);
                if ($code >= 400 || !is_string($body) || $body === '') continue;
                $json = json_decode($body, true);
                if (!is_array($json)) continue;
                foreach (($json['Answer'] ?? []) as $ans) {
                    if (!is_array($ans)) continue;
                    $type = $ans['type'] ?? null;
                    if ($type !== 1 && $type !== 'A' && strtoupper((string)$type) !== 'A') continue;
                    $ip = (string)($ans['data'] ?? '');
                    if ($ip !== '' && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) $ips[] = $ip;
                }
            }
            curl_multi_close($mh);
        }
    }
    return array_values(array_unique($ips));
}

/** Does this open port still lack any usable service fingerprint? */
function vs_nmap_port_needs_fingerprint(array $port): bool
{
    $state = strtolower((string)($port['state'] ?? ''));
    if ($state !== 'open' && $state !== 'open|filtered') return false;
    $product = trim((string)($port['product'] ?? ''));
    $hasCpe = !empty($port['cpe']) || !empty($port['cpes']);
    if ($product !== '' || $hasCpe) return false;
    $service = strtolower((string)($port['service'] ?? ''));
    $num = (int)($port['port'] ?? 0);
    if (in_array($service, ['', 'unknown', 'tcpwrapped'], true)) return true;
    return in_array($num, [80, 443, 3000, 5000, 8000, 8008, 8080, 8443, 8888, 9000, 9090], true);
}

/** Does this port carry any real service/product observation from Nmap? */
function vs_nmap_port_has_observed_service(array $port): bool
{
    $state = strtolower((string)($port['state'] ?? ''));
    if ($state !== 'open' && $state !== 'open|filtered') return false;
    $product = trim((string)($port['product'] ?? ''));
    $hasCpe = !empty($port['cpe']) || !empty($port['cpes']);
    if ($product !== '' || $hasCpe) return true;
    $service = strtolower(trim((string)($port['service'] ?? '')));
    return !in_array($service, ['', 'unknown', 'tcpwrapped'], true);
}

/**
 * Focused Nmap probe against one resolved address.
 *
 * With `$scripts` set, the same bounded pass also runs the requested NSE set
 * against that edge. Virtual-hosted targets get explicit HTTP Host/SNI values
 * so probing an A record still evaluates the authorized hostname.
 *
 * @return array{ports:array,scripts:array}
 */
function vs_nmap_probe_fingerprint(
    string $ip,
    array $ports,
    string $binary,
    int $timeout = 15,
    string $scripts = '',
    string $scriptHost = '',
    int $scriptTimeout = 12,
    int $runTimeoutCap = 0
): array {
    $list = [];
    foreach ($ports as $p) {
        $num = (string)($p['port'] ?? '');
        if (preg_match('/^\d+$/', $num)) $list[] = $num;
    }
    $list = array_slice(array_values(array_unique($list)), 0, 24);
    if (!$list) return [];

    // -T5's default RTT timeouts (300ms/250ms) mark distant CDN edges as
    // filtered/tcpwrapped even though the ports answer. Keep -T5's pacing but
    // restore realistic TCP connect/RTT timeouts for reliable detection.
    $args = [
        $binary, '-n', '-Pn', '-T5',
        '--max-rtt-timeout', '2000ms',
        '--initial-rtt-timeout', '1000ms',
        '--reason', '-sT', '-sV',
        '--version-intensity', '5',
        '--max-retries', '1',
    ];
    $runScripts = '';
    if ($scripts !== '') {
        $runScripts = vs_nmap_filter_scripts($scripts);
    }
    if ($runScripts === '') {
        $args[] = '--host-timeout';
        $args[] = max(5, $timeout) . 's';
    } else {
        // A host timeout aborts the whole host mid-NSE and drops collected
        // script output on some Nmap builds; bound scripts individually and
        // rely on the process wall-clock cap below instead.
        $args[] = '--script-args';
        $args[] = vs_nmap_script_args($scriptHost);
        $args[] = '--script';
        $args[] = $runScripts;
        $args[] = '--script-timeout';
        $args[] = max(3, min(30, $scriptTimeout)) . 's';
    }
    $args[] = '--open';
    $args[] = '-p';
    $args[] = implode(',', $list);
    $args[] = '-oX';
    $args[] = '-';
    $args[] = $ip;

    $runTimeout = $runScripts !== '' ? max(45, $timeout + 35) : $timeout + 8;
    if ($runTimeoutCap > 0) {
        $runTimeout = min($runTimeout, max(20, $runTimeoutCap));
    }
    $run = vs_proc_run($args, $runTimeout);
    if (strpos($run['stdout'], '<nmaprun') === false) return [];
    try {
        $parsed = vs_nmap_parse_xml($run['stdout']);
    } catch (Throwable $e) {
        return [];
    }
    return [
        'ports'   => is_array($parsed['ports'] ?? null) ? $parsed['ports'] : [],
        'scripts' => is_array($parsed['scripts'] ?? null) ? $parsed['scripts'] : [],
    ];
}

/** Merge real fingerprint fields from a bounded retry into the primary scan. */
function vs_nmap_apply_fingerprint(array &$scan, array $probePorts): bool
{
    $usable = [];
    foreach ($probePorts as $pp) {
        if (!is_array($pp) || !vs_nmap_port_has_observed_service($pp)) continue;
        $key = (string)($pp['port'] ?? '');
        if ($key !== '') $usable[$key] = $pp;
    }
    if (!$usable) return false;

    $applied = false;
    $merge = function (array &$port) use ($usable, &$applied): void {
        $key = (string)($port['port'] ?? '');
        if ($key === '' || !isset($usable[$key])) return;
        $src = $usable[$key];
        if (!vs_nmap_port_needs_fingerprint($port)) return;
        $before = $port;
        foreach (['service', 'product', 'version', 'extrainfo', 'tunnel', 'method', 'conf', 'cpe', 'cpes'] as $field) {
            if (!isset($src[$field]) || $src[$field] === '' || $src[$field] === []) continue;
            if (in_array($field, ['product', 'version', 'extrainfo', 'service', 'tunnel', 'method', 'conf'], true)) {
                $port[$field] = (string)$src[$field];
            } else {
                $port[$field] = $src[$field];
            }
        }
        if ($port !== $before) $applied = true;
    };

    if (!empty($scan['ports']) && is_array($scan['ports'])) {
        foreach ($scan['ports'] as &$port) {
            if (is_array($port)) $merge($port);
        }
        unset($port);
    }
    if (!empty($scan['hosts']) && is_array($scan['hosts'])) {
        foreach ($scan['hosts'] as &$host) {
            if (!is_array($host) || empty($host['ports']) || !is_array($host['ports'])) continue;
            foreach ($host['ports'] as &$port) {
                if (is_array($port)) $merge($port);
            }
            unset($port);
        }
        unset($host);
    }
    return $applied;
}

/** True when NSE output is only an engine/script failure diagnostic. */
function vs_nmap_script_failed(string $output): bool
{
    return (bool)preg_match('/^\s*(?:ERROR|Failed to|Script execution failed)/i', $output);
}

/** Rank NSE outputs so informative results win over negative/error retries. */
function vs_nmap_script_rank(string $output): int
{
    $output = trim($output);
    if ($output === '' || vs_nmap_script_failed($output)) return 0;
    if (preg_match(
        '/\bNOT\s+VULNERABLE\b|\bnot vulnerable\b|\bnot\s+(?:enabled|allowed|supported|accepted)\b|'
        . '\b(?:does not|doesn\'t|do not|don\'t)\s+(?:allow|support|accept)\b|'
        . '\bno (?:accounts?|users?|logins?|vulnerabilities|issues)\b|couldn\'t find|could not find|'
        . 'nothing found|anonymous ftp login (?:denied|not allowed)|login (?:denied|failed)/i',
        $output
    )) {
        return 1;
    }
    return 2;
}

/** De-duplicate NSE script records by id, keeping the most informative output. */
function vs_nmap_merge_scripts(array $existing, array $incoming): array
{
    $out = [];
    $index = [];
    foreach ($existing as $script) {
        if (!is_array($script)) continue;
        $id = strtolower(trim((string)($script['id'] ?? '')));
        $output = (string)($script['output'] ?? '');
        if ($id === '' || $output === '' || vs_nmap_script_failed($output) || isset($index[$id])) continue;
        $index[$id] = count($out);
        $out[] = $script;
    }
    foreach ($incoming as $script) {
        if (!is_array($script)) continue;
        $id = strtolower(trim((string)($script['id'] ?? '')));
        $output = (string)($script['output'] ?? '');
        if ($id === '' || $output === '' || vs_nmap_script_failed($output)) continue;
        if (!isset($index[$id])) {
            $index[$id] = count($out);
            $out[] = $script;
            continue;
        }
        $current = $out[$index[$id]];
        if (vs_nmap_script_rank($output) > vs_nmap_script_rank((string)($current['output'] ?? ''))) {
            $out[$index[$id]] = $script;
        }
    }
    return $out;
}

/** Merge port and host-level NSE scripts from a fallback probe into the scan. */
function vs_nmap_merge_probe_scripts(array &$scan, array $probe): bool
{
    $incomingByPort = [];
    foreach (($probe['ports'] ?? []) as $pp) {
        if (!is_array($pp) || empty($pp['scripts']) || !is_array($pp['scripts'])) continue;
        $key = (string)($pp['port'] ?? '');
        if ($key === '') continue;
        $incomingByPort[$key] = array_merge($incomingByPort[$key] ?? [], $pp['scripts']);
    }
    $incomingHostScripts = is_array($probe['scripts'] ?? null) ? $probe['scripts'] : [];
    if (!$incomingByPort && !$incomingHostScripts) return false;

    $changed = false;
    $mergePort = function (array &$port) use ($incomingByPort, &$changed): void {
        $key = (string)($port['port'] ?? '');
        if ($key === '' || !isset($incomingByPort[$key])) return;
        $before = is_array($port['scripts'] ?? null) ? $port['scripts'] : [];
        $after = vs_nmap_merge_scripts($before, $incomingByPort[$key]);
        if ($after !== $before) {
            $port['scripts'] = $after;
            $changed = true;
        }
    };

    if (!empty($scan['ports']) && is_array($scan['ports'])) {
        foreach ($scan['ports'] as &$port) {
            if (is_array($port)) $mergePort($port);
        }
        unset($port);
    }
    if (!empty($scan['hosts']) && is_array($scan['hosts'])) {
        foreach ($scan['hosts'] as &$host) {
            if (!is_array($host)) continue;
            if (!empty($host['ports']) && is_array($host['ports'])) {
                foreach ($host['ports'] as &$port) {
                    if (is_array($port)) $mergePort($port);
                }
                unset($port);
            }
            if ($incomingHostScripts) {
                $before = is_array($host['scripts'] ?? null) ? $host['scripts'] : [];
                $after = vs_nmap_merge_scripts($before, $incomingHostScripts);
                if ($after !== $before) {
                    $host['scripts'] = $after;
                    $changed = true;
                }
            }
        }
        unset($host);
    }
    if ($incomingHostScripts) {
        $before = is_array($scan['scripts'] ?? null) ? $scan['scripts'] : [];
        $after = vs_nmap_merge_scripts($before, $incomingHostScripts);
        if ($after !== $before) {
            $scan['scripts'] = $after;
            $changed = true;
        }
    }
    return $changed;
}

/**
 * Run a real Nmap scan and parse its XML.
 *
 * $opts:
 *   profile   fast|service|vuln|full  (default service)
 *   ports     `80,443`, `8000-8100`, `all`
 *   scripts   custom NSE script expression
 *   safe      true disables intrusive NSE scripts
 *   timeout   wall-clock seconds (default 300, max 600)
 *   fallback  allow native socket probe when Nmap is missing/fails
 */
function vs_nmap_scan(string $target, array $opts = []): array
{
    $started = microtime(true);
    $target  = trim($target);
    if ($target === '' || str_starts_with($target, '-')) {
        throw new InvalidArgumentException('Invalid Nmap target.');
    }

    $profiles = ['fast', 'service', 'vuln', 'full'];
    $profile  = strtolower((string)($opts['profile'] ?? 'service'));
    if (!in_array($profile, $profiles, true)) {
        $profile = 'service';
    }
    $safe = !empty($opts['safe']);
    $profileDowngraded = false;
    if ($safe && $profile === 'vuln') {
        $profile = 'service';
        $profileDowngraded = true;
    }

    $binary  = vs_nmap_binary();
    $version = vs_nmap_version();
    $result  = [
        'engine'      => 'nmap',
        'available'   => $binary !== null,
        'fallback'    => false,
        'binary'      => $binary,
        'version'     => $version,
        'profile'     => $profile,
        'target'      => $target,
        'command'     => [],
        'exit_code'   => null,
        'timed_out'   => false,
        'duration_ms' => 0,
        'started_at'  => date('c', (int)$started),
        'xml'         => '',
        'xml_length'  => 0,
        'hosts'       => [],
        'ports'       => [],
        'scripts'     => [],
        'os'          => [],
        'errors'      => [],
        'warnings'    => [],
    ];

    if ($binary === null) {
        $result['engine'] = 'unavailable';
        $result['errors'][] = 'Nmap binary not found. Install nmap or set NMAP_PATH; native socket scan used instead.';
        if (!empty($opts['fallback'])) {
            $fallback = vs_nmap_socket_fallback($target);
            $result = vs_nmap_merge_fallback($result, $fallback);
            $result['engine'] = $fallback['engine'] ?? 'php-socket-fallback';
        }
        $result['duration_ms'] = (int)((microtime(true) - $started) * 1000);
        return $result;
    }

    $disableScripts = !empty($opts['no_scripts']);
    $timeout = max(20, min(600, (int)($opts['timeout'] ?? 300)));
    $ports   = vs_nmap_sanitize_ports((string)($opts['ports'] ?? ''));
    $scripts = $disableScripts ? '' : vs_nmap_sanitize_scripts((string)($opts['scripts'] ?? ''));
    $droppedScripts = [];
    if ($scripts !== '') {
        $scripts = vs_nmap_filter_scripts($scripts, $droppedScripts);
        if ($droppedScripts) {
            $result['warnings'][] = 'Installed Nmap does not ship these NSE scripts; skipped: ' . implode(', ', $droppedScripts) . '.';
        }
        if ($scripts === '' && !$disableScripts && $droppedScripts) {
            $scripts = vs_nmap_safe_scripts();
        }
    }
    if ($safe && $scripts !== '') {
        // Safe mode must not be bypassed through an explicit NSE category or
        // an intrusive script name. Only the read-only allowlist survives.
        $allowed = array_map('trim', explode(',', vs_nmap_safe_scripts()));
        $requested = array_map('trim', explode(',', $scripts));
        $kept = array_values(array_intersect($requested, $allowed));
        if (count($kept) !== count($requested)) {
            $result['warnings'][] = 'Safe mode dropped NSE scripts that are not in the read-only allowlist.';
        }
        $scripts = $kept ? implode(',', $kept) : vs_nmap_safe_scripts();
    }
    if ($profileDowngraded) {
        $result['warnings'][] = 'Safe mode downgraded the vuln profile to service and used the read-only NSE subset.';
    }
    if (!$disableScripts && $profile === 'vuln' && $scripts === '') {
        $scripts = 'vuln';
    }

    // Build the command as an argv array. No shell is involved on the
    // proc_open() path, so validated targets cannot inject commands.
    //
    // Always use a TCP connect scan (-sT) so this behaves identically on
    // unprivileged Render workers and privileged/root test environments.
    // OS detection remains root-only.
    $unprivileged = function_exists('posix_geteuid') && posix_geteuid() !== 0;
    // Keep the requested -T5 pacing but override its 250-300ms RTT timeouts:
    // slow CDN edges otherwise show as filtered/tcpwrapped (and lose NSE).
    $args = [
        $binary, '-Pn', '-T5',
        '--max-rtt-timeout', '2000ms',
        '--initial-rtt-timeout', '1000ms',
        '--reason', '-sT',
    ];
    if ($profile === 'fast') {
        $args[] = '-sV';
        $args[] = '--version-intensity';
        $args[] = '2';
    } else {
        $args[] = '-sV';
        $args[] = '--version-intensity';
        $args[] = $profile === 'full' ? '7' : '5';
    }
    $args[] = '--max-retries';
    $args[] = '2';
    $args[] = '--host-timeout';
    $args[] = $timeout . 's';
    $args[] = '--open';

    if ($profile === 'full' || $ports === 'all') {
        $args[] = '-p-';
    } elseif ($ports !== '') {
        $args[] = '-p' . $ports;
    } elseif ($profile === 'fast') {
        $args[] = '--top-ports';
        $args[] = '100';
    } else {
        $args[] = '--top-ports';
        $args[] = '1000';
    }

    if ($scripts !== '' && vs_nmap_script_exists('http-headers')) {
        // Header capture is read-only and lets technology/CVE correlation work
        // even when the crawler is stopped by a CDN edge response.
        $hasHeaderScript = false;
        foreach (preg_split('/\s*,\s*/', $scripts) ?: [] as $part) {
            if (strtolower(ltrim(trim($part), '+-')) === 'http-headers') {
                $hasHeaderScript = true;
                break;
            }
        }
        if (!$hasHeaderScript) {
            $scripts .= ',http-headers';
        }
    }
    if ($scripts !== '') {
        $args[] = '--script';
        $args[] = $scripts;
        $args[] = '--script-timeout';
        $args[] = $profile === 'vuln' ? '10s' : '15s';
        $args[] = '--script-args';
        $args[] = vs_nmap_script_args($target);
    }
    if (!empty($opts['os'])) {
        if ($unprivileged) {
            $result['warnings'][] = 'OS detection skipped because Nmap is running unprivileged.';
        } else {
            $args[] = '-O';
            $args[] = '--osscan-limit';
        }
    }
    $args[] = '-oX';
    $args[] = '-';
    $args[] = $target;

    $result['command'] = $args;
    $run = vs_proc_run($args, $timeout + 15);

    // The Docker image runs Apache as www-data. Unprivileged Nmap can still do
    // service detection, but not its default SYN scan or OS detection. Retry
    // with a TCP connect scan and without -O when the kernel rejects raw
    // sockets (for example when CAP_NET_RAW is outside the bounding set).
    if (!$run['ok'] && strpos($run['stdout'], '<nmaprun') === false
        && preg_match('/operation not permitted|root privileges|raw sockets|permission denied/i', $run['stderr'])) {
        $retry = [];
        foreach ($args as $arg) {
            if ($arg === '-O' || $arg === '--osscan-limit') {
                continue;
            }
            $retry[] = $arg;
        }
        array_pop($retry);          // target (must remain last)
        if (!in_array('-sT', $retry, true)) {
            $retry[] = '-sT';
        }
        $retry[] = $target;
        $result['command'] = $retry;
        $result['warnings'][] = 'Raw-socket/OS detection unavailable; retried with a TCP connect scan (-sT) without OS detection.';
        $run = vs_proc_run($retry, $timeout + 15);
    }
    $result['exit_code'] = $run['code'];
    $result['timed_out'] = $run['timed_out'];
    if ($run['timed_out']) {
        $result['warnings'][] = 'Nmap exceeded the wall-clock budget and was terminated.';
    }
    if ($run['stderr'] !== '') {
        foreach (preg_split('/\r?\n/', trim($run['stderr'])) as $line) {
            if ($line !== '') {
                $result['warnings'][] = substr($line, 0, 500);
            }
        }
    }

    $xml = $run['stdout'];
    if (strpos($xml, '<nmaprun') !== false) {
        try {
            // Preserve process-level diagnostics; the parsed document has its
            // own empty diagnostics arrays and would otherwise overwrite them.
            $processErrors   = $result['errors'] ?? [];
            $processWarnings = $result['warnings'] ?? [];
            $parsed = vs_nmap_parse_xml($xml);
            $result = array_merge($result, $parsed);
            $result['errors']   = array_values(array_unique(array_merge($processErrors, $parsed['errors'] ?? [])));
            $result['warnings'] = array_values(array_unique(array_merge($processWarnings, $parsed['warnings'] ?? [])));
            $result['xml'] = $xml;
            $result['xml_length'] = strlen($xml);
        } catch (Throwable $e) {
            $result['errors'][] = 'Nmap XML parse failed: ' . $e->getMessage();
        }
    } else {
        $result['errors'][] = 'Nmap did not return XML (exit ' . $run['code'] . ').';
        if ($run['stdout'] !== '') {
            $result['warnings'][] = substr(trim($run['stdout']), 0, 500);
        }
    }

    // CDN edges sometimes accept TCP and immediately close or ignore Nmap's
    // probes, leaving service/product/CPE empty ("tcpwrapped") or all ports
    // filtered. Retry bounded focused probes against other A records for the
    // same authorized hostname; DoH resolution is included because local
    // resolvers can stay pinned to one rotating edge. Only real observations
    // returned by Nmap are merged.
    if ($binary !== null) {
        $openPorts = is_array($result['ports'] ?? null) ? $result['ports'] : [];
        $needs = array_values(array_filter($openPorts, 'vs_nmap_port_needs_fingerprint'));
        $observedAny = false;
        foreach ($openPorts as $op) {
            if (is_array($op) && vs_nmap_port_has_observed_service($op)) {
                $observedAny = true;
                break;
            }
        }
        $scriptCount = 0;
        foreach ($openPorts as $op) {
            foreach (($op['scripts'] ?? []) as $rs) {
                if (is_array($rs) && !vs_nmap_script_failed((string)($rs['output'] ?? ''))) $scriptCount++;
            }
        }
        foreach (($result['scripts'] ?? []) as $rs) {
            if (is_array($rs) && !vs_nmap_script_failed((string)($rs['output'] ?? ''))) $scriptCount++;
        }
        $needsScripts = ($scripts !== '' && !$disableScripts && $scriptCount === 0);
        if ($needs || !$observedAny || $needsScripts) {
            $probePorts = $needs;
            if (!$probePorts) {
                $probePorts = array_values(array_filter(
                    $openPorts,
                    static fn($p) => is_array($p)
                        && in_array(strtolower((string)($p['state'] ?? '')), ['open', 'open|filtered'], true)
                ));
            }
            if (!$probePorts) {
                $probePorts = [['port' => '80'], ['port' => '443']];
            }
            $seenIps = [];
            if (filter_var($target, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) $seenIps[$target] = true;
            foreach (($result['hosts'] ?? []) as $h) {
                foreach (($h['addresses'] ?? []) as $a) {
                    $addr = (string)($a['addr'] ?? '');
                    if ($addr !== '') $seenIps[$addr] = true;
                }
            }
            $candidates = [];
            foreach (vs_nmap_resolve_ipv4($target, true) as $ip) {
                if (!isset($seenIps[$ip])) $candidates[] = $ip;
            }
            // Overall Nmap budget: primary scan plus bounded fallback + NSE.
            $scanBudget = max(45, min(300, $timeout + 45));
            $responsive = null;
            $tried = 0;
            foreach ($candidates as $ip) {
                $remaining = $scanBudget - (microtime(true) - $started);
                if ($tried >= 5 || $remaining < 16) break;
                $tried++;
                $probeTimeout = (int)max(10, min(24, $remaining - 8));
                $probe = vs_nmap_probe_fingerprint($ip, $probePorts, $binary, $probeTimeout);
                if (empty($probe['ports'])) continue;
                $useful = false;
                foreach ($probe['ports'] as $pp) {
                    if (is_array($pp) && vs_nmap_port_has_observed_service($pp)) {
                        $useful = true;
                        break;
                    }
                }
                if (!$useful) continue;
                $responsive = ['ip' => $ip, 'probe' => $probe];
                break;
            }
            if ($responsive !== null) {
                vs_nmap_apply_fingerprint($result, $responsive['probe']['ports']);
                // If the primary edge exposed no usable port for a service the
                // responsive edge really runs, add that observed port once.
                $existingKeys = [];
                foreach (($result['ports'] ?? []) as $rp) {
                    if (is_array($rp)) $existingKeys[(string)($rp['port'] ?? '')] = true;
                }
                $missing = [];
                foreach (($responsive['probe']['ports'] ?? []) as $pp) {
                    if (!is_array($pp) || !vs_nmap_port_has_observed_service($pp)) continue;
                    $pk = (string)($pp['port'] ?? '');
                    if ($pk !== '' && !isset($existingKeys[$pk])) {
                        $existingKeys[$pk] = true;
                        $missing[] = $pp;
                    }
                }
                if ($missing) {
                    $result['ports'] = array_merge(is_array($result['ports'] ?? null) ? $result['ports'] : [], $missing);
                    if (!empty($result['hosts'][0]['ports']) && is_array($result['hosts'][0]['ports'])) {
                        $result['hosts'][0]['ports'] = array_merge($result['hosts'][0]['ports'], $missing);
                    } elseif (!empty($result['hosts']) && is_array($result['hosts'])) {
                        $result['hosts'][0]['ports'] = $missing;
                    } else {
                        $result['hosts'][] = [
                            'status'    => 'up',
                            'addresses' => [['addr' => $responsive['ip'], 'type' => 'ipv4']],
                            'hostnames' => [$target],
                            'ports'     => $missing,
                            'scripts'   => [],
                            'os'        => [],
                            'uptime'    => ['seconds' => '', 'lastboot' => ''],
                        ];
                    }
                }
                $remaining = $scanBudget - (microtime(true) - $started);
                if ($scripts !== '' && !$disableScripts && $remaining > 20) {
                    // Evaluate every port that actually answered on the
                    // responsive edge (HTTP + TLS), not just ports that lacked
                    // a banner in the primary pass.
                    $nsePorts = [];
                    foreach (($responsive['probe']['ports'] ?? []) as $pp) {
                        if (is_array($pp)
                            && in_array(strtolower((string)($pp['state'] ?? '')), ['open', 'open|filtered'], true)) {
                            $nsePorts[] = $pp;
                        }
                    }
                    if (!$nsePorts) $nsePorts = $probePorts;
                    $nseRunCap = (int)min(65, max(20, $remaining - 2));
                    $nseProbe = vs_nmap_probe_fingerprint(
                        $responsive['ip'],
                        $nsePorts,
                        $binary,
                        35,
                        $scripts,
                        $target,
                        10,
                        $nseRunCap
                    );
                    if (!empty($nseProbe['ports']) || !empty($nseProbe['scripts'])) {
                        vs_nmap_apply_fingerprint($result, $nseProbe['ports']);
                        vs_nmap_merge_probe_scripts($result, $nseProbe);
                    }
                }
            }
        }
    }

    if (empty($result['ports']) && !empty($opts['fallback']) && empty($result['errors'])) {
        $fallback = vs_nmap_socket_fallback($target);
        $result = vs_nmap_merge_fallback($result, $fallback);
        $result['warnings'][] = 'Nmap returned no open ports; native socket probe also executed for comparison.';
    }

    $result['duration_ms'] = (int)((microtime(true) - $started) * 1000);
    return $result;
}

/**
 * Parse Nmap XML into a scanner-friendly structure.
 *
 * @throws RuntimeException when the document is not valid Nmap XML.
 */
function vs_nmap_parse_xml(string $xmlString): array
{
    if (trim($xmlString) === '' || stripos($xmlString, '<nmaprun') === false) {
        throw new RuntimeException('Empty or non-Nmap XML document.');
    }

    $previous = libxml_use_internal_errors(true);
    $xml = simplexml_load_string($xmlString, 'SimpleXMLElement', LIBXML_NONET | LIBXML_NOCDATA);
    $xmlErrors = libxml_get_errors();
    libxml_clear_errors();
    libxml_use_internal_errors($previous);
    if (!$xml) {
        $first = $xmlErrors[0] ?? null;
        throw new RuntimeException('Invalid XML' . ($first ? ': ' . trim($first->message) : '.'));
    }

    $out = [
        'engine'        => 'nmap',
        'nmap_version'  => (string)$xml['version'],
        'nmap_args'     => (string)$xml['args'],
        'run_started'   => (string)$xml['startstr'],
        'scaninfo'      => [],
        'runstats'      => [],
        'hosts'         => [],
        'ports'         => [],
        'scripts'       => [],
        'os'            => [],
        'errors'        => [],
        'warnings'      => [],
    ];

    foreach ($xml->scaninfo as $scaninfo) {
        $out['scaninfo'][] = [
            'type'     => (string)$scaninfo['type'],
            'protocol' => (string)$scaninfo['protocol'],
            'services' => (string)$scaninfo['services'],
        ];
    }
    if (isset($xml->runstats)) {
        $out['runstats'] = [
            'finished_time' => (string)($xml->runstats->finished['time'] ?? ''),
            'elapsed'       => (string)($xml->runstats->finished['elapsed'] ?? ''),
            'exit'          => (string)($xml->runstats->finished['exit'] ?? ''),
            'hosts_up'      => (string)($xml->runstats->hosts['up'] ?? ''),
            'hosts_down'    => (string)($xml->runstats->hosts['down'] ?? ''),
            'hosts_total'   => (string)($xml->runstats->hosts['total'] ?? ''),
        ];
    }

    foreach ($xml->host as $host) {
        $status = (string)($host->status['state'] ?? 'unknown');
        $addresses = [];
        foreach ($host->address as $address) {
            $addresses[] = [
                'addr' => (string)$address['addr'],
                'type' => (string)$address['addrtype'],
            ];
        }
        $hostnames = [];
        if (isset($host->hostnames->hostname)) {
            foreach ($host->hostnames->hostname as $hostname) {
                $hostnames[] = (string)$hostname['name'];
            }
        }

        $scripts = [];
        if (isset($host->hostscript->script)) {
            foreach ($host->hostscript->script as $script) {
                $scripts[] = vs_nmap_parse_script($script);
            }
        }

        $osMatches = [];
        if (isset($host->os)) {
            foreach ($host->os->osmatch as $match) {
                $classes = [];
                foreach ($match->osclass as $class) {
                    $classes[] = [
                        'type'      => (string)$class['type'],
                        'vendor'    => (string)$class['vendor'],
                        'osfamily'  => (string)$class['osfamily'],
                        'osgen'     => (string)$class['osgen'],
                        'accuracy'  => (string)$class['accuracy'],
                    ];
                }
                $osMatches[] = [
                    'name'     => (string)$match['name'],
                    'accuracy' => (int)$match['accuracy'],
                    'classes'  => $classes,
                ];
            }
        }

        $ports = [];
        if (isset($host->ports->port)) {
            foreach ($host->ports->port as $portNode) {
            $portId = (string)$portNode['portid'];
            $protocol = (string)$portNode['protocol'];
            $state = (string)($portNode->state['state'] ?? 'unknown');
            if ($state !== 'open' && $state !== 'open|filtered') {
                continue;
            }
            $service = $portNode->service;
            $serviceName = (string)($service['name'] ?? 'unknown');
            $product = trim((string)($service['product'] ?? ''));
            $version = trim((string)($service['version'] ?? ''));
            $extra = trim((string)($service['extrainfo'] ?? ''));
            $tunnel = (string)($service['tunnel'] ?? '');
            $cpes = [];
            foreach ($service->cpe as $cpe) {
                $cpe = trim((string)$cpe);
                if ($cpe !== '') {
                    $cpes[] = $cpe;
                }
            }
            $portScripts = [];
            foreach ($portNode->script as $script) {
                $portScripts[] = vs_nmap_parse_script($script);
            }
            $ports[] = [
                'port'      => $portId,
                'protocol'  => $protocol,
                'state'     => $state,
                'reason'    => (string)($portNode->state['reason'] ?? ''),
                'service'   => $serviceName,
                'product'   => $product,
                'version'   => $version,
                'extrainfo' => $extra,
                'tunnel'    => $tunnel,
                'method'    => (string)($service['method'] ?? ''),
                'conf'      => (string)($service['conf'] ?? ''),
                'cpe'       => $cpes,
                'cpes'      => $cpes,
                'scripts'   => $portScripts,
            ];
            }
        }

        $hostData = [
            'status'    => $status,
            'addresses' => $addresses,
            'hostnames' => array_values(array_unique(array_filter($hostnames))),
            'ports'     => $ports,
            'scripts'   => $scripts,
            'os'        => $osMatches,
            'uptime'    => [
                'seconds'  => (string)($host->uptime['seconds'] ?? ''),
                'lastboot' => (string)($host->uptime['lastboot'] ?? ''),
            ],
        ];
        $out['hosts'][] = $hostData;

        // Single-target scans report against the first host. Keep host-level
        // scripts and OS matches even when the host exposes no open ports.
        if (count($out['hosts']) === 1) {
            $out['ports']   = $ports;
            $out['scripts'] = $scripts;
            $out['os']      = $osMatches;
        }
    }

    return $out;
}

/** Parse one NSE <script> node. */
function vs_nmap_parse_script(SimpleXMLElement $script): array
{
    $out = [
        'id'       => (string)$script['id'],
        'output'   => trim((string)$script['output']),
        'elements' => [],
        'tables'   => [],
    ];
    foreach ($script->elem as $elem) {
        $out['elements'][] = [
            'key'   => (string)$elem['key'],
            'value' => trim((string)$elem),
        ];
    }
    foreach ($script->table as $table) {
        $rows = [];
        foreach ($table->elem as $elem) {
            $rows[(string)$elem['key']] = trim((string)$elem);
        }
        $out['tables'][] = [
            'key'  => (string)$table['key'],
            'rows' => $rows,
        ];
    }
    return $out;
}

/** Native async socket probe used only when Nmap is unavailable. */
function vs_nmap_socket_fallback(string $target): array
{
    $ip = filter_var($target, FILTER_VALIDATE_IP) ? $target : @gethostbyname($target);
    $out = [
        'engine'    => 'php-socket-fallback',
        'available' => false,
        'fallback'  => true,
        'hosts'     => [],
        'ports'     => [],
        'scripts'   => [],
        'os'        => [],
    ];
    if (!is_string($ip) || !filter_var($ip, FILTER_VALIDATE_IP)) {
        $out['errors'] = ['DNS resolution failed for ' . $target . '.'];
        return $out;
    }
    if (!function_exists('php_socket_scan')) {
        $out['errors'] = ['Native socket scanner is unavailable.'];
        return $out;
    }
    try {
        $xml = php_socket_scan($target, $ip);
        $parsed = vs_nmap_parse_xml($xml);
        $out = array_merge($out, $parsed);
        $out['engine']    = 'php-socket-fallback';
        $out['available'] = false;
        $out['fallback']  = true;
        $out['xml']       = $xml;
        $out['xml_length']= strlen($xml);
    } catch (Throwable $e) {
        $out['errors'] = ['Socket fallback failed: ' . $e->getMessage()];
    }
    return $out;
}

/** Merge a fallback probe without discarding Nmap execution diagnostics. */
function vs_nmap_merge_fallback(array $base, array $fallback): array
{
    $base['errors']   = array_values(array_unique(array_merge($base['errors'] ?? [], $fallback['errors'] ?? [])));
    $base['warnings'] = array_values(array_unique(array_merge($base['warnings'] ?? [], $fallback['warnings'] ?? [])));
    $base['fallback'] = true;
    $base['fallback_engine'] = $fallback['engine'] ?? 'php-socket-fallback';
    if (empty($base['ports'])) {
        foreach (['ports', 'scripts', 'os', 'hosts'] as $key) {
            if (!empty($fallback[$key])) {
                $base[$key] = $fallback[$key];
            }
        }
        if (!empty($fallback['ports'])) {
            $base['engine'] = $base['fallback_engine'];
        }
    }
    return $base;
}

/**
 * Drop NSE records whose only output is an engine/script failure. These are
 * diagnostics, not scan results, and must never reach the browser or reports.
 */
function vs_nmap_public_scripts(array $scripts): array
{
    return array_values(array_filter($scripts, static function ($script): bool {
        if (!is_array($script)) {
            return false;
        }
        $output = (string)($script['output'] ?? '');
        return !vs_nmap_script_failed($output);
    }));
}

/**
 * Recursively strip engine internals (commands, binary paths, stderr/stdout,
 * warnings, errors and stored intel failures) from scan-shaped data.
 *
 * Used both for fresh responses and for reports/caches written by older
 * versions, which may still contain the raw Nmap command line.
 */
function vs_scrub_scan_data(array $data): array
{
    $privateKeys = [
        'xml', 'command', 'errors', 'error', 'warnings', 'binary', 'nmap_args',
        'stderr', 'stdout', 'exit_code', 'install_hint', 'intel_error',
    ];
    foreach ($data as $key => $value) {
        $normalized = strtolower((string)$key);
        if (in_array($normalized, $privateKeys, true)) {
            unset($data[$key]);
            continue;
        }
        if (!is_array($value)) {
            continue;
        }
        if ($normalized === 'scripts') {
            $data[$key] = vs_nmap_public_scripts($value);
        } else {
            $data[$key] = vs_scrub_scan_data($value);
        }
    }
    return $data;
}

/** Strip private engine detail before embedding Nmap data in API responses. */
function vs_nmap_public(array $scan, bool $includeXml = false): array
{
    $xml = (string)($scan['xml'] ?? '');
    $out = vs_scrub_scan_data($scan);
    if ($includeXml && $xml !== '') {
        $out['xml'] = $xml;
    }
    $out['xml_length'] = strlen($xml);
    return $out;
}

/**
 * High-signal NSE vulnerability scripts. Generic CVE extraction still runs for
 * every script; this table supplies accurate names/CVSS where Nmap only prints
 * a short status line.
 */
function vs_nse_vulnerability_map(): array
{
    return [
        'smb-vuln-ms17-010' => [
            'id' => 'CVE-2017-0143', 'name' => 'MS17-010 EternalBlue SMB Remote Code Execution',
            'cvss' => 9.8, 'cwe' => 'CWE-787',
            'solution' => 'Apply Microsoft security update MS17-010 and disable SMBv1.',
            'reference' => 'https://nvd.nist.gov/vuln/detail/CVE-2017-0143',
        ],
        'smb-vuln-ms08-067' => [
            'id' => 'CVE-2008-4250', 'name' => 'MS08-067 Server Service Remote Code Execution',
            'cvss' => 10.0, 'cwe' => 'CWE-94',
            'solution' => 'Apply Microsoft security update MS08-067.',
            'reference' => 'https://nvd.nist.gov/vuln/detail/CVE-2008-4250',
        ],
        'smb-vuln-conficker' => [
            'id' => 'CVE-2008-4250', 'name' => 'MS08-067 Conficker worm exposure',
            'cvss' => 10.0, 'cwe' => 'CWE-94',
            'solution' => 'Apply MS08-067 and remove SMBv1 exposure.',
            'reference' => 'https://nvd.nist.gov/vuln/detail/CVE-2008-4250',
        ],
        'smb-vuln-cve2009-3103' => [
            'id' => 'CVE-2009-3103', 'name' => 'SMB2 Remote Code Execution (CVE-2009-3103)',
            'cvss' => 9.3, 'cwe' => 'CWE-787',
            'solution' => 'Apply the relevant SMB2 patch or restrict SMB to trusted networks.',
            'reference' => 'https://nvd.nist.gov/vuln/detail/CVE-2009-3103',
        ],
        'ssl-heartbleed' => [
            'id' => 'CVE-2014-0160', 'name' => 'OpenSSL Heartbleed Information Disclosure',
            'cvss' => 7.5, 'cwe' => 'CWE-125',
            'solution' => 'Upgrade OpenSSL and reissue certificates/keys.',
            'reference' => 'https://nvd.nist.gov/vuln/detail/CVE-2014-0160',
        ],
        'ssl-poodle' => [
            'id' => 'CVE-2014-3566', 'name' => 'SSLv3 POODLE Padding Oracle',
            'cvss' => 3.4, 'cwe' => 'CWE-310',
            'solution' => 'Disable SSLv3 on the listener.',
            'reference' => 'https://nvd.nist.gov/vuln/detail/CVE-2014-3566',
        ],
        'ssl-drown' => [
            'id' => 'CVE-2016-0800', 'name' => 'DROWN SSLv2 Cross-Protocol Attack',
            'cvss' => 5.9, 'cwe' => 'CWE-310',
            'solution' => 'Disable SSLv2/SSLv3 and rotate affected keys/certificates.',
            'reference' => 'https://nvd.nist.gov/vuln/detail/CVE-2016-0800',
        ],
        'ssl-ccs-injection' => [
            'id' => 'CVE-2014-0224', 'name' => 'OpenSSL CCS Injection',
            'cvss' => 7.4, 'cwe' => 'CWE-310',
            'solution' => 'Upgrade OpenSSL to a fixed release.',
            'reference' => 'https://nvd.nist.gov/vuln/detail/CVE-2014-0224',
        ],
        'http-shellshock' => [
            'id' => 'CVE-2014-6271', 'name' => 'GNU Bash Shellshock (CGI)',
            'cvss' => 9.8, 'cwe' => 'CWE-78',
            'solution' => 'Patch Bash and remove vulnerable CGI exposure.',
            'reference' => 'https://nvd.nist.gov/vuln/detail/CVE-2014-6271',
        ],
        'http-vuln-cve2017-5638' => [
            'id' => 'CVE-2017-5638', 'name' => 'Apache Struts 2 Jakarta Multipart Parser RCE',
            'cvss' => 10.0, 'cwe' => 'CWE-20',
            'solution' => 'Upgrade Apache Struts to a fixed version.',
            'reference' => 'https://nvd.nist.gov/vuln/detail/CVE-2017-5638',
        ],
        'http-vuln-cve2014-3704' => [
            'id' => 'CVE-2014-3704', 'name' => 'Drupal SQL Injection (Drupalgeddon)',
            'cvss' => 7.5, 'cwe' => 'CWE-89',
            'solution' => 'Upgrade Drupal and apply SA-CORE-2014-005.',
            'reference' => 'https://nvd.nist.gov/vuln/detail/CVE-2014-3704',
        ],
        'http-vuln-cve2015-1635' => [
            'id' => 'CVE-2015-1635', 'name' => 'Microsoft HTTP.sys Remote Code Execution',
            'cvss' => 9.8, 'cwe' => 'CWE-20',
            'solution' => 'Apply MS15-034.',
            'reference' => 'https://nvd.nist.gov/vuln/detail/CVE-2015-1635',
        ],
        'http-vuln-cve2012-1823' => [
            'id' => 'CVE-2012-1823', 'name' => 'PHP-CGI Query String Code Execution',
            'cvss' => 7.5, 'cwe' => 'CWE-20',
            'solution' => 'Upgrade PHP or remove CGI SAPI exposure.',
            'reference' => 'https://nvd.nist.gov/vuln/detail/CVE-2012-1823',
        ],
        'http-vuln-cve2013-0156' => [
            'id' => 'CVE-2013-0156', 'name' => 'Ruby on Rails XML Parameter Parsing RCE',
            'cvss' => 9.8, 'cwe' => 'CWE-502',
            'solution' => 'Upgrade Ruby on Rails.',
            'reference' => 'https://nvd.nist.gov/vuln/detail/CVE-2013-0156',
        ],
        'rdp-vuln-ms12-020' => [
            'id' => 'CVE-2012-0002', 'name' => 'MS12-020 Remote Desktop RCE/DoS',
            'cvss' => 9.3, 'cwe' => 'CWE-20',
            'solution' => 'Apply MS12-020 and restrict RDP exposure.',
            'reference' => 'https://nvd.nist.gov/vuln/detail/CVE-2012-0002',
        ],
        'ftp-anon' => [
            'id' => 'NSE-FTP-ANON', 'name' => 'Anonymous FTP Login Allowed',
            'cvss' => 5.3, 'cwe' => 'CWE-287', 'match' => '/Anonymous FTP login allowed/i',
            'solution' => 'Disable anonymous FTP access or restrict it to a read-only public area.',
            'reference' => 'https://owasp.org/www-project-web-security-testing-guide/',
        ],
        'http-trace' => [
            'id' => 'NSE-HTTP-TRACE', 'name' => 'HTTP TRACE Method Enabled (XST)',
            'cvss' => 5.3, 'cwe' => 'CWE-650', 'match' => '/TRACE.{0,40}(?:enabled|allowed|supported)/i',
            'solution' => 'Disable the TRACE method on the web server or reverse proxy.',
            'reference' => 'https://owasp.org/www-project-web-security-testing-guide/',
        ],
        'http-csrf' => [
            'id' => 'NSE-HTTP-CSRF', 'name' => 'Possible CSRF Vulnerabilities Found',
            'cvss' => 6.8, 'cwe' => 'CWE-352',
            'match' => '/Found the following possible CSRF vulnerabilities/i',
            'solution' => 'Add anti-CSRF tokens to state-changing requests and validate Origin/Referer.',
            'reference' => 'https://cwe.mitre.org/data/definitions/352.html',
        ],
        'http-stored-xss' => [
            'id' => 'NSE-HTTP-STORED-XSS', 'name' => 'Stored Cross-Site Scripting (XSS)',
            'cvss' => 6.1, 'cwe' => 'CWE-79',
            'match' => '/Found the following stored XSS vulnerabilities/i',
            'solution' => 'Encode output, sanitize user input and apply a strict Content-Security-Policy.',
            'reference' => 'https://owasp.org/www-community/attacks/xss/',
        ],
        'http-dombased-xss' => [
            'id' => 'NSE-HTTP-DOM-XSS', 'name' => 'Potential DOM-based Cross-Site Scripting (XSS)',
            'cvss' => 6.1, 'cwe' => 'CWE-79',
            'match' => '/Found the following indications of potential DOM based XSS/i',
            'solution' => 'Avoid unsafe DOM sinks (innerHTML, eval, document.write) and sanitize client-side input.',
            'reference' => 'https://owasp.org/www-community/attacks/DOM_Based_XSS',
        ],
        'mysql-empty-password' => [
            'id' => 'NSE-MYSQL-EMPTY-PASSWORD', 'name' => 'MySQL Account With Empty Password',
            'cvss' => 9.8, 'cwe' => 'CWE-521', 'match' => '/empty password|password.*empty/i',
            'solution' => 'Set a strong password for every database account and restrict network access.',
            'reference' => 'https://owasp.org/www-project-top-ten/',
        ],
        'ms-sql-empty-password' => [
            'id' => 'NSE-MSSQL-EMPTY-PASSWORD', 'name' => 'MSSQL Account With Empty Password',
            'cvss' => 9.8, 'cwe' => 'CWE-521', 'match' => '/empty password|password.*empty/i',
            'solution' => 'Set a strong password for every database account and restrict network access.',
            'reference' => 'https://owasp.org/www-project-top-ten/',
        ],
        'http-default-accounts' => [
            'id' => 'NSE-HTTP-DEFAULT-ACCOUNTS', 'name' => 'Default Web Credentials Accepted',
            'cvss' => 8.1, 'cwe' => 'CWE-798',
            'match' => '/:\S+|\[[^\]]+\]\s+at\s+\S+/',
            'solution' => 'Remove default accounts and enforce unique strong credentials.',
            'reference' => 'https://cwe.mitre.org/data/definitions/798.html',
        ],
    ];
}

/**
 * Convert NSE script output into scanner findings.
 *
 * Handles both high-signal bundled vulnerability scripts and generic CVE
 * mentions (including the `vulners` output format).
 */
function vs_nse_findings(array $nmap): array
{
    $findings = [];
    $map = vs_nse_vulnerability_map();
    $add = function (array $finding) use (&$findings): void {
        $id = (string)($finding['id'] ?? '');
        if ($id === '') {
            return;
        }
        if (!isset($findings[$id])) {
            $findings[$id] = $finding;
            return;
        }
        $src = (string)($finding['source'] ?? '');
        if ($src !== '' && !str_contains((string)($findings[$id]['source'] ?? ''), $src)) {
            $findings[$id]['source'] .= ' / ' . $src;
        }
    };

    $ports = $nmap['ports'] ?? [];
    foreach ($ports as $port) {
        $portId = (string)($port['port'] ?? '');
        $label = trim(((string)($port['product'] ?? '')) . ' ' . ((string)($port['version'] ?? '')));
        if ($label === '') {
            $label = ((string)($port['service'] ?? 'service')) . ' on port ' . $portId;
        }
        foreach (($port['scripts'] ?? []) as $script) {
            if (!is_array($script)) {
                continue;
            }
            $scriptId = strtolower((string)($script['id'] ?? ''));
            $output = (string)($script['output'] ?? '');
            if ($scriptId === '' || $output === '') {
                continue;
            }
            // NSE vulnerability scripts print both positive and negative
            // results. Treat explicit denials as non-findings so phrases like
            // "No accounts with empty passwords" or "TRACE is not enabled"
            // are not reported as vulnerabilities.
            $negative = (bool)preg_match(
                '/\bNOT\s+VULNERABLE\b|\bnot vulnerable\b|'
                . '\bcouldn\'t find\b|\bcould not find\b|\bfound no\b|'
                . '\bnot\s+(?:enabled|allowed|supported|accepted)\b|'
                . '\b(?:does not|doesn\'t|do not|don\'t)\s+(?:allow|support|accept)\b|'
                . '\bno (?:accounts?|users?|logins?|default accounts?).{0,60}(?:empty|default)|'
                . '\bno (?:default|anonymous|empty)[a-z ]{0,24}(?:accounts?|logins?|password)\b|'
                . '\bno valid default credentials\b|'
                . 'anonymous ftp login (?:denied|not allowed)|login (?:denied|failed)/i',
                $output
            );
            if (vs_nmap_script_failed($output)) {
                continue;
            }
            $positive = !$negative && (bool)preg_match('/\bVULNERABLE\b/i', $output);

            if (isset($map[$scriptId])) {
                $meta = $map[$scriptId];
                $match = (string)($meta['match'] ?? '');
                $matched = !$negative && ($match !== '' ? (bool)preg_match($match, $output) : $positive);
                if ($matched) {
                    $cvss = (float)$meta['cvss'];
                    $add([
                        'id'               => $meta['id'],
                        'cvss'             => $cvss,
                        'severity'         => classify_severity($cvss),
                        'summary'          => $meta['name'] . ' — confirmed by Nmap NSE.',
                        'source'           => 'Nmap NSE',
                        'vector'           => '',
                        'cwe'              => $meta['cwe'] ?? '',
                        'published'        => '',
                        'port'             => $portId,
                        'affected_service' => $label,
                        'url'              => '',
                        'param'            => '',
                        'payload'          => '',
                        'method'           => '',
                        'confidence'       => 'High',
                        'rule'             => 'nse-' . $scriptId,
                        'evidence'         => substr($output, 0, 600),
                        'solution'         => $meta['solution'] ?? '',
                        'reference'        => $meta['reference'] ?? '',
                        'nse_script'       => $scriptId,
                        'finding_type'     => 'nse',
                        'is_kev'           => false,
                    ]);
                }
            }

            // `vulners` prints "CVE-YYYY-NNNN  CVSS  URL" for each match.
            if ($scriptId === 'vulners') {
                foreach (preg_split('/\r?\n/', $output) as $line) {
                    if (!preg_match('/(CVE-\d{4}-\d{4,7})\s+([0-9]{1,2}(?:\.[0-9])?)/i', $line, $m)) {
                        continue;
                    }
                    $cve = strtoupper($m[1]);
                    $cvss = (float)$m[2];
                    $add([
                        'id'               => $cve,
                        'cvss'             => $cvss,
                        'severity'         => classify_severity($cvss),
                        'summary'          => 'Vulnerability reported by Nmap vulners NSE: ' . $cve,
                        'source'           => 'Nmap NSE / vulners',
                        'vector'           => '',
                        'cwe'              => '',
                        'published'        => '',
                        'port'             => $portId,
                        'affected_service' => $label,
                        'url'              => '',
                        'param'            => '',
                        'payload'          => '',
                        'method'           => '',
                        'confidence'       => 'High',
                        'rule'             => 'nse-vulners',
                        'evidence'         => trim($line),
                        'solution'         => 'Review the advisory and upgrade the affected service.',
                        'reference'        => 'https://nvd.nist.gov/vuln/detail/' . $cve,
                        'nse_script'       => $scriptId,
                        'finding_type'     => 'nse',
                        'is_kev'           => false,
                    ]);
                }
            }

            // Generic CVE extraction is deliberately separate from the map:
            // many scripts print the CVE but not a standard VULNERABLE banner.
            if (!$negative && preg_match_all('/CVE-\d{4}-\d{4,7}/i', $output, $matches)) {
                foreach (array_unique(array_map('strtoupper', $matches[0])) as $cve) {
                    if (isset($findings[$cve])) {
                        continue;
                    }
                    $line = '';
                    foreach (preg_split('/\r?\n/', $output) as $candidate) {
                        if (stripos($candidate, $cve) !== false) {
                            $line = trim($candidate);
                            break;
                        }
                    }
                    $cvss = 0.0;
                    if ($line !== '' && preg_match('/CVE-\d{4}-\d{4,7}\s+([0-9]{1,2}(?:\.[0-9])?)/i', $line, $scoreMatch)) {
                        $cvss = (float)$scoreMatch[1];
                    }
                    $add([
                        'id'               => $cve,
                        'cvss'             => $cvss,
                        'severity'         => $cvss > 0 ? classify_severity($cvss) : 'High',
                        'summary'          => 'Detected by Nmap NSE script ' . $scriptId . '.',
                        'source'           => 'Nmap NSE',
                        'vector'           => '',
                        'cwe'              => '',
                        'published'        => '',
                        'port'             => $portId,
                        'affected_service' => $label,
                        'url'              => '',
                        'param'            => '',
                        'payload'          => '',
                        'method'           => '',
                        'confidence'       => $positive ? 'High' : 'Medium',
                        'rule'             => 'nse-' . $scriptId,
                        'evidence'         => $line !== '' ? substr($line, 0, 400) : substr($output, 0, 400),
                        'solution'         => 'Review the advisory and upgrade the affected service.',
                        'reference'        => 'https://nvd.nist.gov/vuln/detail/' . $cve,
                        'nse_script'       => $scriptId,
                        'finding_type'     => 'nse',
                        'is_kev'           => false,
                    ]);
                }
            }
        }
    }

    // Host-level scripts (e.g. smb-os-discovery, broadcast scripts).
    foreach (($nmap['scripts'] ?? []) as $script) {
        if (!is_array($script)) {
            continue;
        }
        $scriptId = strtolower((string)($script['id'] ?? ''));
        $output = (string)($script['output'] ?? '');
        if ($scriptId === '' || $output === '') {
            continue;
        }
        if (preg_match('/\bNOT\s+VULNERABLE\b|\bnot vulnerable\b/i', $output)) {
            continue;
        }
        if (preg_match_all('/CVE-\d{4}-\d{4,7}/i', $output, $matches)) {
            foreach (array_unique(array_map('strtoupper', $matches[0])) as $cve) {
                if (isset($findings[$cve])) {
                    continue;
                }
                $add([
                    'id'               => $cve,
                    'cvss'             => 0.0,
                    'severity'         => 'High',
                    'summary'          => 'Detected by host-level Nmap NSE script ' . $scriptId . '.',
                    'source'           => 'Nmap NSE',
                    'vector'           => '',
                    'cwe'              => '',
                    'published'        => '',
                    'port'             => '',
                    'affected_service' => 'Host-level script: ' . $scriptId,
                    'url'              => '',
                    'param'            => '',
                    'payload'          => '',
                    'method'           => '',
                    'confidence'       => 'Medium',
                    'rule'             => 'nse-' . $scriptId,
                    'evidence'         => substr($output, 0, 400),
                    'solution'         => 'Review the advisory and upgrade the affected service.',
                    'reference'        => 'https://nvd.nist.gov/vuln/detail/' . $cve,
                    'nse_script'       => $scriptId,
                    'finding_type'     => 'nse',
                    'is_kev'           => false,
                ]);
            }
        }
    }

    return array_values($findings);
}

/**
 * Derive real technology fingerprints from Nmap NSE HTTP header output.
 * Uses the same detector as the spider so header-only evidence (for example
 * X-Powered-By: Next.js) still supports technology display and CVE lookup
 * when a CDN/WAF blocks the crawler.
 */
function vs_nmap_detect_technologies(array $nmap): array
{
    $tech = [];
    foreach (($nmap['ports'] ?? []) as $port) {
        if (!is_array($port)) continue;
        $portId = (string)($port['port'] ?? '');
        foreach (($port['scripts'] ?? []) as $script) {
            if (!is_array($script)
                || strtolower((string)($script['id'] ?? '')) !== 'http-headers') {
                continue;
            }
            $headers = [];
            foreach (preg_split('/\r?\n/', (string)($script['output'] ?? '')) as $line) {
                $line = trim($line);
                if ($line === '' || str_starts_with($line, '(')) continue;
                $pos = strpos($line, ':');
                if ($pos === false) continue;
                $name = strtolower(trim(substr($line, 0, $pos)));
                $val  = trim(substr($line, $pos + 1));
                if ($name === '' || $val === '') continue;
                $headers[$name] = isset($headers[$name]) ? $headers[$name] . ', ' . $val : $val;
            }
            if (!$headers) continue;
            $detected = vs_detect_tech([
                'url'     => 'Nmap NSE http-headers (port ' . $portId . ')',
                'headers' => $headers,
                'body'    => '',
            ]);
            foreach ($detected as $t) {
                if (!is_array($t) || empty($t['name'])) continue;
                $key = strtolower((string)$t['name']);
                if (!isset($tech[$key])) {
                    $tech[$key] = $t;
                } elseif (empty($tech[$key]['version']) && !empty($t['version'])) {
                    $tech[$key]['version'] = $t['version'];
                }
            }
        }
    }
    return array_values($tech);
}
