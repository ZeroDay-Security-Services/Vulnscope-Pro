<?php
/**
 * VulnScope Pro — deep-scan orchestrator and report layer.
 *
 * One call runs the complete assessment pipeline:
 *   M1 recon → spider → directory fuzz → passive scan → active scan →
 *   CVE/VulnLookup intel correlation → unified, deduplicated findings.
 *
 * Also provides exposure findings, SARIF/HTML report builders and history.
 */
declare(strict_types=1);

/** Convert a passive/active alert into the dashboard's finding schema. */
function vs_finding_from_alert(array $a): array
{
    $type = strtoupper(substr((string)($a['type'] ?? 'pas'), 0, 3));
    $id = 'VSP-' . $type . '-' . strtoupper(substr(md5(
        ($a['rule'] ?? '') . '|' . ($a['url'] ?? '') . '|' . ($a['param'] ?? '') . '|' . ($a['payload'] ?? '')
    ), 0, 10));

    $severity = $a['severity'] ?? 'Info';
    $cvss = $a['cvss'] ?? vs_risk_cvss($severity);
    $summary = $a['name'] ?? 'Security finding';
    if (!empty($a['summary'])) {
        $summary .= ' — ' . $a['summary'];
    }

    return [
        'id'               => $id,
        'cvss'             => (float)$cvss,
        'severity'         => $severity,
        'summary'          => $summary,
        'source'           => $a['source'] ?? 'Scanner',
        'vector'           => '',
        'cwe'              => $a['cwe'] ?? '',
        'published'        => '',
        'port'             => $a['port'] ?? '',
        'affected_service' => $a['affected_service'] ?? ($a['url'] ?? ''),
        'url'              => $a['url'] ?? '',
        'param'            => $a['param'] ?? '',
        'payload'          => $a['payload'] ?? '',
        'method'           => $a['method'] ?? 'GET',
        'confidence'       => $a['confidence'] ?? 'Medium',
        'rule'             => $a['rule'] ?? '',
        'evidence'         => $a['evidence'] ?? '',
        'solution'         => $a['solution'] ?? '',
        'reference'        => $a['reference'] ?? '',
        'affected_urls'    => $a['affected_urls'] ?? [],
        'affected_count'   => $a['affected_count'] ?? 1,
        'is_kev'           => false,
        'finding_type'     => $a['type'] ?? 'passive',
    ];
}

/** Risky exposed services → findings (exposure analysis). */
function vs_exposure_findings(array $ports): array
{
    $risky = [
        '21'    => ['FTP Service Exposed', 'Medium', 'CWE-284', 'FTP transmits credentials and data in cleartext and is often misconfigured for anonymous access.'],
        '23'    => ['Telnet Service Exposed', 'High', 'CWE-319', 'Telnet sends credentials in cleartext and should never face untrusted networks.'],
        '135'   => ['MS RPC Exposed', 'Medium', 'CWE-284', 'Remote RPC endpoints enlarge the Windows attack surface.'],
        '139'   => ['NetBIOS Session Service Exposed', 'Medium', 'CWE-284', 'NetBIOS/SMB legacy services expose host and share information.'],
        '445'   => ['SMB File Sharing Exposed', 'High', 'CWE-284', 'Externally reachable SMB is a primary ransomware propagation vector.'],
        '1433'  => ['Microsoft SQL Server Exposed', 'High', 'CWE-284', 'A database port reachable from the scanned range should be firewalled or authenticated strictly.'],
        '2375'  => ['Docker API Exposed (Unauthenticated)', 'Critical', 'CWE-306', 'An open Docker daemon grants full host control without authentication.'],
        '2376'  => ['Docker API TLS Exposed', 'High', 'CWE-284', 'The Docker API is reachable; verify mutual TLS and client certificates.'],
        '3306'  => ['MySQL Database Exposed', 'High', 'CWE-284', 'Direct database exposure bypasses application-level controls and rate limiting.'],
        '3389'  => ['Remote Desktop Exposed', 'High', 'CWE-284', 'RDP exposure enables brute-force and pre-auth exploitation; place behind VPN.'],
        '5432'  => ['PostgreSQL Database Exposed', 'High', 'CWE-284', 'Direct database exposure should be restricted to application hosts.'],
        '5900'  => ['VNC Service Exposed', 'High', 'CWE-284', 'VNC frequently allows weak or empty authentication when exposed.'],
        '5985'  => ['WinRM Exposed', 'Medium', 'CWE-284', 'WinRM provides remote command execution and should not be internet-accessible.'],
        '6379'  => ['Redis Exposed', 'Critical', 'CWE-306', 'Unauthenticated Redis allows arbitrary data manipulation and often RCE via config writes.'],
        '9200'  => ['Elasticsearch Exposed', 'High', 'CWE-306', 'An open Elasticsearch API commonly allows unauthenticated data reads and writes.'],
        '9300'  => ['Elasticsearch Transport Port Exposed', 'High', 'CWE-284', 'Cluster transport traffic must not be reachable from untrusted networks.'],
        '10250' => ['Kubelet API Exposed', 'Critical', 'CWE-306', 'The kubelet API can execute commands in pods when unauthenticated.'],
        '11211' => ['Memcached Exposed', 'High', 'CWE-306', 'Open memcached enables cache poisoning and amplification attacks.'],
        '15672' => ['RabbitMQ Management Exposed', 'Medium', 'CWE-284', 'Management console exposure invites credential attacks.'],
        '27017' => ['MongoDB Exposed', 'Critical', 'CWE-306', 'MongoDB defaults to no authentication; exposure frequently means full data access.'],
        '50070' => ['Hadoop HDFS Exposed', 'High', 'CWE-284', 'HDFS web endpoints can expose cluster metadata and file contents.'],
        '7001'  => ['Oracle WebLogic Exposed', 'High', 'CWE-284', 'WebLogic has a long history of pre-auth deserialization RCEs.'],
    ];

    $out = [];
    foreach ($ports as $p) {
        $port = (string)($p['port'] ?? '');
        $state = strtolower((string)($p['state'] ?? 'open'));
        if (!isset($risky[$port]) || ($state !== 'open' && $state !== 'open|filtered')) {
            continue;
        }
        [$name, $risk, $cwe, $why] = $risky[$port];
        $service = trim(($p['product'] ?? '') . ' ' . ($p['version'] ?? '')) ?: ($p['service'] ?? 'unknown');
        $out[] = [
            'id'               => 'VSP-EXP-' . $port,
            'cvss'             => vs_risk_cvss($risk),
            'severity'         => $risk,
            'summary'          => $name . ' — ' . $why,
            'source'           => 'Exposure Analysis',
            'vector'           => '',
            'cwe'              => $cwe,
            'published'        => '',
            'port'             => $port,
            'affected_service' => $service . ' on port ' . $port,
            'confidence'       => 'High',
            'evidence'         => 'Port ' . $port . '/tcp is ' . $state . ' (' . $service . ').',
            'solution'         => 'Restrict the port to trusted networks, require strong authentication and patch the service.',
            'reference'        => 'https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration',
            'url'              => '',
            'is_kev'           => false,
            'finding_type'     => 'exposure',
        ];
    }
    return $out;
}

/** Pick the most likely web port from recon output. */
function vs_pick_web_port(array $ports, ?int $forced = null): array
{
    if ($forced !== null && $forced > 0) {
        return [$forced, in_array($forced, [443, 8443, 9443], true)];
    }
    // Prefer HTTPS when the host serves TLS: modern sites redirect HTTP to it
    // (and CDN/WAF challenge pages on port 80 hide the real application).
    $preferred = [443, 80, 8443, 8080, 8008, 8888, 3000, 5000, 8000, 9000, 9090];
    foreach ($preferred as $candidate) {
        foreach ($ports as $p) {
            if ((string)($p['port'] ?? '') === (string)$candidate && strtolower((string)($p['state'] ?? 'open')) === 'open') {
                return [$candidate, in_array($candidate, [443, 8443], true)];
            }
        }
    }
    foreach ($ports as $p) {
        $svc = strtolower((string)($p['service'] ?? ''));
        $state = strtolower((string)($p['state'] ?? 'open'));
        if ($state === 'open' && (str_contains($svc, 'http') || str_contains($svc, 'ssl'))) {
            $port = (int)$p['port'];
            return [$port, in_array($port, [443, 8443], true)];
        }
    }
    return [80, false];
}

/** De-duplicate findings by id, then sort by severity and CVSS. */
function vs_normalize_findings(array $findings): array
{
    $byId = [];
    foreach ($findings as $f) {
        if (empty($f['id'])) {
            continue;
        }
        if (!isset($byId[$f['id']])) {
            $byId[$f['id']] = $f;
            continue;
        }
        // Keep the richer record, but merge source attribution.
        $cur = $byId[$f['id']];
        if (strlen((string)($f['summary'] ?? '')) > strlen((string)($cur['summary'] ?? ''))) {
            $byId[$f['id']] = $f;
        }
        $src = $f['source'] ?? '';
        if ($src !== '' && !str_contains((string)$byId[$f['id']]['source'], $src)) {
            $byId[$f['id']]['source'] .= ' / ' . $src;
        }
    }
    $findings = array_values($byId);

    $order = ['Critical' => 5, 'High' => 4, 'Medium' => 3, 'Low' => 2, 'Info' => 1, 'Unknown' => 0];
    usort($findings, function ($a, $b) use ($order) {
        $sa = $order[$a['severity'] ?? 'Info'] ?? 0;
        $sb = $order[$b['severity'] ?? 'Info'] ?? 0;
        if ($sa !== $sb) {
            return $sb - $sa;
        }
        return ((float)($b['cvss'] ?? 0)) <=> ((float)($a['cvss'] ?? 0));
    });
    return $findings;
}

function vs_severity_distribution(array $findings): array
{
    $dist = ['critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0, 'info' => 0];
    foreach ($findings as $f) {
        $key = strtolower((string)($f['severity'] ?? 'info'));
        if (!isset($dist[$key])) {
            $key = 'info';
        }
        $dist[$key]++;
    }
    return $dist;
}

/**
 * Scan profiles: the lightweight/full-coverage trade-off lives here.
 * Quick stays under ~1 minute on a small app; deep is the full assessment.
 */
function vs_scan_profiles(): array
{
    return [
        'quick' => [
            'label' => 'Quick',
            'max_pages' => 8,
            'max_depth' => 1,
            'max_requests' => 90,
            'spider_seconds' => 15,
            'active_seconds' => 30,
            'aggressive' => false,
            'skip_fuzz' => false,
            'max_js' => 3,
        ],
        'balanced' => [
            'label' => 'Balanced',
            'max_pages' => 20,
            'max_depth' => 2,
            'max_requests' => 150,
            'spider_seconds' => 28,
            'active_seconds' => 55,
            'aggressive' => true,
            'skip_fuzz' => false,
            'max_js' => 6,
        ],
        'deep' => [
            'label' => 'Deep',
            'max_pages' => 35,
            'max_depth' => 3,
            'max_requests' => 220,
            'spider_seconds' => 45,
            'active_seconds' => 90,
            'aggressive' => true,
            'skip_fuzz' => false,
            'max_js' => 10,
        ],
    ];
}

/**
 * Full deep scan.
 *
 * $opts: profile (quick|balanced|deep), cookie, port, max_pages,
 *        max_requests, aggressive, skip_recon, skip_fuzz
 */
function vs_deep_scan(string $host, string $ip, array $opts = []): array
{
    $t0 = microtime(true);

    // Resolve the scan profile, letting explicit options override it.
    $profiles = vs_scan_profiles();
    $profileName = strtolower((string)($opts['profile'] ?? 'balanced'));
    if (!isset($profiles[$profileName])) {
        $profileName = 'balanced';
    }
    $profile = $profiles[$profileName];
    unset($profile['label']);
    $opts = array_merge($profile, $opts);

    // Resolve context / policy (ZAP-style auth + rule shaping).
    try {
        $auth = vs_resolve_scan_auth($opts);
        $opts['cookie'] = $auth['cookie'];
        $authMeta       = $auth['meta'];
    } catch (Throwable $e) {
        error_log('Scan auth resolve: ' . $e->getMessage());
        $authMeta = ['context' => 'manual', 'auth_type' => 'none', 'login' => ''];
    }
    try {
        $policy = vs_policy_resolve($opts['policy'] ?? 'default');
    } catch (Throwable $e) {
        $policy = ['name' => 'built-in default', 'requests_mult' => 1.0, 'groups' => []];
    }
    $cookie = vs_sanitize_cookie((string)($opts['cookie'] ?? ''));
    $stages = [];

    // Safe mode is explicit opt-in; the default assessment is non-safe.
    $safeMode = !empty($opts['safe']);
    $opts['safe'] = $safeMode;
    $opts['aggressive'] = !$safeMode;

    // ---- 1. Recon ------------------------------------------------------
    $reconStart = microtime(true);
    $nmapProfile = $profileName === 'quick' ? 'fast' : ($safeMode ? 'service' : 'vuln');
    $nmapOpts = [
        'profile'  => $nmapProfile,
        'scripts'  => $profileName === 'quick' ? '' : ($safeMode ? vs_nmap_safe_scripts() : 'vuln'),
        'safe'     => $safeMode,
        'fallback' => true,
        'timeout'  => $profileName === 'quick' ? 90 : 160,
    ];
    $recon = ($opts['skip_recon'] ?? false)
        ? ['ports' => [], 'host' => $host, 'ip' => $ip, 'nmap' => null]
        : vs_module1_recon($host, $ip, $nmapOpts);
    $stages['recon'] = ['duration_ms' => (int)((microtime(true) - $reconStart) * 1000), 'ports' => count($recon['ports'] ?? [])];

    // ---- 2. Web surface ------------------------------------------------
    [$webPort, $tls] = vs_pick_web_port($recon['ports'] ?? [], isset($opts['port']) ? (int)$opts['port'] : null);
    $base = ($tls ? 'https' : 'http') . '://' . $host . ':' . $webPort;

    // ---- 3. Spider -----------------------------------------------------
    $spiderStart = microtime(true);
    $spider = vs_spider($base, [
        'max_pages'   => (int)($opts['max_pages'] ?? 20),
        'max_depth'   => (int)($opts['max_depth'] ?? 2),
        'cookie'      => $cookie,
        'max_seconds' => (float)($opts['spider_seconds'] ?? 28),
        'max_js'      => (int)($opts['max_js'] ?? 6),
    ]);
    $stages['spider'] = ['duration_ms' => (int)((microtime(true) - $spiderStart) * 1000)] + $spider['stats'];

    // Fold in real technologies observed by Nmap NSE header checks. The
    // crawler can be blocked by a CDN edge (403) while NSE still gets headers.
    try {
        $nmapTech = !empty($recon['nmap']) ? vs_nmap_detect_technologies($recon['nmap']) : [];
        if ($nmapTech) {
            $mergedTech = [];
            foreach (array_merge($spider['technologies'] ?? [], $nmapTech) as $techItem) {
                if (!is_array($techItem) || empty($techItem['name'])) continue;
                $tk = strtolower((string)$techItem['name']);
                if (!isset($mergedTech[$tk])) {
                    $mergedTech[$tk] = $techItem;
                } elseif (empty($mergedTech[$tk]['version']) && !empty($techItem['version'])) {
                    $mergedTech[$tk]['version'] = $techItem['version'];
                }
            }
            $spider['technologies'] = array_values($mergedTech);
            if (isset($spider['stats']) && is_array($spider['stats'])) {
                $spider['stats']['technologies'] = count($spider['technologies']);
            }
        }
    } catch (Throwable $e) {
        error_log('Deep scan Nmap tech parse: ' . $e->getMessage());
    }

    // ---- 4. Directory fuzz --------------------------------------------
    $fuzzStart = microtime(true);
    $fuzz = ($opts['skip_fuzz'] ?? false)
        ? ['hits' => [], 'paths_tested' => 0, 'base_url' => $base]
        : vs_module2_fuzz($host, $webPort, $tls, 20, $cookie);
    $stages['fuzz'] = ['duration_ms' => (int)((microtime(true) - $fuzzStart) * 1000), 'hits' => count($fuzz['hits'] ?? [])];

    // ---- 5. Passive scan ----------------------------------------------
    $passiveStart = microtime(true);
    $passive = vs_passive_scan($spider, ['base' => $base, 'port' => $webPort, 'fuzz' => $fuzz, 'cookie' => $cookie]);
    $stages['passive'] = ['duration_ms' => (int)((microtime(true) - $passiveStart) * 1000), 'alerts' => $passive['summary']['total'] ?? 0];

    // ---- 6. Active scan ------------------------------------------------
    $activeStart = microtime(true);
    $active = vs_active_scan($spider, $base, [
        'cookie'       => $cookie,
        'port'         => $webPort,
        'max_requests' => (int)round((int)($opts['max_requests'] ?? 140) * (float)($policy['requests_mult'] ?? 1.0)),
        'max_seconds'  => (float)($opts['active_seconds'] ?? 75),
        'aggressive'   => (bool)($opts['aggressive'] ?? true),
        'policy'       => $policy['groups'] ?? [],
    ]);
    $stages['active'] = [
        'duration_ms' => (int)((microtime(true) - $activeStart) * 1000),
        'alerts'      => $active['summary']['total'] ?? 0,
        'requests'    => $active['requests'] ?? 0,
    ];

    // ---- 7. CVE intel --------------------------------------------------
    $intelStart = microtime(true);
    $cveFindings = [];
    $nseFindings = [];
    $enrichedPorts = $recon['ports'] ?? [];
    $intelMeta = [];
    try {
        // Include real technologies identified by the spider (HTTP headers /
        // markup) so product-level CVE intel still runs when the CDN/WAF
        // degrades Nmap service fingerprinting to tcpwrapped.
        [$cveFindings, $enrichedPorts, $intelMeta] = vs_correlate_cves(
            $recon['ports'] ?? [],
            $ip,
            $spider['technologies'] ?? []
        );
    } catch (Throwable $e) {
        error_log('Deep scan CVE correlation: ' . $e->getMessage());
    }
    // Findings confirmed directly by Nmap NSE vulnerability scripts.
    try {
        $nseFindings = !empty($recon['nmap']) ? vs_nse_findings($recon['nmap']) : [];
        if ($nseFindings) { enrich_findings_intel($nseFindings); }
    } catch (Throwable $e) {
        error_log('Deep scan NSE parse: ' . $e->getMessage());
    }
    // Vulnerability-Lookup metadata for the highest-signal CVEs.
    try {
        vl_enrich_findings($cveFindings, 6);
    } catch (Throwable $e) {
        error_log('Deep scan VL enrichment: ' . $e->getMessage());
    }
    $stages['intel'] = [
        'duration_ms' => (int)((microtime(true) - $intelStart) * 1000),
        'cves'        => count($cveFindings),
        'nse'         => count($nseFindings),
    ];

    // ---- 8. Merge + score ---------------------------------------------
    $findings = [];
    foreach (($passive['alerts'] ?? []) as $a) {
        $findings[] = vs_finding_from_alert($a);
    }
    foreach (($active['alerts'] ?? []) as $a) {
        $findings[] = vs_finding_from_alert($a);
    }
    foreach (vs_exposure_findings($recon['ports'] ?? []) as $f) {
        $findings[] = $f;
    }
    foreach ($cveFindings as $f) {
        $findings[] = $f;
    }
    foreach ($nseFindings as $f) {
        $findings[] = $f;
    }
    $findings = vs_normalize_findings($findings);

    // ---- 8b. Exploit hazard (Shaffer & Voicu local model) -----------------
    $hazardStart = microtime(true);
    $findings = vs_hazard_enrich_findings($findings);
    $stages['hazard'] = ['duration_ms' => (int)((microtime(true) - $hazardStart) * 1000)];

    $dist = vs_severity_distribution($findings);
    $risk = calculate_risk_score($findings, count($enrichedPorts));
    $cvssValues = array_filter(array_map(fn($f) => (float)($f['cvss'] ?? 0), $findings), fn($v) => $v > 0);

    $response = [
        'success'    => true,
        'scan_type'  => 'deep',
        'target'     => $host,
        'ip'         => $ip,
        'started_at' => date('c', (int)$t0),
        'findings'   => $findings,
        'modules'    => [
            'recon'   => $recon,
            'nmap'    => $recon['nmap'] ?? null,
            'spider'  => $spider,
            'fuzz'    => $fuzz,
            'passive' => $passive,
            'active'  => $active,
        ],
        'summary'    => [
            'target'         => $host,
            'ip'             => $ip,
            'risk_score'     => $risk,
            'total_findings' => count($findings),
            'open_ports_count' => count($enrichedPorts),
            'web_port'       => $webPort,
            'tls'            => $tls,
            'pages_crawled'  => count($spider['pages'] ?? []),
            'urls_discovered'=> $spider['stats']['urls_discovered'] ?? 0,
            'forms_found'    => $spider['stats']['forms_found'] ?? 0,
            'parameters'     => $spider['stats']['parameters'] ?? 0,
            'requests_sent'  => ($fuzz['paths_tested'] ?? 0) + ($active['requests'] ?? 0),
            'avg_cvss'       => $cvssValues ? round(array_sum($cvssValues) / count($cvssValues), 1) : 0,
            'max_cvss'       => $cvssValues ? round(max($cvssValues), 1) : 0,
            'confidence'     => [
                'high'   => count(array_filter($findings, fn($f) => ($f['confidence'] ?? '') === 'High')),
                'medium' => count(array_filter($findings, fn($f) => ($f['confidence'] ?? '') === 'Medium')),
                'low'    => count(array_filter($findings, fn($f) => ($f['confidence'] ?? '') === 'Low')),
            ],
            'scan_engine'    => 'Deep Scan — Nmap + Spider + Fuzz + Passive + Active + NSE + Intel + Hazard',
            'scan_profile'   => $profileName,
            'nmap_engine'    => $recon['nmap']['engine'] ?? 'unavailable',
            'nmap_version'   => $recon['nmap']['version'] ?? null,
            'nmap_profile'   => $nmapProfile,
            'nse_findings'   => count($nseFindings),
            'cpe_lookups'    => $intelMeta['cpe_lookups'] ?? 0,
            'auth'           => $authMeta,
            'scan_policy'    => $policy['name'] ?? 'built-in default',
            'duration_ms'    => (int)((microtime(true) - $t0) * 1000),
            'cookie_used'    => $cookie !== '',
            'safe_mode'      => $safeMode,
        ],
        'severity_distribution' => $dist,
        'scan_stages'  => $stages,
        'technologies' => $spider['technologies'] ?? [],
        'endpoints'    => array_slice($spider['endpoints'] ?? [], 0, 100),
        'api_status'   => array_merge(get_api_status(), ['vulnlookup' => 'public API', 'epss' => 'enabled', 'kev' => 'enabled']),
        'exported_at'  => date('c'),
    ];

    // ---- 9. Persist ----------------------------------------------------
    $pdo = vs_db();
    if ($pdo) {
        try {
            $stmt = $pdo->prepare(
                'INSERT INTO scans (target, ip_address, risk_score, nmap_output, intelligence_data, vulnerabilities)
                 VALUES (?, ?, ?, ?, ?, ?)'
            );
            $stmt->execute([
                $host,
                $ip,
                $risk,
                substr(json_encode($enrichedPorts), 0, 65535),
                json_encode([
                    'scan_type'    => 'deep',
                    'stages'       => $stages,
                    'technologies' => $spider['technologies'] ?? [],
                    'web_port'     => $webPort,
                    'base_url'     => $base,
                    'nmap'         => $recon['nmap'] ?? null,
                ]),
                json_encode($findings, JSON_UNESCAPED_UNICODE),
            ]);
        } catch (Throwable $e) {
            error_log('DB insert (deep): ' . $e->getMessage());
        }
    }

    return vs_scrub_scan_data($response);
}

/** Recent scan history for the dashboard. */
function vs_scan_history(int $limit = 25): array
{
    $pdo = vs_db();
    if (!$pdo) {
        return [];
    }
    try {
        $stmt = $pdo->prepare('SELECT id, target, ip_address, risk_score, timestamp, intelligence_data, vulnerabilities FROM scans ORDER BY id DESC LIMIT ?');
        $stmt->bindValue(1, max(1, min(100, $limit)), PDO::PARAM_INT);
        $stmt->execute();
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
    } catch (Throwable $e) {
        return [];
    }

    $out = [];
    foreach ($rows as $row) {
        $intel = json_decode((string)$row['intelligence_data'], true) ?: [];
        $findings = json_decode((string)$row['vulnerabilities'], true) ?: [];
        $out[] = [
            'id'         => (int)$row['id'],
            'target'     => $row['target'],
            'ip'         => $row['ip_address'],
            'risk_score' => (int)$row['risk_score'],
            'timestamp'  => $row['timestamp'],
            'scan_type'  => $intel['scan_type'] ?? 'legacy',
            'findings'   => is_array($findings) ? count($findings) : 0,
            'web_port'   => $intel['web_port'] ?? null,
        ];
    }
    return $out;
}

/** Load the latest stored scan for a target (used by report exports). */
function vs_latest_scan(string $target): ?array
{
    $pdo = vs_db();
    if (!$pdo) {
        return null;
    }
    try {
        $stmt = $pdo->prepare('SELECT * FROM scans WHERE target = ? ORDER BY id DESC LIMIT 1');
        $stmt->execute([$target]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
    } catch (Throwable $e) {
        return null;
    }
    if (!$row) {
        return null;
    }
    $intel = vs_scrub_scan_data(json_decode((string)$row['intelligence_data'], true) ?: []);
    $findings = json_decode((string)$row['vulnerabilities'], true) ?: [];
    $ports = json_decode((string)$row['nmap_output'], true) ?: [];
    if (isset($ports['ports']) && is_array($ports['ports'])) {
        // Older CVE-intelligence scans stored the whole Nmap metadata envelope.
        $ports = $ports['ports'];
    }
    $ports = array_values(array_filter(
        is_array($ports) ? $ports : [],
        static fn($port) => is_array($port) && isset($port['port'])
    ));
    $scanType = $intel['scan_type'] ?? (isset($intel['recon']) ? 'full' : 'legacy');
    return vs_scrub_scan_data([
        'target'       => $row['target'],
        'ip'           => $row['ip_address'],
        'risk_score'   => (int)$row['risk_score'],
        'timestamp'    => $row['timestamp'],
        'scan_type'    => $scanType,
        'findings'     => is_array($findings) ? $findings : [],
        'ports'        => $ports,
        'intelligence' => is_array($intel) ? $intel : [],
    ]);
}

/** SARIF 2.1.0 report (GitHub code-scanning / CI friendly). */
function vs_report_sarif(array $scan): array
{
    $rules = [];
    $results = [];
    $levelFor = function (string $sev): string {
        return match ($sev) {
            'Critical', 'High' => 'error',
            'Medium', 'Low' => 'warning',
            default => 'note',
        };
    };

    foreach (($scan['findings'] ?? []) as $f) {
        $ruleId = $f['rule'] ?? ('vulnscope/' . preg_replace('/[^a-z0-9-]+/i', '-', strtolower((string)($f['id'] ?? 'finding'))));
        if (!isset($rules[$ruleId])) {
            $rules[$ruleId] = [
                'id'               => $ruleId,
                'name'             => substr((string)($f['summary'] ?? $ruleId), 0, 120),
                'shortDescription' => ['text' => substr((string)($f['summary'] ?? 'Security finding'), 0, 240)],
                'helpUri'          => $f['reference'] ?? 'https://owasp.org/www-project-top-ten/',
                'properties'       => [
                    'severity' => $f['severity'] ?? 'Info',
                    'cwe'      => $f['cwe'] ?? '',
                    'confidence' => $f['confidence'] ?? '',
                ],
            ];
        }
        $loc = $f['url'] ?? '';
        if ($loc === '' && !empty($f['port'])) {
            $loc = ($scan['target'] ?? '') . ':' . $f['port'];
        }
        $message = (string)($f['summary'] ?? 'Security finding');
        if (!empty($f['evidence'])) {
            $message .= ' Evidence: ' . $f['evidence'];
        }
        $results[] = [
            'ruleId'    => $ruleId,
            'level'     => $levelFor((string)($f['severity'] ?? 'Info')),
            'message'   => ['text' => $message],
            'locations' => $loc !== '' ? [[
                'physicalLocation' => ['artifactLocation' => ['uri' => $loc]],
            ]] : [],
            'properties' => [
                'severity'   => $f['severity'] ?? 'Info',
                'cvss'       => $f['cvss'] ?? 0,
                'cwe'        => $f['cwe'] ?? '',
                'confidence' => $f['confidence'] ?? '',
                'solution'   => $f['solution'] ?? '',
                'source'     => $f['source'] ?? '',
            ],
        ];
    }

    return [
        '$schema' => 'https://json.schemastore.org/sarif-2.1.0.json',
        'version' => '2.1.0',
        'runs'    => [[
            'tool' => ['driver' => [
                'name'           => 'VulnScope Pro',
                'informationUri' => 'https://github.com/ZeroDay-Security-Services/Vulnscope-Pro',
                'version'        => '6.0',
                'rules'          => array_values($rules),
            ]],
            'results' => $results,
            'properties' => [
                'target'     => $scan['target'] ?? '',
                'riskScore'  => $scan['risk_score'] ?? 0,
                'scannedAt'  => $scan['timestamp'] ?? date('c'),
            ],
        ]],
    ];
}

/** Brand logo as a self-contained data URI for exported reports. */
function vs_report_logo_data_uri(): string
{
    static $uri = null;
    if ($uri !== null) {
        return $uri;
    }
    $candidates = [
        dirname(__DIR__) . '/public/logo-report.jpg' => 'image/jpeg',
        dirname(__DIR__) . '/public/logo.png' => 'image/png',
    ];
    foreach ($candidates as $path => $mime) {
        if (!is_file($path)) {
            continue;
        }
        $data = @file_get_contents($path);
        if (is_string($data) && $data !== '') {
            return $uri = 'data:' . $mime . ';base64,' . base64_encode($data);
        }
    }
    return $uri = '';
}

/** Self-contained, print-ready HTML report with the ZeroDay brand header. */
function vs_report_html(array $scan): string
{
    $e = fn($v) => htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    $findings = array_values(array_filter(
        is_array($scan['findings'] ?? null) ? $scan['findings'] : [],
        'is_array'
    ));
    $ports = array_values(array_filter(
        is_array($scan['ports'] ?? null) ? $scan['ports'] : [],
        static fn($port) => is_array($port) && isset($port['port'])
    ));
    $counts = ['Critical' => 0, 'High' => 0, 'Medium' => 0, 'Low' => 0, 'Info' => 0];
    $severityOf = static function ($value): string {
        $severity = ucfirst(strtolower(trim((string)$value)));
        return in_array($severity, ['Critical', 'High', 'Medium', 'Low', 'Info'], true) ? $severity : 'Info';
    };
    foreach ($findings as $finding) {
        $counts[$severityOf($finding['severity'] ?? 'Info')]++;
    }

    $risk = max(0, min(100, (int)($scan['risk_score'] ?? 0)));
    if ($risk >= 80) {
        [$riskLabel, $riskClass] = ['Critical risk', 'critical'];
    } elseif ($risk >= 60) {
        [$riskLabel, $riskClass] = ['High risk', 'high'];
    } elseif ($risk >= 40) {
        [$riskLabel, $riskClass] = ['Medium risk', 'medium'];
    } elseif ($risk > 0) {
        [$riskLabel, $riskClass] = ['Low risk', 'low'];
    } else {
        [$riskLabel, $riskClass] = ['Informational', 'info'];
    }

    $scanType = strtolower((string)($scan['scan_type'] ?? 'scan'));
    $scanLabel = match ($scanType) {
        'deep' => 'Deep assessment',
        'nmap' => 'Nmap service scan',
        'scan' => 'CVE intelligence scan',
        'full' => 'Full pipeline scan',
        default => ucfirst($scanType) . ' scan',
    };
    $intel = is_array($scan['intelligence'] ?? null) ? $scan['intelligence'] : [];
    $nmap = $intel['nmap'] ?? ($intel['recon']['nmap'] ?? null);
    $engine = 'VulnScope Pro';
    if (is_array($nmap) && !empty($nmap['engine'])) {
        $engine = strtolower((string)$nmap['engine']) === 'nmap'
            ? 'Nmap' . (!empty($nmap['version']) ? ' ' . $nmap['version'] : '')
            : ucfirst((string)$nmap['engine']);
    }
    $target = (string)($scan['target'] ?? 'Unknown target');
    $ip = trim((string)($scan['ip'] ?? ''));
    $timestamp = (string)($scan['timestamp'] ?? date('c'));
    $generated = date('Y-m-d H:i');
    $logo = vs_report_logo_data_uri();

    $findingRows = '';
    foreach ($findings as $finding) {
        $severity = $severityOf($finding['severity'] ?? 'Info');
        $affected = trim((string)($finding['affected_service'] ?? ''));
        if ($affected === '') {
            $affected = trim((string)($finding['url'] ?? ''));
        }
        if ($affected === '' && !empty($finding['port'])) {
            $affected = 'port ' . $finding['port'];
        }
        if ($affected === '') {
            $affected = '-';
        }
        $meta = implode(' &middot; ', array_map($e, array_values(array_filter([
            trim((string)($finding['id'] ?? '')),
            trim((string)($finding['cwe'] ?? '')),
            trim((string)($finding['source'] ?? '')),
        ], static fn($v) => $v !== ''))));
        $cvss = (float)($finding['cvss'] ?? 0);
        $confidence = $severityOf($finding['confidence'] ?? 'Medium');
        $findingRows .= '<tr>'
            . '<td><span class="badge ' . $e(strtolower($severity)) . '">' . $e($severity) . '</span></td>'
            . '<td><div class="finding">' . $e($finding['summary'] ?? 'Security finding') . '</div>'
            . ($meta !== '' ? '<div class="finding-meta">' . $meta . '</div>' : '') . '</td>'
            . '<td class="mono">' . $e($affected) . '</td>'
            . '<td class="center">' . ($cvss > 0 ? $e(number_format($cvss, 1)) : '-') . '</td>'
            . '<td class="center">' . $e($confidence) . '</td>'
            . '</tr>';
    }

    $serviceRows = '';
    foreach ($ports as $port) {
        $number = trim((string)($port['port'] ?? ''));
        $protocol = trim((string)($port['protocol'] ?? 'tcp'));
        $state = trim((string)($port['state'] ?? 'open'));
        $service = trim((string)($port['service'] ?? 'unknown'));
        $product = trim((string)($port['product'] ?? ''));
        $version = trim((string)($port['version'] ?? ''));
        $extra = trim((string)($port['extrainfo'] ?? ''));
        $productText = trim($product . ($version !== '' ? ' ' . $version : '')) ?: $service;
        if ($extra !== '') {
            $productText .= (str_starts_with($extra, '(') ? ' ' : ' (')
                . $extra . (str_ends_with($extra, ')') ? '' : ')');
        }
        $cpe = $port['cpe'] ?? [];
        if (is_array($cpe)) {
            $cpe = implode(', ', array_filter(array_map('strval', $cpe)));
        }
        $serviceRows .= '<tr>'
            . '<td class="mono">' . $e($number . '/' . $protocol) . '</td>'
            . '<td>' . $e(ucfirst($state)) . '</td>'
            . '<td>' . $e($service) . '</td>'
            . '<td>' . $e($productText) . '</td>'
            . '<td class="mono">' . $e(trim((string)$cpe) !== '' ? (string)$cpe : '-') . '</td>'
            . '</tr>';
    }

    $total = count($findings);
    $summaryText = $total === 0
        ? 'VulnScope Pro completed a ' . strtolower($scanLabel) . ' of ' . $target . ' on ' . $timestamp
            . '. No findings were reported by the automated checks.'
        : 'VulnScope Pro completed a ' . strtolower($scanLabel) . ' of ' . $target
            . ($ip !== '' ? ' (' . $ip . ')' : '') . ' on ' . $timestamp
            . '. The composite risk score is ' . $risk . '/100 (' . strtolower($riskLabel) . '). '
            . 'The assessment identified ' . $total . ' finding' . ($total === 1 ? '' : 's')
            . ', including ' . $counts['Critical'] . ' critical and ' . $counts['High'] . ' high severity issue'
            . (($counts['Critical'] + $counts['High']) === 1 ? '' : 's') . '.';

    return '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
        . '<meta name="viewport" content="width=device-width,initial-scale=1">'
        . '<title>VulnScope Pro Security Assessment - ' . $e($target) . '</title>'
        . '<style>'
        . ':root{--navy:#000B1D;--ink:#0f172a;--muted:#64748b;--line:#e2e8f0;--cyan:#06b6d4}'
        . '*{box-sizing:border-box}'
        . 'body{margin:0;background:#eef2f7;color:var(--ink);font-family:Inter,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;-webkit-print-color-adjust:exact;print-color-adjust:exact}'
        . '.page{max-width:1040px;margin:24px auto;background:#fff;box-shadow:0 18px 60px rgba(15,23,42,.12);overflow:hidden}'
        . '.report-head{display:flex;align-items:center;gap:24px;padding:26px 34px;background:var(--navy);color:#f8fafc;position:relative}'
        . '.report-head::after{content:"";position:absolute;left:0;right:0;bottom:0;height:3px;background:linear-gradient(90deg,#22d3ee,#3b82f6)}'
        . '.report-logo{width:92px;height:92px;object-fit:contain;border-radius:6px;flex-shrink:0}'
        . '.kicker{font-size:10px;letter-spacing:.18em;color:#22d3ee;font-weight:800;text-transform:uppercase}'
        . '.report-head h1{margin:7px 0 6px;font-size:28px;line-height:1.15;font-weight:800}'
        . '.report-sub{margin:0;color:#e2e8f0;font-size:14px}'
        . '.report-meta{margin:5px 0 0;color:#94a3b8;font-size:11px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace}'
        . '.head-meta{margin-left:auto;text-align:right;font-size:9px;letter-spacing:.08em;text-transform:uppercase;color:#94a3b8;flex-shrink:0}'
        . '.head-meta strong{display:block;margin:4px 0 8px;color:#e2e8f0;font-size:11px;letter-spacing:0;text-transform:none}'
        . '.report-body{padding:30px 34px 36px}'
        . '.section-title{display:flex;justify-content:space-between;align-items:center;gap:12px;margin:26px 0 12px;padding-bottom:7px;border-bottom:1px solid var(--line);font-size:11px;font-weight:800;letter-spacing:.12em;text-transform:uppercase;color:#0e7490}'
        . '.section-title:first-child{margin-top:0}.section-title span:last-child{color:var(--muted);font-size:9px;letter-spacing:.08em}'
        . '.overview{display:grid;grid-template-columns:190px 1fr;border:1px solid var(--line);border-radius:12px;background:#f8fafc;overflow:hidden}'
        . '.risk-box{padding:20px;border-right:1px solid var(--line)}'
        . '.risk-label{font-size:9px;font-weight:800;letter-spacing:.12em;text-transform:uppercase;color:var(--muted)}'
        . '.risk-score{font-size:44px;font-weight:800;line-height:1;margin-top:8px}.risk-score span{font-size:13px;color:var(--muted);font-weight:600}'
        . '.risk-score.critical{color:#b91c1c}.risk-score.high{color:#c2410c}.risk-score.medium{color:#a16207}.risk-score.low{color:#0e7490}.risk-score.info{color:#475569}'
        . '.risk-pill{display:inline-block;margin-top:10px;padding:4px 9px;border-radius:999px;font-size:9px;font-weight:800;letter-spacing:.08em;text-transform:uppercase}'
        . '.risk-pill.critical{background:#fee2e2;color:#b91c1c}.risk-pill.high{background:#ffedd5;color:#c2410c}.risk-pill.medium{background:#fef9c3;color:#a16207}.risk-pill.low{background:#cffafe;color:#0e7490}.risk-pill.info{background:#f1f5f9;color:#475569}'
        . '.risk-total{margin-top:12px;font-size:10px;color:var(--muted)}'
        . '.facts{display:grid;grid-template-columns:1fr 1fr;gap:12px 22px;padding:18px 22px;align-content:center}'
        . '.fact dt{font-size:9px;font-weight:800;letter-spacing:.1em;color:var(--muted);text-transform:uppercase}'
        . '.fact dd{margin:3px 0 0;font-size:12px;font-weight:600;word-break:break-word}'
        . '.sev-grid{display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin-top:14px}'
        . '.sev-card{border:1px solid var(--line);border-radius:10px;background:#f8fafc;padding:12px 14px}'
        . '.sev-card .lbl{font-size:9px;font-weight:800;letter-spacing:.1em;text-transform:uppercase;color:var(--muted)}'
        . '.sev-card .num{font-size:26px;font-weight:800;margin-top:4px}.sev-card .bar{height:3px;width:28px;border-radius:2px;margin-top:9px}'
        . '.c-critical{color:#dc2626}.c-high{color:#ea580c}.c-medium{color:#ca8a04}.c-low{color:#0891b2}.c-info{color:#64748b}'
        . '.b-critical{background:#dc2626}.b-high{background:#ea580c}.b-medium{background:#ca8a04}.b-low{background:#0891b2}.b-info{background:#64748b}'
        . '.summary{font-size:12.5px;line-height:1.65;color:#334155;margin:16px 0 0}'
        . '.table-wrap{overflow-x:auto;border:1px solid var(--line);border-radius:10px}'
        . 'table{width:100%;border-collapse:collapse;font-size:11.5px}'
        . 'thead th{background:#0b1628;color:#cbd5e1;text-align:left;padding:9px 10px;font-size:9px;letter-spacing:.1em;text-transform:uppercase;white-space:nowrap}'
        . 'tbody td{padding:10px;border-top:1px solid var(--line);vertical-align:top}tbody tr:nth-child(even){background:#f8fafc}'
        . '.badge{display:inline-block;padding:3px 7px;border-radius:4px;font-size:9px;font-weight:800;text-transform:uppercase;letter-spacing:.04em;white-space:nowrap}'
        . '.badge.critical{background:#fee2e2;color:#b91c1c}.badge.high{background:#ffedd5;color:#c2410c}.badge.medium{background:#fef9c3;color:#a16207}.badge.low{background:#cffafe;color:#0e7490}.badge.info{background:#f1f5f9;color:#475569}'
        . '.finding{font-weight:600;color:#0f172a;line-height:1.4}.finding-meta{font-size:9.5px;color:var(--muted);margin-top:3px;word-break:break-word}'
        . '.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:10px;word-break:break-all;color:#475569}'
        . '.center{text-align:center}.empty{padding:18px;color:var(--muted);font-size:12px}'
        . '.notes{margin-top:24px;padding:14px 16px;border:1px solid var(--line);border-radius:10px;background:#f8fafc;font-size:10.5px;line-height:1.6;color:#475569}'
        . '.report-foot{display:flex;justify-content:space-between;gap:12px;padding:16px 34px 24px;border-top:1px solid var(--line);font-size:10px;color:var(--muted)}'
        . '@media(max-width:720px){.report-head{padding:20px;gap:16px;align-items:flex-start}.report-logo{width:64px;height:64px}.report-head h1{font-size:20px}.report-sub{font-size:12px}.head-meta{display:none}.report-body{padding:20px}.overview{grid-template-columns:1fr}.risk-box{border-right:none;border-bottom:1px solid var(--line)}.facts{grid-template-columns:1fr}.sev-grid{grid-template-columns:repeat(2,1fr)}.report-foot{flex-direction:column;padding:14px 20px 20px}}'
        . '@media print{body{background:#fff}.page{margin:0;max-width:none;box-shadow:none}.report-head{background:#000B1D!important}.sev-grid{grid-template-columns:repeat(5,1fr)}.table-wrap{overflow:visible}tr{page-break-inside:avoid}.report-foot{page-break-inside:avoid}}'
        . '</style></head><body><main class="page">'
        . '<header class="report-head">'
        . ($logo !== '' ? '<img class="report-logo" src="' . $logo . '" alt="ZeroDay Security Services">' : '')
        . '<div class="head-copy"><div class="kicker">ZeroDay Security Services &nbsp;/&nbsp; VulnScope Pro</div>'
        . '<h1>Vulnerability Assessment Report</h1>'
        . '<p class="report-sub">Target: ' . $e($target) . '</p>'
        . '<p class="report-meta">' . ($ip !== '' ? 'IP ' . $e($ip) . ' &middot; ' : '') . $e($scanLabel) . ' &middot; ' . $e($timestamp) . '</p>'
        . '</div>'
        . '<div class="head-meta">Report generated<strong>' . $e($generated) . '</strong>Engine<strong>' . $e($engine) . '</strong></div>'
        . '</header>'
        . '<div class="report-body">'
        . '<div class="section-title"><span>Assessment Overview</span><span>' . $e($scanLabel) . '</span></div>'
        . '<section class="overview">'
        . '<div class="risk-box"><div class="risk-label">Composite Risk Score</div>'
        . '<div class="risk-score ' . $e($riskClass) . '">' . $risk . '<span>/100</span></div>'
        . '<span class="risk-pill ' . $e($riskClass) . '">' . $e($riskLabel) . '</span>'
        . '<div class="risk-total">' . $total . ' finding' . ($total === 1 ? '' : 's') . ' reported</div></div>'
        . '<dl class="facts">'
        . '<div class="fact"><dt>Target</dt><dd>' . $e($target) . '</dd></div>'
        . '<div class="fact"><dt>IP Address</dt><dd>' . $e($ip !== '' ? $ip : 'n/a') . '</dd></div>'
        . '<div class="fact"><dt>Scan Type</dt><dd>' . $e($scanLabel) . '</dd></div>'
        . '<div class="fact"><dt>Engine</dt><dd>' . $e($engine) . '</dd></div>'
        . '<div class="fact"><dt>Scanned</dt><dd>' . $e($timestamp) . '</dd></div>'
        . '<div class="fact"><dt>Generated</dt><dd>' . $e($generated) . '</dd></div>'
        . '</dl></section>'
        . '<section class="sev-grid">'
        . '<div class="sev-card"><div class="lbl">Critical</div><div class="num c-critical">' . $counts['Critical'] . '</div><div class="bar b-critical"></div></div>'
        . '<div class="sev-card"><div class="lbl">High</div><div class="num c-high">' . $counts['High'] . '</div><div class="bar b-high"></div></div>'
        . '<div class="sev-card"><div class="lbl">Medium</div><div class="num c-medium">' . $counts['Medium'] . '</div><div class="bar b-medium"></div></div>'
        . '<div class="sev-card"><div class="lbl">Low</div><div class="num c-low">' . $counts['Low'] . '</div><div class="bar b-low"></div></div>'
        . '<div class="sev-card"><div class="lbl">Info</div><div class="num c-info">' . $counts['Info'] . '</div><div class="bar b-info"></div></div>'
        . '</section>'
        . '<p class="summary">' . $e($summaryText) . '</p>'
        . ($ports ? '<div class="section-title"><span>Open Services</span><span>' . count($ports) . ' detected</span></div>'
            . '<div class="table-wrap"><table><thead><tr><th>Port</th><th>State</th><th>Service</th><th>Product / Version</th><th>CPE</th></tr></thead><tbody>'
            . $serviceRows . '</tbody></table></div>' : '')
        . '<div class="section-title"><span>Findings</span><span>' . $total . ' total</span></div>'
        . ($total > 0
            ? '<div class="table-wrap"><table><thead><tr><th>Severity</th><th>Finding</th><th>Affected</th><th>CVSS</th><th>Confidence</th></tr></thead><tbody>' . $findingRows . '</tbody></table></div>'
            : '<div class="table-wrap"><div class="empty">No findings were reported for this assessment.</div></div>')
        . '<div class="notes">This report was generated automatically by VulnScope Pro. Findings are based on the checks configured for this assessment and should be validated before remediation; automated scanners can produce false positives. Only scan systems you own or are explicitly authorised to assess.</div>'
        . '</div>'
        . '<footer class="report-foot"><span>ZeroDay Security Services &nbsp;|&nbsp; VulnScope Pro &nbsp;|&nbsp; ' . $e($generated) . '</span><span>&copy; ' . date('Y') . ' ZeroDay Security Services. All rights reserved.</span></footer>'
        . '</main></body></html>';
}
