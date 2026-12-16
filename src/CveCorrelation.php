<?php
/**
 * VulnScope Pro — CVE correlation engine.
 * Turns real service fingerprints into CVE findings via intel feeds.
 *
 * Correlation order matters for accuracy:
 *   1. CPE 2.3 matches from Nmap service detection (version-accurate)
 *   2. Keyword fallback only for detected product/version strings
 *   3. Shodan / Censys enrichment when API keys are configured
 *
 * Inferred "port 80 is probably Apache" guesses are intentionally not fed
 * into CVE lookup. An open port alone is never evidence of a product version.
 */
declare(strict_types=1);

/** Convert a Vulnerability-Lookup record into a scanner finding. */
function vs_finding_from_vl_record(array $rec, string $source, string $cpe = ''): array
{
    $cwe = $rec['cwe'] ?? ($rec['cwe_list'] ?? '');
    if (is_array($cwe)) {
        $cwe = implode(', ', array_unique(array_filter($cwe)));
    }
    $cvss = (float)($rec['cvss'] ?? 0);
    return [
        'id'               => (string)($rec['id'] ?? ''),
        'cvss'             => $cvss,
        'severity'         => $cvss > 0 ? classify_severity($cvss) : 'Unknown',
        'summary'          => (string)($rec['summary'] ?? 'No description available.'),
        'source'           => $source,
        'vector'           => (string)($rec['vector'] ?? ''),
        'cwe'              => $cwe,
        'published'        => (string)($rec['published'] ?? ''),
        'confidence'       => 'High',
        'match_basis'      => 'cpe',
        'matched_cpe'      => $cpe,
    ];
}

/** Sort CPE hits by severity/CVSS and keep a bounded number. */
function vs_top_cpe_hits(array $hits, int $limit = 20): array
{
    usort($hits, function ($a, $b) {
        return (float)($b['cvss'] ?? 0) <=> (float)($a['cvss'] ?? 0);
    });
    return array_slice($hits, 0, max(1, $limit));
}

/**
 * CVE correlation core: turns real service fingerprints into CVE findings via
 * CPE matching (primary) and product/version keyword search (fallback).
 * Returns [findings (flat), open_ports (enriched), intel_meta].
 */
function vs_correlate_cves(array $module1_ports, string $ip): array {
    $findings   = [];
    $open_ports = [];
    $intel      = [
        'cpe_lookups'    => 0,
        'keyword_lookups'=> 0,
        'shodan_intel'   => null,
        'censys_used'    => false,
    ];

    foreach ($module1_ports as $p) {
        $state = strtolower((string)($p['state'] ?? 'open'));
        if ($state !== 'open' && $state !== 'open|filtered') { continue; }
        $open_ports[] = $p;
    }
    if (!$open_ports) { return [[], [], $intel]; }

    $add_finding = function (array $hit, string $port_id, string $service_label) use (&$findings): void {
        if (empty($hit['id'])) { return; }
        $hit['affected_service'] = $hit['affected_service'] ?? $service_label;
        $hit['port']             = $hit['port'] ?? $port_id;
        $id = $hit['id'];
        if (!isset($findings[$id])) { $findings[$id] = $hit; return; }
        $src = $hit['source'] ?? '';
        if ($src && !str_contains($findings[$id]['source'] ?? '', $src)) { $findings[$id]['source'] .= ' / ' . $src; }
        if (($findings[$id]['cvss'] ?? 0) == 0 && ($hit['cvss'] ?? 0) > 0) {
            $findings[$id]['cvss']     = $hit['cvss'];
            $findings[$id]['severity'] = $hit['severity'];
        }
    };

    $cpe_map = [];   // normalised CPE => contexts
    $kw_map  = [];   // keyword => ['contexts' => [...], 'confidence' => ...]
    foreach ($open_ports as $p) {
        $port_id  = (string)($p['port'] ?? '');
        $svc_name = (string)($p['service'] ?? '');
        $product  = trim((string)($p['product'] ?? ''));
        $version  = trim((string)($p['version'] ?? ''));
        $service_label = trim("$product $version") ?: ($svc_name !== '' ? $svc_name : "Port $port_id");
        $context = ['port_id' => $port_id, 'service_label' => $service_label];

        // ---- Primary: CPEs emitted by Nmap service detection.
        $cpes = [];
        foreach (['cpe', 'cpes', 'service_cpe'] as $key) {
            if (!empty($p[$key])) {
                foreach ((array)$p[$key] as $cpe) {
                    if (is_string($cpe) && trim($cpe) !== '') { $cpes[] = trim($cpe); }
                }
            }
        }
        $has_versioned_cpe = false;
        foreach (array_unique($cpes) as $cpe) {
            $norm = vs_cpe_normalize($cpe);
            if ($norm === '' || !preg_match('/^cpe:2\.3:a:/i', $norm)) { continue; }
            if (!vs_cpe_has_version($norm)) { continue; }
            $cpe_map[$norm][] = $context;
            $has_versioned_cpe = true;
        }
        if ($has_versioned_cpe) {
            continue; // CPE match is strictly better than keyword search.
        }

        // ---- Fallback: only real product strings, never port guesses.
        if ($product !== '' && !in_array(strtolower($product), ['tcpwrapped', 'unknown'], true)) {
            $norm = normalize_product($product);
            if ($norm !== '') {
                $kw = $version !== '' ? $norm . ' ' . $version : $norm;
                $confidence = $version !== '' ? 'Medium' : 'Low';
                if (!isset($kw_map[$kw])) {
                    $kw_map[$kw] = ['contexts' => [], 'confidence' => $confidence];
                }
                $kw_map[$kw]['contexts'][] = $context;
                if ($version !== '') {
                    $kw_map[$kw]['confidence'] = 'Medium';
                }
            }
        }
    }

    // ---- CPE correlation (bounded fan-out; results are cached). -------------
    $cpe_map = array_slice($cpe_map, 0, 4, true);
    foreach ($cpe_map as $cpe => $contexts) {
        $intel['cpe_lookups']++;
        $hits = [];

        if (NVD_API_KEY) {
            foreach (query_nvd_cpe($cpe, 40) as $hit) {
                $hit['confidence']  = 'High';
                $hit['match_basis'] = 'cpe';
                $hit['matched_cpe'] = $cpe;
                $hits[] = $hit;
            }
        }
        foreach (vl_cpe_search($cpe, 40) as $rec) {
            $hit = vs_finding_from_vl_record($rec, 'Vulnerability-Lookup CPE', $cpe);
            if ($hit['id'] !== '') { $hits[] = $hit; }
        }

        // De-duplicate before applying the per-CPE cap.
        $dedup = [];
        foreach ($hits as $hit) { $dedup[$hit['id']] = $hit; }
        foreach (vs_top_cpe_hits(array_values($dedup), 20) as $hit) {
            foreach ($contexts as $ctx) {
                $add_finding($hit, $ctx['port_id'], $ctx['service_label']);
            }
        }
    }

    // ---- Keyword fallback (only detected products/versions). ----------------
    $kw_map = array_slice($kw_map, 0, 6, true);
    if ($kw_map) {
        $requests = [];
        $req_meta = [];
        foreach ($kw_map as $kw => $info) {
            $kw_enc = urlencode($kw);
            if (NVD_API_KEY) {
                $req_meta[] = ['source' => 'nvd', 'kw' => $kw];
                $requests[] = ['url' => NVD_API_BASE . '?keywordSearch=' . $kw_enc . '&resultsPerPage=25', 'headers' => ['apiKey: ' . NVD_API_KEY], 'timeout' => 12];
            }
            $req_meta[] = ['source' => 'circl', 'kw' => $kw];
            $requests[] = ['url' => CIRCL_API_BASE . 'search/' . $kw_enc, 'headers' => [], 'timeout' => 10];
            if (OPENCVE_USER && OPENCVE_PASS) {
                $req_meta[] = ['source' => 'opencve', 'kw' => $kw];
                $requests[] = ['url' => OPENCVE_API_BASE . 'cves?search=' . $kw_enc . '&limit=20', 'headers' => ['Accept: application/json'], 'userpwd' => OPENCVE_USER . ':' . OPENCVE_PASS, 'timeout' => 12];
            }
        }
        $intel['keyword_lookups'] = count($kw_map);

        foreach (safe_curl_multi($requests) as $i => $data) {
            if (!$data || !is_array($data)) { continue; }
            $meta = $req_meta[$i];
            $kw   = $meta['kw'];
            $src  = $meta['source'];
            $hits = [];
            if ($src === 'nvd') {
                foreach ($data['vulnerabilities'] ?? [] as $v) {
                    $cve = $v['cve'] ?? [];
                    $id  = $cve['id'] ?? '';
                    if (!$id) { continue; }
                    $score = 0; $vector = '';
                    foreach (['cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2'] as $mk) {
                        if (!empty($cve['metrics'][$mk])) {
                            $m = $cve['metrics'][$mk][0];
                            $score  = $m['cvssData']['baseScore'] ?? 0;
                            $vector = $m['cvssData']['vectorString'] ?? '';
                            break;
                        }
                    }
                    $desc = 'No description.';
                    foreach ($cve['descriptions'] ?? [] as $d) {
                        if (($d['lang'] ?? '') === 'en') { $desc = $d['value']; break; }
                    }
                    $cwe = '';
                    foreach ($cve['weaknesses'] ?? [] as $w) {
                        $cwe = $w['description'][0]['value'] ?? ''; if ($cwe) { break; }
                    }
                    $hits[] = ['id' => $id, 'cvss' => (float)$score, 'severity' => classify_severity($score), 'summary' => $desc, 'source' => 'NVD', 'vector' => $vector, 'cwe' => $cwe, 'published' => substr($cve['published'] ?? '', 0, 10)];
                }
            } elseif ($src === 'circl') {
                $items = isset($data[0]) ? $data : ($data['results'] ?? []);
                foreach (array_slice($items, 0, 15) as $cve) {
                    $id = $cve['id'] ?? ($cve['cve_id'] ?? '');
                    if (!$id) { continue; }
                    $score = (float)($cve['cvss'] ?? $cve['cvss_score'] ?? 0);
                    $hits[] = ['id' => $id, 'cvss' => $score, 'severity' => classify_severity($score), 'summary' => $cve['summary'] ?? $cve['description'] ?? 'No summary.', 'source' => 'CIRCL', 'vector' => $cve['cvss-vector'] ?? '', 'cwe' => $cve['cwe'] ?? '', 'published' => substr($cve['Published'] ?? $cve['published'] ?? '', 0, 10)];
                }
            } elseif ($src === 'opencve') {
                $items = $data['results'] ?? $data;
                if (!is_array($items)) { continue; }
                foreach (array_slice($items, 0, 20) as $item) {
                    $id = $item['cve_id'] ?? $item['id'] ?? '';
                    if (!$id) { continue; }
                    $score = 0; $vector = '';
                    foreach (['cvssV31', 'cvssV30', 'cvssV2'] as $mk) {
                        if (!empty($item['metrics'][$mk]['data']['score'])) {
                            $score  = (float)$item['metrics'][$mk]['data']['score'];
                            $vector = $item['metrics'][$mk]['data']['vector'] ?? '';
                            break;
                        }
                    }
                    if (!$score && isset($item['cvss'])) { $score = (float)$item['cvss']; }
                    $desc = '';
                    if (!empty($item['description'])) {
                        if (is_string($item['description'])) { $desc = $item['description']; }
                        elseif (is_array($item['description'])) {
                            foreach ($item['description'] as $d) {
                                if (($d['lang'] ?? '') === 'en') { $desc = $d['value']; break; }
                            }
                            if (!$desc) { $desc = $item['description'][0]['value'] ?? ''; }
                        }
                    }
                    $hits[] = ['id' => $id, 'cvss' => $score, 'severity' => classify_severity($score), 'summary' => $desc ?: 'No description.', 'source' => 'OpenCVE', 'vector' => $vector, 'cwe' => $item['cwe'] ?? '', 'published' => substr($item['created_at'] ?? $item['published'] ?? '', 0, 10)];
                }
            }

            foreach ($hits as $hit) {
                $hit['confidence']  = $kw_map[$kw]['confidence'] ?? 'Low';
                $hit['match_basis'] = 'keyword';
                foreach ($kw_map[$kw]['contexts'] as $ctx) {
                    $add_finding($hit, $ctx['port_id'], $ctx['service_label']);
                }
            }
        }
    }

    // Non-CPE advisory lookups may return CVEs without a CVSS score. Try to
    // fill those from the CPE-aware Vulnerability-Lookup record.
    foreach ($findings as $id => &$finding) {
        if ((float)($finding['cvss'] ?? 0) > 0 || !preg_match('/^CVE-\d{4}-\d+$/', (string)$id)) { continue; }
        $rec = vl_lookup_cve($id);
        if (!$rec) { continue; }
        if ((float)$rec['cvss'] > 0) {
            $finding['cvss']     = (float)$rec['cvss'];
            $finding['severity'] = $rec['severity'];
            $finding['vector']   = $rec['vector'] ?: ($finding['vector'] ?? '');
            $finding['summary']  = $finding['summary'] ?? $rec['summary'];
        }
    }
    unset($finding);

    // Shodan: internet-exposure CVEs + ports our scanner missed.
    $shodan_data = query_shodan($ip);
    $intel['shodan_intel'] = $shodan_data['intel'] ?? null;
    foreach (($shodan_data['vulns'] ?? []) as $hit) {
        if (!isset($findings[$hit['id']])) {
            $hit['port']             = $hit['port'] ?? 'External';
            $hit['affected_service'] = $hit['affected_service'] ?? 'Internet-facing exposure (Shodan)';
            $findings[$hit['id']]    = $hit;
        } else {
            if (!str_contains($findings[$hit['id']]['source'], 'Shodan')) { $findings[$hit['id']]['source'] .= ' / Shodan'; }
            if (($findings[$hit['id']]['cvss'] ?? 0) == 0 && ($hit['cvss'] ?? 0) > 0) {
                $findings[$hit['id']]['cvss']     = $hit['cvss'];
                $findings[$hit['id']]['severity'] = $hit['severity'];
            }
        }
    }
    $existing_ports = array_column($open_ports, 'port');
    foreach (($shodan_data['ports'] ?? []) as $sp) {
        if (!in_array($sp, $existing_ports)) {
            $open_ports[] = ['port' => $sp, 'service' => 'unknown', 'product' => 'Observed by Shodan', 'version' => ''];
        }
    }

    // Censys: service enrichment + product CVE lookups.
    $censys_data = query_censys($ip);
    if ($censys_data && !isset($censys_data['error'])) {
        $intel['censys_used'] = true;
        foreach (extract_censys_services($censys_data) as $csvc) {
            $port_id = $csvc['port'];
            $product = $csvc['product'];
            $version = $csvc['version'];

            $found = false;
            foreach ($open_ports as &$op) {
                if ((string)($op['port'] ?? '') === (string)$port_id) {
                    if (empty($op['product']) && $product) { $op['product'] = $product; }
                    if (empty($op['version']) && $version) { $op['version'] = $version; }
                    $found = true; break;
                }
            }
            unset($op);
            if (!$found && $port_id) {
                $open_ports[] = ['port' => $port_id, 'service' => $csvc['service'], 'product' => $product, 'version' => $version];
            }

            if ($product) {
                $norm = normalize_product($product);
                foreach (query_nvd($norm . ' ' . $version, 20) as $hit) {
                    $hit['affected_service'] = "$product $version";
                    $hit['port']             = $port_id;
                    $hit['confidence']       = 'Medium';
                    $hit['match_basis']      = 'censys';
                    if (!isset($findings[$hit['id']])) { $findings[$hit['id']] = $hit; }
                }
                foreach (query_circl($norm, 10) as $hit) {
                    $hit['affected_service'] = "$product $version";
                    $hit['port']             = $port_id;
                    $hit['confidence']       = 'Low';
                    $hit['match_basis']      = 'censys';
                    if (!isset($findings[$hit['id']])) { $findings[$hit['id']] = $hit; }
                }
            }
        }
    }

    $findings = array_values($findings);
    enrich_findings_intel($findings);

    usort($findings, function ($a, $b) {
        $order = ['Critical' => 5, 'High' => 4, 'Medium' => 3, 'Low' => 2, 'Info' => 1, 'Unknown' => 0];
        $sa = $order[$a['severity'] ?? 'Unknown'] ?? 0;
        $sb = $order[$b['severity'] ?? 'Unknown'] ?? 0;
        if ($sa !== $sb) { return $sb - $sa; }
        return (float)($b['cvss'] ?? 0) <=> (float)($a['cvss'] ?? 0);
    });

    return [$findings, $open_ports, $intel];
}
