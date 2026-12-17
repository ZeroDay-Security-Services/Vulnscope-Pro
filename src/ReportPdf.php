<?php
/**
 * VulnScope Pro - self-contained PDF report writer.
 *
 * The application deliberately has no Composer dependencies, so this file
 * implements a small PDF 1.4 writer using the core Helvetica fonts and embeds
 * the ZeroDay Security Services report logo as a JPEG XObject. The output is
 * a clean, print-ready A4 assessment report with summary cards, open-service
 * inventory and a paginated findings table.
 */
declare(strict_types=1);

final class VsPdfReport
{
    private const PAGE_W = 595.28;
    private const PAGE_H = 841.89;
    private const MARGIN = 40.0;
    private const CONTENT_W = 515.28;
    private const CONTENT_BOTTOM = 786.0;
    private const FOOTER_LINE = 800.0;

    private const F1 = 'F1';
    private const F2 = 'F2';
    private const F3 = 'F3';

    private const HELVETICA_WIDTHS = '278 278 355 556 556 889 667 191 333 333 389 584 278 333 278 278 556 556 556 556 556 556 556 556 556 556 278 278 584 584 584 556 1015 667 667 722 722 667 611 778 722 278 500 667 556 833 722 778 667 778 722 667 611 722 667 944 667 667 611 278 278 278 469 556 333 556 556 500 556 556 278 556 556 222 222 500 222 833 556 556 556 556 333 500 278 556 500 722 500 500 500 334 260 334 584';

    private const HELVETICA_BOLD_WIDTHS = '278 333 474 556 556 889 722 238 333 333 389 584 278 333 278 278 556 556 556 556 556 556 556 556 556 556 333 333 584 584 584 611 975 722 722 722 722 667 611 778 722 278 556 722 611 833 722 778 667 778 722 667 611 722 667 944 667 667 611 333 278 333 584 556 333 556 611 556 611 556 333 611 611 278 278 556 278 889 611 611 611 611 389 556 333 611 556 778 556 556 500 389 280 389 584';

    /** @var array<string,int> */
    private static array $helveticaMap = [];

    /** @var array<string,int> */
    private static array $helveticaBoldMap = [];

    private array $scan;
    private string $target;
    private string $ip;
    private int $risk;
    /** @var array<int,array<string,mixed>> */
    private array $findings;
    /** @var array<int,array<string,mixed>> */
    private array $ports;
    /** @var array<string,int> */
    private array $counts;
    private string $generated;

    /** @var array{data:string,w:int,h:int,components:int}|null */
    private ?array $logo = null;

    /** @var string[] */
    private array $pages = [];
    private string $buf = '';
    private int $pageNo = 0;
    private float $y = 0.0;

    /** @var array<int,string> */
    private array $objects = [];

    public function __construct(array $scan)
    {
        $this->scan = $scan;
        $this->target = trim((string)($scan['target'] ?? 'Unknown target'));
        $this->ip = trim((string)($scan['ip'] ?? ''));
        $this->risk = max(0, min(100, (int)($scan['risk_score'] ?? 0)));
        $this->findings = array_values(array_filter(
            is_array($scan['findings'] ?? null) ? $scan['findings'] : [],
            'is_array'
        ));
        $this->ports = array_values(array_filter(
            is_array($scan['ports'] ?? null) ? $scan['ports'] : [],
            static fn($port) => is_array($port) && isset($port['port'])
        ));
        $this->counts = ['Critical' => 0, 'High' => 0, 'Medium' => 0, 'Low' => 0, 'Info' => 0];
        foreach ($this->findings as $finding) {
            $this->counts[self::severity((string)($finding['severity'] ?? 'Info'))]++;
        }
        $this->generated = date('Y-m-d H:i');
        $this->logo = self::loadLogo();
    }

    public function render(): string
    {
        $this->newPage();
        $this->drawOverview();
        $this->drawSeverityCards();
        $this->drawSummary();
        if ($this->ports) {
            $this->drawServices();
        }
        $this->drawFindings();
        $this->drawNotes();

        return $this->finalize();
    }

    /* ------------------------------------------------------------------
       Layout
       ------------------------------------------------------------------ */

    private function drawOverview(): void
    {
        $this->section('Assessment Overview');
        $top = $this->y;
        $height = 100.0;
        [$status, $statusColor, $statusBg] = $this->riskStatus();

        $this->roundRect(self::MARGIN, $top, self::CONTENT_W, $height, 10, '#f8fafc');
        $this->rect(self::MARGIN, $top, 4, $height, $statusColor);

        $this->text(self::MARGIN + 20, $top + 20, self::F2, 6.8, '#64748b', 'COMPOSITE RISK SCORE');
        $riskText = (string)$this->risk;
        $this->text(self::MARGIN + 20, $top + 60, self::F2, 34, $statusColor, $riskText);
        $riskWidth = self::measure($riskText, self::F2, 34);
        $this->text(self::MARGIN + 26 + $riskWidth, $top + 60, self::F1, 10, '#94a3b8', '/ 100');

        $pillText = strtoupper($status) . ' RISK';
        $pillW = self::measure($pillText, self::F2, 6.4) + 18;
        $this->roundRect(self::MARGIN + 20, $top + 70, $pillW, 14, 7, $statusBg);
        $this->text(self::MARGIN + 29, $top + 80.5, self::F2, 6.4, $statusColor, $pillText);

        $this->vline(self::MARGIN + 195, $top + 16, $top + 84, '#e2e8f0', 0.6);

        $engine = $this->engineLabel();
        $facts = [
            ['TARGET', $this->target, 'IP ADDRESS', $this->ip !== '' ? $this->ip : 'n/a'],
            ['SCAN TYPE', $this->scanType(), 'ENGINE', $engine],
            ['SCANNED', $this->timestamp(), 'GENERATED', $this->generated],
        ];
        $leftX = self::MARGIN + 210;
        $rightX = self::MARGIN + 355;
        $row = 0;
        foreach ($facts as $fact) {
            $labelTop = $top + 16 + ($row * 26);
            $this->text($leftX, $labelTop, self::F2, 6.3, '#64748b', $fact[0]);
            $this->text($leftX, $labelTop + 12, self::F1, 8.1, '#0f172a', self::fit((string)$fact[1], self::F1, 8.1, 135));
            $this->text($rightX, $labelTop, self::F2, 6.3, '#64748b', $fact[2]);
            $this->text($rightX, $labelTop + 12, self::F1, 8.1, '#0f172a', self::fit((string)$fact[3], self::F1, 8.1, 160));
            $row++;
        }

        $this->y = $top + $height + 20;
    }

    private function drawSeverityCards(): void
    {
        $this->ensureSpace(90);
        $top = $this->y;
        $height = 58.0;
        $gap = 8.0;
        $width = (self::CONTENT_W - (4 * $gap)) / 5;
        $levels = ['Critical', 'High', 'Medium', 'Low', 'Info'];
        $total = count($this->findings);

        foreach ($levels as $index => $level) {
            $x = self::MARGIN + ($index * ($width + $gap));
            $color = self::severityColor($level);
            $this->roundRect($x, $top, $width, $height, 8, '#f8fafc');
            $this->rect($x + 12, $top + 8, 18, 2.5, $color);
            $this->text($x + 12, $top + 24, self::F2, 6.4, '#64748b', strtoupper($level));
            $this->text($x + 12, $top + 48, self::F2, 20, $color, (string)$this->counts[$level]);
        }

        $this->y = $top + $height + 16;

        if ($total > 0) {
            $barTop = $this->y;
            $this->roundRect(self::MARGIN, $barTop, self::CONTENT_W, 7, 3.5, '#e2e8f0');
            $x = self::MARGIN;
            foreach ($levels as $level) {
                $count = $this->counts[$level];
                if ($count <= 0) {
                    continue;
                }
                $segment = self::CONTENT_W * ($count / $total);
                $this->rect($x, $barTop, $segment, 7, self::severityColor($level));
                $x += $segment;
            }
            $this->y = $barTop + 19;
        }
    }

    private function drawSummary(): void
    {
        $total = count($this->findings);
        $critical = $this->counts['Critical'];
        $high = $this->counts['High'];
        [$status] = $this->riskStatus();
        $confidence = ['High' => 0, 'Medium' => 0, 'Low' => 0];
        foreach ($this->findings as $finding) {
            $level = ucfirst(strtolower((string)($finding['confidence'] ?? 'Medium')));
            if (!isset($confidence[$level])) {
                $level = 'Medium';
            }
            $confidence[$level]++;
        }

        if ($total === 0) {
            $summary = 'VulnScope Pro completed a ' . strtolower($this->scanType()) . ' of '
                . $this->target . ' on ' . $this->timestamp()
                . '. No findings were reported by the automated checks.';
        } else {
            $summary = 'VulnScope Pro completed a ' . strtolower($this->scanType()) . ' of '
                . $this->target . ($this->ip !== '' ? ' (' . $this->ip . ')' : '')
                . ' on ' . $this->timestamp() . '. The composite risk score is '
                . $this->risk . '/100 (' . strtolower($status) . '). The assessment identified '
                . $total . ' finding' . ($total === 1 ? '' : 's')
                . ', including ' . $critical . ' critical and ' . $high . ' high severity issue'
                . (($critical + $high) === 1 ? '' : 's') . '. Confidence: '
                . $confidence['High'] . ' high, ' . $confidence['Medium'] . ' medium and '
                . $confidence['Low'] . ' low.';
        }

        $this->ensureSpace(48);
        $lines = $this->wrapped(self::MARGIN, $this->y, self::CONTENT_W, 12.2, self::F1, 8.5, '#334155', $summary);
        $this->y += ($lines * 12.2) + 8;
    }

    private function drawServices(): void
    {
        $columns = [
            ['PORT', 44.0, 'left'],
            ['STATE', 52.0, 'left'],
            ['SERVICE', 70.0, 'left'],
            ['PRODUCT / VERSION', 190.0, 'left'],
            ['CPE', 159.28, 'left'],
        ];

        $this->section('Open Services', count($this->ports) . ' detected');
        $this->tableHeader($columns);

        foreach ($this->ports as $port) {
            $number = trim((string)($port['port'] ?? ''));
            $protocol = trim((string)($port['protocol'] ?? 'tcp'));
            $state = trim((string)($port['state'] ?? 'open'));
            $service = trim((string)($port['service'] ?? 'unknown'));
            $product = trim((string)($port['product'] ?? ''));
            $version = trim((string)($port['version'] ?? ''));
            $extra = trim((string)($port['extrainfo'] ?? ''));
            $productText = trim($product . ($version !== '' ? ' ' . $version : ''));
            if ($productText === '') {
                $productText = $service;
            }
            if ($extra !== '') {
                $productText .= (str_starts_with($extra, '(') ? ' ' : ' (')
                    . $extra . (str_ends_with($extra, ')') ? '' : ')');
            }
            $cpe = $port['cpe'] ?? [];
            if (is_array($cpe)) {
                $cpe = implode(', ', array_filter(array_map('strval', $cpe)));
            }
            $cpe = trim((string)$cpe);

            $productLines = self::wrap($productText, self::F1, 7.1, 178, 2);
            $cpeLines = self::wrap($cpe !== '' ? $cpe : '-', self::F1, 6.4, 147.28, 2);
            $rowH = max(count($productLines) * 9.2, count($cpeLines) * 8.4, 10) + 12;

            if ($this->y + $rowH > self::CONTENT_BOTTOM) {
                $this->newPage();
                $this->section('Open Services (continued)');
                $this->tableHeader($columns);
            }

            $top = $this->y;
            $this->hline(self::MARGIN, $top, self::MARGIN + self::CONTENT_W, '#e2e8f0', 0.5);
            $x = self::MARGIN;
            $this->text($x + 6, $top + 13, self::F2, 7.4, '#0f172a', $number . '/' . $protocol);
            $x += 44;
            $this->text($x + 6, $top + 13, self::F1, 7.2, '#0f766e', ucfirst($state));
            $x += 52;
            $this->text($x + 6, $top + 13, self::F1, 7.2, '#334155', self::fit($service, self::F1, 7.2, 58));
            $x += 70;
            foreach ($productLines as $i => $line) {
                $this->text($x + 6, $top + 13 + ($i * 9.2), self::F1, 7.1, '#334155', $line);
            }
            $x += 190;
            foreach ($cpeLines as $i => $line) {
                $this->text($x + 6, $top + 13 + ($i * 8.4), self::F1, 6.4, '#64748b', $line);
            }

            $this->y += $rowH;
        }

        $this->y += 12;
    }

    private function drawFindings(): void
    {
        $columns = [
            ['SEVERITY', 56.0, 'left'],
            ['FINDING', 222.0, 'left'],
            ['AFFECTED', 143.0, 'left'],
            ['CVSS', 36.0, 'center'],
            ['CONFIDENCE', 58.28, 'center'],
        ];

        $this->section('Findings', count($this->findings) . ' total');
        if (!$this->findings) {
            $top = $this->y;
            $this->roundRect(self::MARGIN, $top, self::CONTENT_W, 46, 8, '#f8fafc');
            $this->text(self::MARGIN + 16, $top + 20, self::F2, 8.2, '#0f172a', 'No findings were reported for this assessment.');
            $this->text(self::MARGIN + 16, $top + 34, self::F1, 7.2, '#64748b', 'The tested surface did not produce confirmed vulnerabilities.');
            $this->y = $top + 58;
            return;
        }

        $this->tableHeader($columns);
        $xSev = self::MARGIN;
        $xFnd = $xSev + 56;
        $xAff = $xFnd + 222;
        $xCvss = $xAff + 143;
        $xConf = $xCvss + 36;

        foreach ($this->findings as $index => $finding) {
            $severity = self::severity((string)($finding['severity'] ?? 'Info'));
            $summary = trim((string)($finding['summary'] ?? 'Security finding'));
            $id = trim((string)($finding['id'] ?? ''));
            $cwe = trim((string)($finding['cwe'] ?? ''));
            $source = trim((string)($finding['source'] ?? ''));
            $metaParts = array_values(array_filter([$id, $cwe, $source], static fn($v) => $v !== ''));
            $meta = implode(' · ', $metaParts);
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

            $summaryLines = self::wrap($summary, self::F1, 8.0, 210, 4);
            $metaLines = $meta !== '' ? self::wrap($meta, self::F1, 6.6, 210, 2) : [];
            $affectedLines = self::wrap($affected, self::F1, 7.2, 131, 3);
            $rowH = max(
                (count($summaryLines) * 10) + (count($metaLines) * 8.2),
                count($affectedLines) * 9.2,
                20
            ) + 12;

            if ($this->y + $rowH > self::CONTENT_BOTTOM) {
                $this->newPage();
                $this->section('Findings (continued)', count($this->findings) . ' total');
                $this->tableHeader($columns);
            }

            $top = $this->y;
            if ($index % 2 === 1) {
                $this->rect(self::MARGIN, $top, self::CONTENT_W, $rowH, '#f8fafc');
            }
            $this->hline(self::MARGIN, $top, self::MARGIN + self::CONTENT_W, '#e2e8f0', 0.5);

            [$badgeColor, $badgeBg] = self::severityBadge($severity);
            $badgeText = strtoupper($severity);
            $badgeW = min(46, self::measure($badgeText, self::F2, 6.2) + 10);
            $this->roundRect($xSev + 6, $top + 7, $badgeW, 13, 3.5, $badgeBg);
            $this->text($xSev + 6, $top + 16.5, self::F2, 6.2, $badgeColor, $badgeText, 'center', $badgeW);

            foreach ($summaryLines as $i => $line) {
                $this->text($xFnd + 6, $top + 13 + ($i * 10), self::F1, 8.0, '#0f172a', $line);
            }
            $metaTop = $top + 13 + (count($summaryLines) * 10) + 1;
            foreach ($metaLines as $i => $line) {
                $this->text($xFnd + 6, $metaTop + ($i * 8.2), self::F1, 6.6, '#64748b', $line);
            }

            foreach ($affectedLines as $i => $line) {
                $this->text($xAff + 6, $top + 13 + ($i * 9.2), self::F1, 7.2, '#475569', $line);
            }

            $cvss = (float)($finding['cvss'] ?? 0);
            $this->text($xCvss + 6, $top + ($rowH / 2) + 2.5, self::F2, 7.8, '#334155', $cvss > 0 ? number_format($cvss, 1) : '-', 'center', 24);
            $confidence = ucfirst(strtolower((string)($finding['confidence'] ?? 'Medium')));
            $this->text($xConf + 6, $top + ($rowH / 2) + 2.5, self::F1, 6.8, '#475569', self::fit($confidence, self::F1, 6.8, 46), 'center', 46);

            $this->y += $rowH;
        }

        $this->y += 12;
    }

    private function drawNotes(): void
    {
        $this->ensureSpace(80);
        $this->section('Report Notes');
        $notes = 'This report was generated automatically by VulnScope Pro. Findings are based on '
            . 'the checks configured for this assessment and should be validated before remediation; '
            . 'automated scanners can produce false positives. Only scan systems you own or are '
            . 'explicitly authorised to assess.';
        $lines = $this->wrapped(self::MARGIN, $this->y, self::CONTENT_W, 11, self::F1, 7.5, '#475569', $notes);
        $this->y += ($lines * 11) + 14;
        $this->hline(self::MARGIN, $this->y, self::MARGIN + self::CONTENT_W, '#e2e8f0', 0.5);
        $this->y += 10;
        $this->text(self::MARGIN, $this->y + 8, self::F1, 7.0, '#94a3b8', 'ZeroDay Security Services  |  VulnScope Pro  |  ' . $this->generated);
        $this->text(self::MARGIN, $this->y + 8, self::F1, 7.0, '#94a3b8', '© ' . date('Y') . ' ZeroDay Security Services', 'right', self::CONTENT_W);
    }

    private function section(string $label, string $right = ''): void
    {
        $this->ensureSpace(30);
        $this->text(self::MARGIN, $this->y + 9, self::F2, 7.2, '#0e7490', strtoupper($label));
        if ($right !== '') {
            $this->text(self::MARGIN, $this->y + 9, self::F1, 7.0, '#64748b', $right, 'right', self::CONTENT_W);
        }
        $this->hline(self::MARGIN, $this->y + 15, self::MARGIN + self::CONTENT_W, '#e2e8f0', 0.5);
        $this->y += 24;
    }

    /**
     * @param array<int,array{0:string,1:float,2?:string}> $columns
     */
    private function tableHeader(array $columns, float $height = 22): void
    {
        $this->rect(self::MARGIN, $this->y, self::CONTENT_W, $height, '#0b1628');
        $x = self::MARGIN;
        foreach ($columns as $column) {
            $label = (string)$column[0];
            $width = (float)$column[1];
            $align = (string)($column[2] ?? 'left');
            $this->text($x + 6, $this->y + 14, self::F2, 6.3, '#cbd5e1', $label, $align, $width - 12);
            $x += $width;
        }
        $this->y += $height;
    }

    private function newPage(): void
    {
        if ($this->pageNo > 0) {
            $this->pages[] = $this->buf;
        }
        $this->pageNo++;
        $this->buf = '';

        if ($this->pageNo === 1) {
            $this->rect(0, 0, self::PAGE_W, 152, '#000B1D');
            $this->image(self::MARGIN, 22, 108, 108);
            $this->text(self::MARGIN + 128, 48, self::F2, 7.4, '#22d3ee', 'ZERODAY SECURITY SERVICES  /  VULNSCOPE PRO');
            $this->text(self::MARGIN + 128, 84, self::F2, 19, '#f8fafc', 'Vulnerability Assessment Report');
            $this->text(self::MARGIN + 128, 108, self::F1, 10.2, '#e2e8f0', 'Target: ' . self::fit($this->target, self::F1, 10.2, 387));
            $meta = ($this->ip !== '' ? 'IP ' . $this->ip . '   ·   ' : '')
                . 'Scan ' . $this->scanType() . '   ·   ' . $this->timestamp();
            $this->text(self::MARGIN + 128, 126, self::F1, 8.0, '#94a3b8', self::fit($meta, self::F1, 8.0, 387));
            $this->y = 180;
        } else {
            $this->rect(0, 0, self::PAGE_W, 58, '#000B1D');
            $this->image(self::MARGIN, 10, 38, 38);
            $this->text(self::MARGIN + 50, 27, self::F2, 9.4, '#f8fafc', 'VulnScope Pro  /  Security Assessment');
            $this->text(self::MARGIN + 50, 43, self::F1, 7.4, '#94a3b8', 'Target: ' . self::fit($this->target, self::F1, 7.4, 300));
            $this->text(self::MARGIN, 27, self::F2, 7.0, '#22d3ee', 'ZERODAY SECURITY SERVICES', 'right', self::CONTENT_W);
            $this->y = 82;
        }
    }

    private function finalize(): string
    {
        if ($this->pageNo === 0) {
            $this->newPage();
        }
        $this->pages[] = $this->buf;
        $this->buf = '';

        $total = count($this->pages);
        foreach ($this->pages as $index => $content) {
            $this->buf = $content;
            $this->hline(self::MARGIN, self::FOOTER_LINE, self::MARGIN + self::CONTENT_W, '#e2e8f0', 0.5);
            $this->text(self::MARGIN, self::FOOTER_LINE + 14, self::F1, 6.8, '#94a3b8', 'ZeroDay Security Services  |  VulnScope Pro');
            $this->text(self::MARGIN, self::FOOTER_LINE + 14, self::F1, 6.8, '#94a3b8', 'Page ' . ($index + 1) . ' of ' . $total, 'right', self::CONTENT_W);
            $this->pages[$index] = $this->buf;
        }
        $this->buf = '';

        $this->objects[1] = '<< /Type /Catalog /Pages 2 0 R >>';
        $this->objects[3] = '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>';
        $this->objects[4] = '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>';
        $this->objects[5] = '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Oblique /Encoding /WinAnsiEncoding >>';

        $nextId = 6;
        if ($this->logo !== null) {
            $colorSpace = match ($this->logo['components']) {
                1 => '/DeviceGray',
                4 => '/DeviceCMYK',
                default => '/DeviceRGB',
            };
            $this->objects[6] = '<< /Type /XObject /Subtype /Image'
                . ' /Width ' . $this->logo['w']
                . ' /Height ' . $this->logo['h']
                . ' /ColorSpace ' . $colorSpace
                . ' /BitsPerComponent 8 /Filter /DCTDecode'
                . ' /Length ' . strlen($this->logo['data']) . " >>\nstream\n"
                . $this->logo['data'] . "\nendstream";
            $nextId = 7;
        }

        $pageIds = [];
        $contentIds = [];
        foreach ($this->pages as $content) {
            $pageIds[] = $nextId++;
            $contentIds[] = $nextId++;
        }

        $this->objects[2] = '<< /Type /Pages /Kids ['
            . implode(' ', array_map(static fn($id) => $id . ' 0 R', $pageIds))
            . '] /Count ' . count($pageIds) . ' >>';

        $xobjects = $this->logo !== null ? ' /XObject << /Logo 6 0 R >>' : '';
        foreach ($this->pages as $index => $content) {
            $pageId = $pageIds[$index];
            $contentId = $contentIds[$index];
            $this->objects[$pageId] = '<< /Type /Page /Parent 2 0 R'
                . ' /MediaBox [0 0 ' . self::PAGE_W . ' ' . self::PAGE_H . ']'
                . ' /Resources << /ProcSet [/PDF /Text /ImageC]'
                . ' /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >>' . $xobjects . ' >>'
                . ' /Contents ' . $contentId . ' 0 R >>';
            $this->objects[$contentId] = '<< /Length ' . strlen($content) . " >>\nstream\n"
                . $content . "\nendstream";
        }

        $infoId = $nextId++;
        $title = self::esc(self::enc('VulnScope Pro Security Assessment - ' . $this->target));
        $this->objects[$infoId] = '<< /Title (' . $title . ')'
            . ' /Author (ZeroDay Security Services)'
            . ' /Subject (Vulnerability assessment report)'
            . ' /Creator (VulnScope Pro)'
            . ' /Producer (VulnScope Pro PDF Report)'
            . ' /CreationDate (D:' . date('YmdHis') . 'Z) >>';

        ksort($this->objects);

        $pdf = "%PDF-1.4\n%\xE2\xE3\xCF\xD3\n";
        $offsets = [];
        foreach ($this->objects as $id => $body) {
            $offsets[$id] = strlen($pdf);
            $pdf .= $id . " 0 obj\n" . $body . "\nendobj\n";
        }

        $maxId = max(array_keys($this->objects));
        $xref = strlen($pdf);
        $pdf .= "xref\n0 " . ($maxId + 1) . "\n0000000000 65535 f \n";
        for ($id = 1; $id <= $maxId; $id++) {
            $pdf .= sprintf("%010d 00000 n \n", $offsets[$id] ?? 0);
        }
        $pdf .= "trailer\n<< /Size " . ($maxId + 1) . ' /Root 1 0 R /Info ' . $infoId . " 0 R >>\n"
            . "startxref\n" . $xref . "\n%%EOF\n";

        return $pdf;
    }

    /* ------------------------------------------------------------------
       Drawing primitives (top-left coordinates)
       ------------------------------------------------------------------ */

    private function rect(float $x, float $top, float $w, float $h, string $fill): void
    {
        $y = self::PAGE_H - $top - $h;
        $this->buf .= "q\n" . self::fillColor($fill) . "\n"
            . self::n($x) . ' ' . self::n($y) . ' ' . self::n($w) . ' ' . self::n($h) . " re f\nQ\n";
    }

    private function roundRect(float $x, float $top, float $w, float $h, float $r, string $fill): void
    {
        $y = self::PAGE_H - $top - $h;
        $r = max(0.0, min($r, $w / 2, $h / 2));
        $k = $r * 0.5522847498;
        $path = self::n($x + $r) . ' ' . self::n($y) . " m\n"
            . self::n($x + $w - $r) . ' ' . self::n($y) . " l\n"
            . self::n($x + $w - $r + $k) . ' ' . self::n($y) . ' '
            . self::n($x + $w) . ' ' . self::n($y + $r - $k) . ' '
            . self::n($x + $w) . ' ' . self::n($y + $r) . " c\n"
            . self::n($x + $w) . ' ' . self::n($y + $h - $r) . " l\n"
            . self::n($x + $w) . ' ' . self::n($y + $h - $r + $k) . ' '
            . self::n($x + $w - $r + $k) . ' ' . self::n($y + $h) . ' '
            . self::n($x + $w - $r) . ' ' . self::n($y + $h) . " c\n"
            . self::n($x + $r) . ' ' . self::n($y + $h) . " l\n"
            . self::n($x + $r - $k) . ' ' . self::n($y + $h) . ' '
            . self::n($x) . ' ' . self::n($y + $h - $r + $k) . ' '
            . self::n($x) . ' ' . self::n($y + $h - $r) . " c\n"
            . self::n($x) . ' ' . self::n($y + $r) . " l\n"
            . self::n($x) . ' ' . self::n($y + $r - $k) . ' '
            . self::n($x + $r - $k) . ' ' . self::n($y) . ' '
            . self::n($x + $r) . ' ' . self::n($y) . " c\n";
        $this->buf .= "q\n" . self::fillColor($fill) . "\n" . $path . "f\nQ\n";
    }

    private function hline(float $x1, float $top, float $x2, string $color, float $width = 0.6): void
    {
        $y = self::PAGE_H - $top;
        $this->buf .= "q\n" . self::strokeColor($color) . "\n" . self::n($width) . " w\n"
            . self::n($x1) . ' ' . self::n($y) . ' m ' . self::n($x2) . ' ' . self::n($y) . " l S\nQ\n";
    }

    private function vline(float $x, float $top1, float $top2, string $color, float $width = 0.6): void
    {
        $y1 = self::PAGE_H - $top1;
        $y2 = self::PAGE_H - $top2;
        $this->buf .= "q\n" . self::strokeColor($color) . "\n" . self::n($width) . " w\n"
            . self::n($x) . ' ' . self::n($y1) . ' m ' . self::n($x) . ' ' . self::n($y2) . " l S\nQ\n";
    }

    private function text(float $x, float $baselineTop, string $font, float $size, string $color, string $text, string $align = 'left', float $maxWidth = 0): void
    {
        $text = self::enc($text);
        if ($text === '') {
            return;
        }
        $width = self::measure($text, $font, $size);
        if ($align === 'right') {
            $x += $maxWidth - $width;
        } elseif ($align === 'center') {
            $x += ($maxWidth - $width) / 2;
        }
        $y = self::PAGE_H - $baselineTop;
        $this->buf .= "BT\n" . self::fillColor($color) . "\n/" . $font . ' ' . self::n($size) . " Tf\n"
            . self::n($x) . ' ' . self::n($y) . " Td\n(" . self::esc($text) . ") Tj\nET\n";
    }

    private function wrapped(float $x, float $top, float $maxWidth, float $lineHeight, string $font, float $size, string $color, string $text, int $maxLines = 0): int
    {
        $lines = self::wrap($text, $font, $size, $maxWidth, $maxLines);
        foreach ($lines as $index => $line) {
            $this->text($x, $top + $size + ($index * $lineHeight), $font, $size, $color, $line);
        }
        return count($lines);
    }

    private function image(float $x, float $top, float $w, float $h): void
    {
        if ($this->logo === null) {
            return;
        }
        $y = self::PAGE_H - $top - $h;
        $this->buf .= "q\n" . self::n($w) . ' 0 0 ' . self::n($h) . ' ' . self::n($x) . ' ' . self::n($y)
            . " cm\n/Logo Do\nQ\n";
    }

    /* ------------------------------------------------------------------
       Text helpers
       ------------------------------------------------------------------ */

    private static function enc(string $text): string
    {
        $text = str_replace(["\r\n", "\r", "\n", "\t"], [' ', ' ', ' ', ' '], $text);

        // Wrapped lines and truncated strings are already Windows-1252/ASCII
        // when they reach text(). Only convert valid UTF-8 input; otherwise
        // iconv() would treat the 0x80-0x9F punctuation bytes as invalid UTF-8
        // and silently drop them (em dashes, smart quotes, copyright signs).
        $isUtf8 = function_exists('mb_check_encoding')
            ? mb_check_encoding($text, 'UTF-8')
            : (bool)preg_match('//u', $text);
        if ($isUtf8) {
            if (function_exists('iconv')) {
                $converted = @iconv('UTF-8', 'Windows-1252//TRANSLIT//IGNORE', $text);
                if ($converted !== false) {
                    $text = $converted;
                } else {
                    $text = preg_replace('/[^\x20-\x7E]/', '?', $text) ?? '';
                }
            } elseif (function_exists('mb_convert_encoding')) {
                $text = @mb_convert_encoding($text, 'Windows-1252', 'UTF-8');
            } else {
                $text = preg_replace('/[^\x20-\x7E]/', '?', $text) ?? '';
            }
        }
        return preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', '', $text) ?? '';
    }

    private static function esc(string $text): string
    {
        return str_replace(['\\', '(', ')'], ['\\\\', '\\(', '\\)'], $text);
    }

    private static function n(float $value): string
    {
        $out = rtrim(rtrim(number_format($value, 4, '.', ''), '0'), '.');
        return $out === '' || $out === '-' ? '0' : $out;
    }

    /**
     * @return array{0:float,1:float,2:float}
     */
    private static function rgb(string $hex): array
    {
        $hex = ltrim($hex, '#');
        if (strlen($hex) === 3) {
            $hex = $hex[0] . $hex[0] . $hex[1] . $hex[1] . $hex[2] . $hex[2];
        }
        if (strlen($hex) !== 6) {
            $hex = '000000';
        }
        return [
            hexdec(substr($hex, 0, 2)) / 255,
            hexdec(substr($hex, 2, 2)) / 255,
            hexdec(substr($hex, 4, 2)) / 255,
        ];
    }

    private static function fillColor(string $hex): string
    {
        [$r, $g, $b] = self::rgb($hex);
        return self::n($r) . ' ' . self::n($g) . ' ' . self::n($b) . ' rg';
    }

    private static function strokeColor(string $hex): string
    {
        [$r, $g, $b] = self::rgb($hex);
        return self::n($r) . ' ' . self::n($g) . ' ' . self::n($b) . ' RG';
    }

    private static function widthMap(bool $bold): array
    {
        if ($bold) {
            if (!self::$helveticaBoldMap) {
                $values = array_map('intval', preg_split('/\s+/', trim(self::HELVETICA_BOLD_WIDTHS)) ?: []);
                foreach ($values as $index => $width) {
                    self::$helveticaBoldMap[chr(32 + $index)] = $width;
                }
            }
            return self::$helveticaBoldMap;
        }
        if (!self::$helveticaMap) {
            $values = array_map('intval', preg_split('/\s+/', trim(self::HELVETICA_WIDTHS)) ?: []);
            foreach ($values as $index => $width) {
                self::$helveticaMap[chr(32 + $index)] = $width;
            }
        }
        return self::$helveticaMap;
    }

    private static function glyphWidth(string $font, string $char): int
    {
        $map = self::widthMap($font === self::F2);
        return $map[$char] ?? 556;
    }

    private static function measure(string $text, string $font, float $size): float
    {
        $width = 0;
        $length = strlen($text);
        for ($i = 0; $i < $length; $i++) {
            $width += self::glyphWidth($font, $text[$i]);
        }
        return ($width / 1000) * $size;
    }

    /**
     * @return string[]
     */
    private static function wrap(string $text, string $font, float $size, float $maxWidth, int $maxLines = 0): array
    {
        $text = trim(self::enc($text));
        if ($text === '') {
            return [''];
        }

        $words = preg_split('/\s+/', $text) ?: [];
        $lines = [];
        $line = '';
        foreach ($words as $word) {
            if ($word === '') {
                continue;
            }
            $candidate = $line === '' ? $word : $line . ' ' . $word;
            if (self::measure($candidate, $font, $size) <= $maxWidth) {
                $line = $candidate;
                continue;
            }
            if ($line !== '') {
                $lines[] = $line;
                $line = '';
            }

            $chunk = '';
            $wordLength = strlen($word);
            for ($i = 0; $i < $wordLength; $i++) {
                $char = $word[$i];
                $candidate = $chunk . $char;
                if ($chunk !== '' && self::measure($candidate, $font, $size) > $maxWidth) {
                    $lines[] = $chunk;
                    $chunk = $char;
                } else {
                    $chunk = $candidate;
                }
            }
            $line = $chunk;
        }
        if ($line !== '') {
            $lines[] = $line;
        }
        if (!$lines) {
            $lines[] = '';
        }

        if ($maxLines > 0 && count($lines) > $maxLines) {
            $lines = array_slice($lines, 0, $maxLines);
            $lastIndex = $maxLines - 1;
            $last = $lines[$lastIndex];
            while ($last !== '' && self::measure($last . '...', $font, $size) > $maxWidth) {
                $last = substr($last, 0, -1);
            }
            $lines[$lastIndex] = rtrim($last) . '...';
        }

        return $lines;
    }

    private static function fit(string $text, string $font, float $size, float $maxWidth): string
    {
        $text = self::enc($text);
        if (self::measure($text, $font, $size) <= $maxWidth) {
            return $text;
        }
        while ($text !== '' && self::measure($text . '...', $font, $size) > $maxWidth) {
            $text = substr($text, 0, -1);
        }
        return rtrim($text) . '...';
    }

    private static function severity(string $severity): string
    {
        $value = ucfirst(strtolower(trim($severity)));
        return in_array($value, ['Critical', 'High', 'Medium', 'Low', 'Info'], true) ? $value : 'Info';
    }

    private static function severityColor(string $severity): string
    {
        return match ($severity) {
            'Critical' => '#dc2626',
            'High' => '#ea580c',
            'Medium' => '#ca8a04',
            'Low' => '#0891b2',
            default => '#64748b',
        };
    }

    /**
     * @return array{0:string,1:string}
     */
    private static function severityBadge(string $severity): array
    {
        return match ($severity) {
            'Critical' => ['#b91c1c', '#fee2e2'],
            'High' => ['#c2410c', '#ffedd5'],
            'Medium' => ['#a16207', '#fef9c3'],
            'Low' => ['#0e7490', '#cffafe'],
            default => ['#475569', '#f1f5f9'],
        };
    }

    /**
     * @return array{0:string,1:string,2:string}
     */
    private function riskStatus(): array
    {
        if ($this->risk >= 80) {
            return ['Critical', '#b91c1c', '#fee2e2'];
        }
        if ($this->risk >= 60) {
            return ['High', '#c2410c', '#ffedd5'];
        }
        if ($this->risk >= 40) {
            return ['Medium', '#a16207', '#fef9c3'];
        }
        if ($this->risk > 0) {
            return ['Low', '#0e7490', '#cffafe'];
        }
        return ['Informational', '#475569', '#f1f5f9'];
    }

    private function scanType(): string
    {
        $type = strtolower((string)($this->scan['scan_type'] ?? 'scan'));
        return match ($type) {
            'deep' => 'Deep assessment',
            'nmap' => 'Nmap service scan',
            'scan' => 'CVE intelligence scan',
            'full' => 'Full pipeline scan',
            default => ucfirst($type) . ' scan',
        };
    }

    private function timestamp(): string
    {
        $timestamp = trim((string)($this->scan['timestamp'] ?? ''));
        return $timestamp !== '' ? $timestamp : $this->generated;
    }

    private function engineLabel(): string
    {
        $intel = is_array($this->scan['intelligence'] ?? null) ? $this->scan['intelligence'] : [];
        $nmap = $intel['nmap'] ?? ($intel['recon']['nmap'] ?? null);
        if (is_array($nmap) && !empty($nmap['engine'])) {
            $engine = strtolower((string)$nmap['engine']);
            if ($engine === 'nmap') {
                return 'Nmap' . (!empty($nmap['version']) ? ' ' . $nmap['version'] : '');
            }
            return ucfirst($engine);
        }
        return 'VulnScope Pro';
    }

    private function ensureSpace(float $needed): bool
    {
        if ($this->y + $needed > self::CONTENT_BOTTOM) {
            $this->newPage();
            return true;
        }
        return false;
    }

    /* ------------------------------------------------------------------
       Assets
       ------------------------------------------------------------------ */

    /**
     * @return array{data:string,w:int,h:int,components:int}|null
     */
    private static function loadLogo(): ?array
    {
        $path = dirname(__DIR__) . '/public/logo-report.jpg';
        if (!is_file($path)) {
            return null;
        }
        $data = @file_get_contents($path);
        if (!is_string($data) || strncmp($data, "\xFF\xD8", 2) !== 0) {
            return null;
        }
        $info = self::jpegInfo($data);
        if ($info === null) {
            return null;
        }
        return ['data' => $data] + $info;
    }

    /**
     * @return array{w:int,h:int,components:int}|null
     */
    private static function jpegInfo(string $data): ?array
    {
        $length = strlen($data);
        $i = 2;
        while ($i + 9 < $length) {
            if ($data[$i] !== "\xFF") {
                $i++;
                continue;
            }
            $marker = ord($data[$i + 1]);
            $i += 2;
            if ($marker === 0xD8 || $marker === 0xD9 || ($marker >= 0xD0 && $marker <= 0xD7)) {
                continue;
            }
            if ($i + 1 >= $length) {
                break;
            }
            $segmentLength = (ord($data[$i]) << 8) + ord($data[$i + 1]);
            if ($segmentLength < 2) {
                break;
            }
            if (in_array($marker, [0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF], true)) {
                if ($i + 7 >= $length) {
                    return null;
                }
                return [
                    'h' => (ord($data[$i + 3]) << 8) + ord($data[$i + 4]),
                    'w' => (ord($data[$i + 5]) << 8) + ord($data[$i + 6]),
                    'components' => ord($data[$i + 7]),
                ];
            }
            $i += $segmentLength;
        }
        return null;
    }
}

/**
 * Build a clean, branded PDF report from a stored scan row.
 */
function vs_report_pdf(array $scan): string
{
    $report = new VsPdfReport($scan);
    return $report->render();
}
