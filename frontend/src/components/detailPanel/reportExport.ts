import {
  AgentScanResult,
  InfraScanResult,
  MCPScanResult,
} from '../../types';

export type ReportExportFormat = 'csv' | 'html' | 'json';

function triggerDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

function escapeCsvCell(value: unknown): string {
  const str = value === null || value === undefined ? '' : String(value);
  return `"${str.replace(/"/g, '""')}"`;
}

function toCsvContent(headers: string[], rows: unknown[][]): string {
  const lines = [
    headers.map(escapeCsvCell).join(','),
    ...rows.map((row) => row.map(escapeCsvCell).join(',')),
  ];
  return `\uFEFF${lines.join('\r\n')}`;
}

function escapeHtml(value: unknown): string {
  const str = value === null || value === undefined ? '' : String(value);
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function normalizeSeverity(level?: string): string {
  const lower = (level || '').toLowerCase();
  if (lower.includes('crit') || lower.includes('严重')) return 'critical';
  if (lower.includes('high') || lower.includes('高')) return 'high';
  if (lower.includes('med') || lower.includes('中')) return 'medium';
  if (lower.includes('low') || lower.includes('低')) return 'low';
  return 'info';
}

function sanitizeFilename(base: string): string {
  const cleaned = base.replace(/[\\/:*?"<>|]+/g, '-').trim();
  const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');
  return `${cleaned || 'aig-report'}-${stamp}`;
}

interface HtmlReportItem {
  title: string;
  subtitle: string;
  severity: string;
  severityLabel: string;
  hasVuln: boolean;
  badges: string[];
  bodyHtml: string;
  searchText: string;
}

function buildInteractiveHtmlDocument(options: {
  title: string;
  stats: Array<{ label: string; value: string | number }>;
  items: HtmlReportItem[];
  emptyMessage: string;
}): string {
  const { title, stats, items, emptyMessage } = options;
  const openByDefault = items.length <= 20;
  const generatedAt = new Date().toLocaleString();

  const statsHtml = stats
    .map(
      (s) => `
      <div class="stat-card">
        <div class="stat-label">${escapeHtml(s.label)}</div>
        <div class="stat-value">${escapeHtml(s.value)}</div>
      </div>`
    )
    .join('');

  const itemsHtml =
    items.length === 0
      ? `<div class="empty">${escapeHtml(emptyMessage)}</div>`
      : items
          .map((item) => {
            const badgesHtml = item.badges
              .filter(Boolean)
              .map((b) => `<span class="badge">${escapeHtml(b)}</span>`)
              .join('');
            return `
      <details class="report-item" data-severity="${escapeHtml(item.severity)}" data-vuln="${item.hasVuln ? '1' : '0'}" data-search="${escapeHtml(item.searchText.toLowerCase())}" ${openByDefault ? 'open' : ''}>
        <summary class="item-summary">
          <div class="item-title-wrap">
            <span class="sev-pill sev-${escapeHtml(item.severity)}">${escapeHtml(item.severityLabel)}</span>
            <span class="item-title">${escapeHtml(item.title)}</span>
            ${item.subtitle ? `<span class="item-subtitle">${escapeHtml(item.subtitle)}</span>` : ''}
          </div>
          <div class="item-badges">${badgesHtml}</div>
        </summary>
        <div class="item-body">${item.bodyHtml}</div>
      </details>`;
          })
          .join('');

  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${escapeHtml(title)}</title>
  <style>
    * { box-sizing: border-box; }
    body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Microsoft YaHei", sans-serif; background: #f8fafc; color: #0f172a; line-height: 1.5; }
    .container { max-width: 1120px; margin: 0 auto; padding: 24px 16px 48px; }
    .header { background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 20px 24px; margin-bottom: 16px; }
    .header h1 { margin: 0 0 6px; font-size: 20px; font-weight: 700; }
    .meta { font-size: 12px; color: #64748b; }
    .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; margin-bottom: 16px; }
    .stat-card { background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px 16px; }
    .stat-label { font-size: 12px; color: #64748b; margin-bottom: 4px; }
    .stat-value { font-size: 22px; font-weight: 700; color: #0f172a; }
    .toolbar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 12px; margin-bottom: 16px; position: sticky; top: 8px; z-index: 10; }
    .search-input { flex: 1; min-width: 220px; padding: 7px 12px; border: 1px solid #cbd5e1; border-radius: 6px; font-size: 13px; }
    .btn { padding: 6px 11px; border: 1px solid #cbd5e1; background: #fff; border-radius: 6px; font-size: 12px; cursor: pointer; color: #334155; }
    .btn:hover { background: #f1f5f9; }
    .btn.active { background: #2563eb; border-color: #2563eb; color: #fff; }
    .report-item { background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; margin-bottom: 10px; overflow: hidden; }
    .item-summary { display: flex; justify-content: space-between; align-items: center; gap: 12px; padding: 12px 16px; cursor: pointer; list-style: none; }
    .item-summary::-webkit-details-marker { display: none; }
    .item-title-wrap { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; min-width: 0; }
    .item-title { font-weight: 600; font-size: 14px; word-break: break-all; }
    .item-subtitle { font-size: 12px; color: #64748b; word-break: break-all; }
    .item-badges { display: flex; flex-wrap: wrap; gap: 6px; flex-shrink: 0; }
    .badge { font-size: 11px; padding: 2px 8px; border-radius: 999px; background: #f1f5f9; color: #334155; }
    .sev-pill { font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: 6px; text-transform: uppercase; }
    .sev-critical { background: #fee2e2; color: #991b1b; }
    .sev-high { background: #ffedd5; color: #9a3412; }
    .sev-medium { background: #fef9c3; color: #854d0e; }
    .sev-low { background: #dbeafe; color: #1e40af; }
    .sev-info { background: #f1f5f9; color: #475569; }
    .item-body { border-top: 1px solid #e2e8f0; padding: 14px 16px; background: #fcfcfd; font-size: 13px; }
    .vuln-box { border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; background: #fff; margin-bottom: 10px; }
    .vuln-box:last-child { margin-bottom: 0; }
    .vuln-head { display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 6px; font-weight: 600; }
    .kv { margin: 6px 0; }
    .kv-label { font-weight: 600; color: #475569; font-size: 12px; }
    pre { margin: 6px 0 0; padding: 10px; background: #0f172a; color: #e2e8f0; border-radius: 6px; overflow-x: auto; font-size: 12px; white-space: pre-wrap; word-break: break-word; }
    .empty { text-align: center; padding: 40px; color: #64748b; background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <h1>${escapeHtml(title)}</h1>
      <div class="meta">Generated at: ${escapeHtml(generatedAt)} | Visible items: <span id="visibleCount">${items.length}</span> / ${items.length}</div>
    </div>
    <div class="stats">${statsHtml}</div>
    <div class="toolbar">
      <input id="searchBox" class="search-input" type="text" placeholder="搜索 URL / CVE / 组件 / 漏洞名称..." />
      <button class="btn active" data-filter="all">全部 (${items.length})</button>
      <button class="btn" data-filter="vuln">仅漏洞 (${items.filter((i) => i.hasVuln).length})</button>
      <button class="btn" data-filter="critical">Critical</button>
      <button class="btn" data-filter="high">High</button>
      <button class="btn" data-filter="medium">Medium</button>
      <button class="btn" data-filter="low">Low</button>
      <button class="btn" id="toggleAllBtn">全部展开</button>
    </div>
    <div id="itemsList">${itemsHtml}</div>
  </div>
  <script>
    (function() {
      var filter = 'all';
      var expanded = ${openByDefault ? 'true' : 'false'};
      var items = Array.prototype.slice.call(document.querySelectorAll('.report-item'));
      var searchBox = document.getElementById('searchBox');
      var visibleCountEl = document.getElementById('visibleCount');
      var toggleBtn = document.getElementById('toggleAllBtn');
      toggleBtn.textContent = expanded ? '全部折叠' : '全部展开';
      function applyFilters() {
        var q = (searchBox.value || '').trim().toLowerCase();
        var visible = 0;
        items.forEach(function(el) {
          var sev = el.getAttribute('data-severity') || 'info';
          var vuln = el.getAttribute('data-vuln') === '1';
          var text = el.getAttribute('data-search') || '';
          var matchFilter = filter === 'all' || (filter === 'vuln' ? vuln : sev === filter);
          var matchSearch = !q || text.indexOf(q) !== -1;
          var show = matchFilter && matchSearch;
          el.style.display = show ? '' : 'none';
          if (show) visible++;
        });
        visibleCountEl.textContent = String(visible);
      }
      document.querySelectorAll('.btn[data-filter]').forEach(function(btn) {
        btn.addEventListener('click', function() {
          document.querySelectorAll('.btn[data-filter]').forEach(function(b) { b.classList.remove('active'); });
          btn.classList.add('active');
          filter = btn.getAttribute('data-filter') || 'all';
          applyFilters();
        });
      });
      searchBox.addEventListener('input', applyFilters);
      toggleBtn.addEventListener('click', function() {
        expanded = !expanded;
        items.forEach(function(el) {
          if (el.style.display !== 'none') el.open = expanded;
        });
        toggleBtn.textContent = expanded ? '全部折叠' : '全部展开';
      });
    })();
  </script>
</body>
</html>`;
}

export function exportInfraReport(
  result: InfraScanResult,
  format: ReportExportFormat,
  title: string,
  filenameBase = 'aig-infra-scan'
): void {
  const base = sanitizeFilename(filenameBase);
  if (format === 'json') {
    triggerDownload(
      new Blob([JSON.stringify(result, null, 2)], { type: 'application/json;charset=utf-8' }),
      `${base}.json`
    );
    return;
  }

  const targets = result.results || [];
  if (format === 'csv') {
    const headers = [
      'Target URL',
      'Status Code',
      'Title',
      'Fingerprint',
      'CVE',
      'Severity',
      'Summary',
      'Security Advise',
      'References',
      'Reason',
    ];
    const rows: unknown[][] = [];
    targets.forEach((target) => {
      if (!target.vulnerabilities || target.vulnerabilities.length === 0) {
        rows.push([
          target.target_url || '',
          target.status_code ?? '',
          target.title || '',
          target.fingerprint || '',
          '',
          'None',
          'No vulnerabilities detected',
          '',
          '',
          target.reason || '',
        ]);
      } else {
        target.vulnerabilities.forEach((vuln) => {
          rows.push([
            target.target_url || '',
            target.status_code ?? '',
            target.title || '',
            target.fingerprint || '',
            vuln.cve || '',
            vuln.severity || '',
            vuln.summary || '',
            vuln.security_advise || '',
            (vuln.references || []).join(' | '),
            target.reason || '',
          ]);
        });
      }
    });
    triggerDownload(
      new Blob([toCsvContent(headers, rows)], { type: 'text/csv;charset=utf-8' }),
      `${base}.csv`
    );
    return;
  }

  const vulnTargetsCount = targets.filter((t) => (t.vulnerabilities?.length || 0) > 0).length;
  const severityRank: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  const items: HtmlReportItem[] = targets.map((target) => {
    const vulns = target.vulnerabilities || [];
    let topSev = 'info';
    let topLabel = 'Clean';
    vulns.forEach((v) => {
      const s = normalizeSeverity(v.severity);
      if ((severityRank[s] || 0) > (severityRank[topSev] || 0)) {
        topSev = s;
        topLabel = v.severity || s;
      }
    });
    const bodyParts: string[] = [];
    if (target.fingerprint) {
      bodyParts.push(`<div class="kv"><span class="kv-label">Fingerprint:</span> ${escapeHtml(target.fingerprint)}</div>`);
    }
    if (target.reason) {
      bodyParts.push(`<div class="kv"><span class="kv-label">Evaluation:</span> ${escapeHtml(target.reason)}</div>`);
    }
    if (vulns.length === 0) {
      bodyParts.push(`<div class="kv">未发现漏洞 / No vulnerabilities detected.</div>`);
    } else {
      vulns.forEach((v) => {
        const refs = (v.references || [])
          .map((r) => `<div><a href="${escapeHtml(r)}" target="_blank" rel="noopener noreferrer">${escapeHtml(r)}</a></div>`)
          .join('');
        bodyParts.push(`
          <div class="vuln-box">
            <div class="vuln-head">
              <span>${escapeHtml(v.summary || v.cve || 'Vulnerability')} ${v.cve ? `(${escapeHtml(v.cve)})` : ''}</span>
              <span class="sev-pill sev-${escapeHtml(normalizeSeverity(v.severity))}">${escapeHtml(v.severity || 'unknown')}</span>
            </div>
            ${v.security_advise ? `<div class="kv"><span class="kv-label">修复建议:</span> ${escapeHtml(v.security_advise)}</div>` : ''}
            ${v.details ? `<div class="kv"><span class="kv-label">详情:</span><pre>${escapeHtml(v.details)}</pre></div>` : ''}
            ${refs ? `<div class="kv"><span class="kv-label">参考链接:</span>${refs}</div>` : ''}
          </div>`);
      });
    }
    return {
      title: target.target_url || target.title || 'Unknown Target',
      subtitle: target.title && target.title !== target.target_url ? target.title : '',
      severity: topSev,
      severityLabel: topLabel,
      hasVuln: vulns.length > 0,
      badges: [
        target.status_code ? `HTTP ${target.status_code}` : '',
        target.fingerprint || '',
        vulns.length > 0 ? `${vulns.length} Vulns` : '',
      ],
      bodyHtml: bodyParts.join(''),
      searchText: [
        target.target_url,
        target.title,
        target.fingerprint,
        ...vulns.flatMap((v) => [v.cve, v.severity, v.summary]),
      ]
        .filter(Boolean)
        .join(' '),
    };
  });

  const html = buildInteractiveHtmlDocument({
    title,
    stats: [
      { label: '安全评分 / Score', value: result.score ?? '-' },
      { label: '扫描目标 / Targets', value: targets.length },
      { label: '存在漏洞目标 / Vulnerable Targets', value: vulnTargetsCount },
      { label: '漏洞总数 / Total Vulnerabilities', value: result.total ?? 0 },
    ],
    items,
    emptyMessage: '暂无扫描目标结果',
  });
  triggerDownload(new Blob([html], { type: 'text/html;charset=utf-8' }), `${base}.html`);
}

export function exportMcpReport(
  result: MCPScanResult,
  format: ReportExportFormat,
  title: string,
  filenameBase = 'aig-mcp-scan'
): void {
  const base = sanitizeFilename(filenameBase);
  if (format === 'json') {
    triggerDownload(
      new Blob([JSON.stringify(result, null, 2)], { type: 'application/json;charset=utf-8' }),
      `${base}.json`
    );
    return;
  }

  const findings = result.results || [];
  if (format === 'csv') {
    const headers = ['Target', 'Model', 'Plugin ID', 'Title', 'Level', 'Description', 'Suggestion'];
    const rows = findings.map((item) => [
      result.target || '',
      result.llm || '',
      item.pluginId || '',
      item.title || '',
      item.level || '',
      item.description || '',
      item.suggestion || '',
    ]);
    triggerDownload(
      new Blob([toCsvContent(headers, rows)], { type: 'text/csv;charset=utf-8' }),
      `${base}.csv`
    );
    return;
  }

  const items: HtmlReportItem[] = findings.map((item) => {
    const sev = normalizeSeverity(item.level);
    return {
      title: item.title || 'Finding',
      subtitle: item.pluginId || '',
      severity: sev,
      severityLabel: item.level || sev,
      hasVuln: true,
      badges: [item.pluginId || ''],
      bodyHtml: `
        ${item.description ? `<div class="kv"><span class="kv-label">描述:</span><pre>${escapeHtml(item.description)}</pre></div>` : ''}
        ${item.suggestion ? `<div class="kv"><span class="kv-label">修复建议:</span> ${escapeHtml(item.suggestion)}</div>` : ''}
      `,
      searchText: [item.pluginId, item.title, item.level, item.description].filter(Boolean).join(' '),
    };
  });

  const html = buildInteractiveHtmlDocument({
    title,
    stats: [
      { label: '安全评分 / Score', value: result.score ?? '-' },
      { label: '发现风险 / Findings', value: findings.length },
      { label: '扫描目标 / Target', value: result.target || '-' },
      { label: '模型 / Model', value: result.llm || '-' },
    ],
    items,
    emptyMessage: '未检测到安全风险',
  });
  triggerDownload(new Blob([html], { type: 'text/html;charset=utf-8' }), `${base}.html`);
}

export function exportAgentReport(
  result: AgentScanResult,
  format: ReportExportFormat,
  title: string,
  filenameBase = 'aig-agent-scan'
): void {
  const base = sanitizeFilename(filenameBase);
  if (format === 'json') {
    triggerDownload(
      new Blob([JSON.stringify(result, null, 2)], { type: 'application/json;charset=utf-8' }),
      `${base}.json`
    );
    return;
  }

  const findings = result.results || [];
  if (format === 'csv') {
    const headers = [
      'Agent Name',
      'Agent Type',
      'Model',
      'ID',
      'Title',
      'Level',
      'Type',
      'OWASP',
      'Description',
      'Suggestion',
    ];
    const rows = findings.map((item) => [
      result.agent_name || '',
      result.agent_type || '',
      result.model_name || '',
      item.id || '',
      item.title || '',
      item.level || '',
      item.type || '',
      (item.owasp || []).join(' | '),
      item.description || '',
      item.suggestion || '',
    ]);
    triggerDownload(
      new Blob([toCsvContent(headers, rows)], { type: 'text/csv;charset=utf-8' }),
      `${base}.csv`
    );
    return;
  }

  const items: HtmlReportItem[] = findings.map((item) => {
    const sev = normalizeSeverity(item.level);
    return {
      title: item.title || item.id || 'Vulnerability',
      subtitle: item.type || '',
      severity: sev,
      severityLabel: item.level || sev,
      hasVuln: true,
      badges: item.owasp || [],
      bodyHtml: `
        ${item.description ? `<div class="kv"><span class="kv-label">描述:</span> ${escapeHtml(item.description)}</div>` : ''}
        ${item.suggestion ? `<div class="kv"><span class="kv-label">修复建议:</span> ${escapeHtml(item.suggestion)}</div>` : ''}
      `,
      searchText: [item.id, item.title, item.level, item.type, ...(item.owasp || [])].filter(Boolean).join(' '),
    };
  });

  const html = buildInteractiveHtmlDocument({
    title,
    stats: [
      { label: '安全评分 / Score', value: result.score ?? '-' },
      { label: '风险等级 / Risk', value: result.risk_type || '-' },
      { label: '漏洞数 / Vulnerable', value: `${result.vulnerable_tests ?? findings.length} / ${result.total_tests ?? '-'}` },
      { label: 'Agent / Model', value: `${result.agent_name || '-'} (${result.model_name || '-'})` },
    ],
    items,
    emptyMessage: '未检测到安全漏洞',
  });
  triggerDownload(new Blob([html], { type: 'text/html;charset=utf-8' }), `${base}.html`);
}
