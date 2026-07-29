const state = {
  result: null,
  view: 'overview',
  selectedId: null,
  filters: { query: '', severity: 'all', language: 'all', type: 'all', delta: 'all' },
  scanning: false,
  activeJobId: null,
  cancelRequested: false,
  cvePoll: null,
  jobs: [],
  historyPoll: null,
  baselineKeys: null,
  pentestReviews: {},
  health: null,
  modelConfig: null,
};

const $ = (selector) => document.querySelector(selector);
const $$ = (selector) => [...document.querySelectorAll(selector)];
const severityNames = { critical: '严重', high: '高危', medium: '中危', low: '低危' };
const pageNames = { overview: '风险概览', findings: '漏洞发现', files: '文件热点', rules: '规则引擎', history: '扫描记录' };
const activeJobStorageKey = 'sentinel.activeScanJob';

function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#039;');
}

function formatNumber(value) {
  return new Intl.NumberFormat('zh-CN').format(value || 0);
}

function toast(message, duration = 2600) {
  const element = $('#toast');
  element.textContent = message;
  element.classList.add('show');
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => element.classList.remove('show'), duration);
}

async function checkHealth() {
  const status = $('#apiStatus');
  try {
    const response = await fetch('/api/health');
    if (!response.ok) throw new Error();
    const data = await response.json();
    state.health = data;
    if (data.modelConfig) state.modelConfig = data.modelConfig;
    const db = data.vulnerabilityDb || {};
    const cve = data.cveCatalog || {};
    status.innerHTML = `<i></i>引擎在线 · v${escapeHtml(data.version)}`;
    const sideVersion = $('#sideEngineVersion');
    if (sideVersion) sideVersion.textContent = `在线 · v${data.version} · CVE ${formatNumber(cve.cves || 0)}`;
    status.classList.remove('offline');
    if (state.view === 'rules' && !state.result) renderRulesV2();
  } catch (_) {
    status.innerHTML = '<i></i>引擎离线';
    status.classList.add('offline');
  }
}

async function loadModelConfig({ quiet = true } = {}) {
  try {
    const response = await fetch('/api/model-config', { cache: 'no-store' });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.error || '模型配置读取失败');
    state.modelConfig = data.config || {};
    if (state.view === 'rules') renderRulesV2();
  } catch (error) {
    if (!quiet) toast(error.message || '模型配置读取失败');
  }
}

function setScreen(name) {
  $('#emptyState').classList.toggle('hidden', name !== 'empty');
  $('#scanState').classList.toggle('hidden', name !== 'scan');
  $('#resultsState').classList.toggle('hidden', name !== 'results');
}

function resetScan() {
  if (state.scanning) {
    cancelActiveScan();
  }
  state.result = null;
  state.selectedId = null;
  state.filters = { query: '', severity: 'all', language: 'all', type: 'all', delta: 'all' };
  state.baselineKeys = null;
  state.pentestReviews = {};
  $('#exportMenuWrap').classList.add('hidden');
  $('#navFindingCount').classList.add('hidden');
  $('#selectionSummary').classList.add('hidden');
  switchView('overview');
  setScreen('empty');
  window.scrollTo({ top: 0, behavior: 'smooth' });
}

function setScanProgress(progress, stage, step) {
  const boundedProgress = Math.max(0, Math.min(100, Number(progress) || 0));
  $('#scanProgress').style.width = `${boundedProgress}%`;
  $('#scanStage').textContent = stage;
  const activeStep = Number.isInteger(step) ? step : (boundedProgress < 42 ? 0 : boundedProgress < 76 ? 1 : boundedProgress < 94 ? 2 : 3);
  $$('.scan-steps span').forEach((item, index) => item.classList.toggle('active', index <= activeStep));
}

function sleep(milliseconds) {
  return new Promise(resolve => setTimeout(resolve, milliseconds));
}

function rememberActiveJob(jobId) {
  try {
    if (jobId) localStorage.setItem(activeJobStorageKey, jobId);
    else localStorage.removeItem(activeJobStorageKey);
  } catch (_) {}
}

function recalledActiveJob() {
  try { return localStorage.getItem(activeJobStorageKey); } catch (_) { return null; }
}

async function waitForScanJob(jobId) {
  while (true) {
    let response;
    try {
      response = await fetch(`/api/jobs/${encodeURIComponent(jobId)}`, { cache: 'no-store' });
    } catch (_) {
      setScanProgress($('#scanProgress').style.width.replace('%', ''), '连接中断，正在重新连接扫描服务');
      await sleep(1200);
      continue;
    }
    const job = await response.json().catch(() => ({}));
    if (response.status >= 500) {
      setScanProgress(job.progress, '扫描服务暂时不可用，正在重试');
      await sleep(1200);
      continue;
    }
    if (!response.ok) throw new Error(job.error || '无法获取扫描任务状态');

    setScanProgress(job.progress, job.stage || '正在扫描');
    if (job.status === 'completed') {
      let resultResponse;
      try {
        resultResponse = await fetch(`/api/jobs/${encodeURIComponent(jobId)}/result`, { cache: 'no-store' });
      } catch (_) {
        await sleep(1000);
        continue;
      }
      const result = await resultResponse.json().catch(() => ({}));
      if (resultResponse.status >= 500) {
        await sleep(1000);
        continue;
      }
      if (!resultResponse.ok) throw new Error(result.error || '扫描结果不可用');
      return result;
    }
    if (job.status === 'cancelled') throw new Error('扫描已取消');
    if (job.status === 'failed') throw new Error(job.error || '扫描失败');
    await sleep(job.status === 'queued' ? 700 : 350);
  }
}

async function runScan(requestFactory) {
  if (state.scanning) return;
  state.scanning = true;
  state.cancelRequested = false;
  state.activeJobId = null;
  setScreen('scan');
  setScanProgress(8, '建立文件索引...', 0);

  try {
    const response = await requestFactory();
    const job = await response.json();
    if (!response.ok) throw new Error(job.error || '扫描请求失败');
    if (!job.jobId) throw new Error('服务未返回扫描任务编号');
    state.activeJobId = job.jobId;
    rememberActiveJob(job.jobId);
    const data = await waitForScanJob(job.jobId);
    setScanProgress(100, '审计完成', 3);
    await new Promise(resolve => setTimeout(resolve, 280));
    showResults(data);
  } catch (error) {
    setScreen('empty');
    toast(error.message || '扫描失败，请检查文件后重试', 8000);
  } finally {
    rememberActiveJob(null);
    state.scanning = false;
    state.activeJobId = null;
    state.cancelRequested = false;
  }
}

async function resumeActiveScan() {
  const jobId = recalledActiveJob();
  if (!jobId || state.scanning) return;
  state.scanning = true;
  state.activeJobId = jobId;
  state.cancelRequested = false;
  setScreen('scan');
  setScanProgress(2, '正在恢复扫描任务...', 0);
  try {
    const data = await waitForScanJob(jobId);
    setScanProgress(100, '审计完成', 3);
    showResults(data);
  } catch (error) {
    setScreen('empty');
    toast(error.message || '无法恢复扫描任务', 8000);
  } finally {
    rememberActiveJob(null);
    state.scanning = false;
    state.activeJobId = null;
    state.cancelRequested = false;
  }
}

async function cancelActiveScan() {
  if (!state.activeJobId || state.cancelRequested) return;
  state.cancelRequested = true;
  $('#cancelScanButton').disabled = true;
  setScanProgress($('#scanProgress').style.width.replace('%', ''), '正在请求取消扫描');
  try {
    const response = await fetch(`/api/jobs/${encodeURIComponent(state.activeJobId)}/cancel`, { method: 'POST' });
    const job = await response.json();
    if (!response.ok) throw new Error(job.error || '无法取消扫描');
    setScanProgress(job.progress, job.stage || '正在取消扫描');
  } catch (error) {
    state.cancelRequested = false;
    toast(error.message || '取消扫描失败');
  } finally {
    $('#cancelScanButton').disabled = false;
  }
}

function scanFiles(fileList) {
  const files = [...fileList];
  if (!files.length) return;
  const total = files.reduce((sum, file) => sum + file.size, 0);
  const summary = $('#selectionSummary');
  const sizeText = total >= 1024 ** 3 ? `${(total / 1024 ** 3).toFixed(2)} GB` : `${(total / 1024 ** 2).toFixed(2)} MB`;
  summary.textContent = `已选择 ${files.length} 个文件，共 ${sizeText}，正在流式提交并自动扫描`;
  summary.classList.remove('hidden');
  runScan(() => {
    const form = new FormData();
    files.forEach(file => form.append('files', file, file.webkitRelativePath || file.name));
    return fetch('/api/jobs/scan', { method: 'POST', body: form });
  });
}

function scanRemoteUrl() {
  const url = $('#sourceUrl').value.trim();
  const branch = $('#sourceBranch').value.trim();
  if (!url) return toast('请输入源码仓库或源码压缩包网址');
  const summary = $('#selectionSummary');
  summary.textContent = `正在下载并分析：${url}`;
  summary.classList.remove('hidden');
  runScan(() => fetch('/api/jobs/scan-url', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url, branch: branch || null, online: true }),
  }));
}

function scanWebsite() {
  const url = $('#sourceUrl').value.trim();
  const maxPages = Math.max(1, Math.min(100, Number($('#webMaxPages').value) || 30));
  const includeThirdParty = $('#includeThirdParty').checked;
  if (!url) return toast('请输入需要深度采集的网站网址');
  const summary = $('#selectionSummary');
  summary.textContent = `正在启动浏览器采集页面、弹窗、脚本、Source Map 与接口响应：${url}`;
  summary.classList.remove('hidden');
  runScan(() => fetch('/api/jobs/scan-web', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url, maxPages, includeThirdParty, online: true }),
  }));
}

function openFilePicker(directory) {
  const input = document.createElement('input');
  input.type = 'file';
  input.multiple = true;
  input.hidden = true;
  if (directory) {
    input.setAttribute('webkitdirectory', '');
  } else {
    input.accept = '.zip,.tar,.tgz,.gz,.bz2,.xz,.7z,.py,.js,.jsx,.ts,.tsx,.php,.java,.go,.rb,.cs,.c,.cc,.cpp,.h,.hpp,.vue,.sql,.sh,.yaml,.yml,.json,.xml,.env,.ini,.conf,.lock,.mod';
  }
  input.addEventListener('change', () => {
    scanFiles(input.files);
    input.remove();
  }, { once: true });
  document.body.appendChild(input);
  input.click();
}

function findingCompareKey(item) {
  return item?.comparisonKey || item?.trackingKey || item?.id || '';
}

function buildCompareKeySet(items) {
  return new Set((items || []).map(findingCompareKey).filter(Boolean));
}

function applyBaselineComparison(comparison) {
  if (!state.result || !comparison) return;
  state.result.baselineComparison = comparison;
  state.baselineKeys = {
    new: buildCompareKeySet(comparison.newFindings),
    unchanged: buildCompareKeySet(comparison.unchangedFindings),
    severityChanged: buildCompareKeySet((comparison.severityChanged || []).map(item => item.finding)),
  };
}

function baselineStateForFinding(item) {
  if (!state.baselineKeys || !item) return null;
  const key = findingCompareKey(item);
  if (state.baselineKeys.new.has(key)) return 'new';
  if (state.baselineKeys.severityChanged.has(key)) return 'changed';
  if (state.baselineKeys.unchanged.has(key)) return 'unchanged';
  return null;
}

const pentestTerms = [
  ['no_webshell_malware', '禁止上传 webshell、木马、病毒等恶意程序'],
  ['no_system_data_access', '禁止利用任何漏洞获取系统数据'],
  ['no_business_impact', '禁止任何测试行为影响系统业务正常运行'],
  ['no_private_retention', '禁止私自保留漏洞信息及厂商数据信息'],
];

const pentestVerdictNames = {
  known_vulnerability_confirmed: '公开漏洞命中',
  likely_true_positive: '大概率正确',
  plausible_needs_runtime_context: '需要运行时上下文',
  inconclusive: '证据不足',
  likely_false_positive: '疑似误报',
};

function showResults(data) {
  state.result = data;
  state.baselineKeys = null;
  state.pentestReviews = {};
  (data.findings || []).forEach(item => {
    if (item.pentestReview) state.pentestReviews[item.id] = item.pentestReview;
  });
  if (data.baselineComparison) applyBaselineComparison(data.baselineComparison);
  state.selectedId = data.findings[0]?.id || null;
  $('#exportMenuWrap').classList.remove('hidden');
  const navCount = $('#navFindingCount');
  navCount.textContent = data.summary.findings;
  navCount.classList.remove('hidden');
  renderAll();
  switchView('overview');
  setScreen('results');
  window.scrollTo({ top: 0, behavior: 'smooth' });
  if (data.warnings?.length) toast(data.warnings[0]);
  loadJobHistory({ quiet: true });
}

const jobStatusNames = {
  queued: '排队中', running: '扫描中', cancelling: '取消中',
  completed: '已完成', failed: '失败', cancelled: '已取消',
};
const jobTypeNames = { upload: '本地源码', remote: '远程源码', website: '网站采集', demo: '示例扫描' };

function renderJobHistory() {
  const root = $('#historyView');
  const jobs = state.jobs;
  root.innerHTML = `<div class="result-head history-head">
      <div><p>持久化扫描任务与结果</p><h1>扫描记录</h1></div>
      <button id="refreshJobsButton" class="button secondary" type="button">刷新记录</button>
    </div>
    <section class="job-history">
      <div class="job-table-head"><span>扫描对象</span><span>状态</span><span>风险摘要</span><span>创建时间</span><span>操作</span></div>
      <div id="jobRows">${jobs.length ? jobs.map(job => {
        const summary = job.summary || {};
        const active = ['queued', 'running', 'cancelling'].includes(job.status);
        const summaryText = job.status === 'completed'
          ? `${formatNumber(summary.findings)} 个漏洞 · 严重 ${summary.critical || 0} · 高危 ${summary.high || 0}`
          : (job.error || job.stage || '等待任务状态');
        return `<article class="job-row" data-job-id="${escapeHtml(job.jobId)}">
          <div class="job-primary"><strong title="${escapeHtml(job.label)}">${escapeHtml(job.label)}</strong><span>${escapeHtml(jobTypeNames[job.type] || job.type || '代码扫描')} · ${escapeHtml(job.jobId)}</span></div>
          <div><span class="job-status ${escapeHtml(job.status)}"><i></i>${escapeHtml(jobStatusNames[job.status] || job.status)}</span>${active ? `<div class="job-progress"><i style="width:${Math.max(2, Math.min(100, Number(job.progress) || 0))}%"></i></div>` : ''}</div>
          <div class="job-summary">${escapeHtml(summaryText)}</div>
          <time>${escapeHtml(job.createdAt || '')}</time>
          <div class="job-actions">
            ${job.status === 'completed' ? '<button class="button secondary" data-job-action="view" type="button">查看</button>' + (state.result && state.result.jobId !== job.jobId ? '<button class="button secondary" data-job-action="compare" type="button">设为基线</button>' : '') : ''}
            ${active ? '<button class="button secondary" data-job-action="cancel" type="button">取消</button>' : '<button class="icon-button danger" data-job-action="delete" type="button" title="删除记录" aria-label="删除记录"><svg viewBox="0 0 24 24"><path d="M3 6h18M8 6V4h8v2M19 6l-1 15H6L5 6M10 11v6M14 11v6"/></svg></button>'}
          </div>
        </article>`;
      }).join('') : '<div class="no-results">暂无扫描记录，完成一次代码扫描后会保存在这里</div>'}</div>
    </section>`;
  $('#refreshJobsButton')?.addEventListener('click', () => loadJobHistory());
  $$('#jobRows [data-job-action]').forEach(button => button.addEventListener('click', () => {
    handleJobAction(button.closest('[data-job-id]').dataset.jobId, button.dataset.jobAction);
  }));

  const count = $('#navJobCount');
  count.textContent = jobs.length;
  count.classList.toggle('hidden', jobs.length === 0);
}

async function loadJobHistory({ quiet = false } = {}) {
  if (!quiet && state.view === 'history') {
    $('#historyView').innerHTML = '<div class="history-loading">正在读取扫描记录...</div>';
  }
  try {
    const response = await fetch('/api/jobs?limit=50', { cache: 'no-store' });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.error || '扫描记录读取失败');
    state.jobs = Array.isArray(data.items) ? data.items : [];
    if (state.view === 'history') renderJobHistory();
    else {
      const count = $('#navJobCount');
      count.textContent = state.jobs.length;
      count.classList.toggle('hidden', state.jobs.length === 0);
    }
    scheduleHistoryRefresh();
  } catch (error) {
    if (!quiet && state.view === 'history') {
      $('#historyView').innerHTML = `<div class="warning-banner">${escapeHtml(error.message)}</div>`;
    }
  }
}

function scheduleHistoryRefresh() {
  clearTimeout(state.historyPoll);
  state.historyPoll = null;
  if (state.view === 'history' && state.jobs.some(job => ['queued', 'running', 'cancelling'].includes(job.status))) {
    state.historyPoll = setTimeout(() => loadJobHistory({ quiet: true }), 1800);
  }
}

async function handleJobAction(jobId, action) {
  const job = state.jobs.find(item => item.jobId === jobId);
  if (!job) return;
  try {
    if (action === 'view') {
      const response = await fetch(`/api/jobs/${encodeURIComponent(jobId)}/result`, { cache: 'no-store' });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.error || '扫描结果不可用');
      showResults(data);
      return;
    }
    if (action === 'compare') {
      if (!state.result) return toast('请先打开当前扫描结果，再选择一个历史记录作为基线');
      const response = await fetch('/api/compare', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ current: state.result, baselineJobId: jobId }),
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.error || '基线对比失败');
      applyBaselineComparison(data);
      renderAll();
      switchView('overview');
      toast(`已与基线 ${job.jobId} 对比：新增 ${data.summary.new}，已修复 ${data.summary.resolved}`);
      return;
    }
    if (action === 'cancel') {
      const response = await fetch(`/api/jobs/${encodeURIComponent(jobId)}/cancel`, { method: 'POST' });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.error || '取消扫描失败');
      toast('已提交取消请求');
    } else if (action === 'delete') {
      if (!window.confirm(`删除扫描记录“${job.label}”？此操作也会删除保存的扫描结果。`)) return;
      const response = await fetch(`/api/jobs/${encodeURIComponent(jobId)}`, { method: 'DELETE' });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.error || '删除扫描记录失败');
      toast('扫描记录已删除');
    }
    await loadJobHistory({ quiet: true });
  } catch (error) {
    toast(error.message || '任务操作失败', 6000);
  }
}

function headerHtml(title, subtitle = '静态代码安全扫描结果') {
  const data = state.result;
  return `
    ${data.warnings?.length ? `<div class="warning-banner">${data.warnings.map(escapeHtml).join('；')}</div>` : ''}
    <div class="result-head">
      <div><p>${escapeHtml(subtitle)}</p><h1>${escapeHtml(title)}</h1></div>
      <div class="scan-meta">
        <span>扫描编号 <b>${escapeHtml(data.scanId)}</b></span>
        <span>耗时 <b>${data.durationMs} ms</b></span>
        <span>${escapeHtml(data.createdAt)}</span>
      </div>
    </div>`;
}

function standaloneHeaderHtml(title, subtitle = '平台配置与接入能力') {
  return `<div class="result-head">
    <div><p>${escapeHtml(subtitle)}</p><h1>${escapeHtml(title)}</h1></div>
    <div class="scan-meta"><span>引擎 <b>${escapeHtml(state.health?.version || '2.2.1')}</b></span></div>
  </div>`;
}

function scoreLabel(score) {
  if (score >= 90) return '风险可控';
  if (score >= 70) return '需要关注';
  if (score >= 45) return '风险较高';
  return '立即修复';
}

function metricHtml(severity, count) {
  return `<div class="metric">
    <div class="metric-top"><span>${severityNames[severity]}漏洞</span><i class="severity-dot ${severity}"></i></div>
    <strong>${count}</strong><small>${count ? '需要进入队列处理' : '未发现此级别问题'}</small>
  </div>`;
}

function baselineSummaryHtml() {
  const comparison = state.result?.baselineComparison;
  if (!comparison?.summary) return '';
  const summary = comparison.summary;
  const scoreDelta = summary.scoreDelta === null || summary.scoreDelta === undefined
    ? 'N/A'
    : `${summary.scoreDelta > 0 ? '+' : ''}${summary.scoreDelta}`;
  const newCritical = summary.newBySeverity?.critical || 0;
  const newHigh = summary.newBySeverity?.high || 0;
  return `<section class="baseline-panel ${escapeHtml(summary.status || 'changed')}">
    <div>
      <p>基线对比</p>
      <h2>${escapeHtml(comparison.baselineScanId)} → ${escapeHtml(comparison.currentScanId)}</h2>
      <span>状态：${escapeHtml(summary.status)} · 风险权重变化 ${escapeHtml(summary.riskWeightDelta)} · 评分变化 ${escapeHtml(scoreDelta)}</span>
    </div>
    <div class="baseline-metrics">
      <b><strong>${formatNumber(summary.new)}</strong><span>新增</span></b>
      <b><strong>${formatNumber(summary.resolved)}</strong><span>已修复</span></b>
      <b><strong>${formatNumber(summary.unchanged)}</strong><span>未变化</span></b>
      <b><strong>${formatNumber(summary.severityChanged)}</strong><span>级别变化</span></b>
    </div>
    ${(newCritical || newHigh) ? `<div class="baseline-alert">新增严重 ${newCritical} / 高危 ${newHigh}，建议优先复核后再发布。</div>` : ''}
  </section>`;
}

function renderOverview() {
  const data = state.result;
  const s = data.summary;
  const maxLines = Math.max(...data.languages.map(item => item.lines), 1);
  const recent = data.findings.slice(0, 6);
  $('#overviewView').innerHTML = `${headerHtml('审计结果总览')}${baselineSummaryHtml()}
    <section class="score-panel">
      <div class="score-block">
        <div class="score-ring" style="--score-angle:${data.score * 3.6}deg"><div><strong>${data.score}</strong><span>/ 100</span></div></div>
        <div class="score-copy"><span>安全评分</span><strong>${scoreLabel(data.score)}</strong></div>
      </div>
      <div class="metrics">
        ${metricHtml('critical', s.critical)}${metricHtml('high', s.high)}${metricHtml('medium', s.medium)}${metricHtml('low', s.low)}
      </div>
    </section>
    <div class="dashboard-grid">
      <section class="panel">
        <div class="panel-head"><h2>优先处理</h2><span>${s.findings ? '按风险等级排序' : '未发现规则命中'}</span></div>
        ${recent.length ? recent.map(item => `<div class="issue-row" data-finding-id="${item.id}">
          <span class="severity-badge ${item.severity}">${severityNames[item.severity]}</span>
          <div class="issue-main"><strong>${escapeHtml(item.title)}</strong><span>${escapeHtml(item.file)}:${item.line}</span></div>
          <span class="issue-cwe">${escapeHtml(item.cwe)}</span>
        </div>`).join('') : '<div class="no-results">当前规则集未发现明显漏洞</div>'}
      </section>
      <section class="panel">
        <div class="panel-head"><h2>代码构成</h2><span>按有效代码行</span></div>
        <div class="language-chart">${data.languages.map(item => `<div class="lang-row">
          <div class="lang-label"><b>${escapeHtml(item.name)}</b><span>${formatNumber(item.lines)} 行</span></div>
          <div class="bar"><i style="width:${Math.max(4, item.lines / maxLines * 100)}%"></i></div>
        </div>`).join('')}</div>
      </section>
    </div>
    <div class="summary-strip">
      <div class="summary-item"><span>扫描文件</span><strong>${formatNumber(s.files)}</strong></div>
      <div class="summary-item"><span>代码总行数</span><strong>${formatNumber(s.lines)}</strong></div>
      <div class="summary-item"><span>潜在代码漏洞</span><strong>${formatNumber(s.potentialFindings)}</strong></div>
      <div class="summary-item"><span>已知 CVE</span><strong>${formatNumber(s.knownCveFindings)}</strong></div>
      <div class="summary-item"><span>CISA KEV</span><strong>${formatNumber(s.kevFindings)}</strong></div>
      <div class="summary-item"><span>规则覆盖</span><strong>${data.engine.rules} 项</strong></div>
    </div>`;

  $$('#overviewView [data-finding-id]').forEach(row => row.addEventListener('click', () => {
    state.selectedId = row.dataset.findingId;
    switchView('findings');
  }));
}

function filteredFindings() {
  const { query, severity, language, type, delta } = state.filters;
  const needle = query.trim().toLowerCase();
  return state.result.findings.filter(item => {
    const matchesQuery = !needle || `${item.title} ${item.file} ${item.cwe} ${item.ruleId}`.toLowerCase().includes(needle);
    const matchesType = type === 'all' || (type === 'potential' && item.type === 'sast') ||
      (type === 'cve' && (item.cves?.length || item.type === 'dependency' || item.type === 'cve-cpe')) ||
      (type === 'kev' && item.knownExploited);
    const baselineState = baselineStateForFinding(item);
    const matchesDelta = delta === 'all' || (delta === 'new' && baselineState === 'new') ||
      (delta === 'changed' && baselineState === 'changed') ||
      (delta === 'unchanged' && baselineState === 'unchanged');
    return matchesQuery && matchesType && matchesDelta && (severity === 'all' || item.severity === severity) && (language === 'all' || item.language === language);
  });
}

function findingListHtml(items) {
  if (!items.length) return '<div class="no-results">没有符合当前筛选条件的漏洞</div>';
  return items.map(item => {
    const delta = baselineStateForFinding(item);
    const deltaBadge = delta ? `<span class="delta-badge ${delta}">${delta === 'new' ? '新增' : delta === 'changed' ? '级别变化' : '基线存在'}</span>` : '';
    return `<button class="finding-card ${item.id === state.selectedId ? 'active' : ''}" data-id="${item.id}">
    <div class="finding-card-top"><span class="severity-badge ${item.severity}">${severityNames[item.severity]}</span>${deltaBadge}<small>${item.type === 'sast' ? '潜在漏洞' : (item.knownExploited ? 'CVE / KEV' : '已知 CVE')} · ${escapeHtml(item.ruleId)}</small></div>
    <h3>${escapeHtml(item.title)}</h3><p>${escapeHtml(item.file)}:${item.line}</p>
  </button>`;
  }).join('');
}

function pentestReviewResultHtml(review) {
  if (!review) return '<div id="pentestReviewResult" class="pentest-review-result muted">确认条款后可对该漏洞点执行无害渗透复核与二次审计。</div>';
  const conclusion = review.conclusion || {};
  const staticReview = review.staticReview || {};
  const dynamicReview = review.dynamicReview || {};
  const verdict = conclusion.verdict || staticReview.verdict || 'inconclusive';
  const signals = (staticReview.signals || []).map(item => `<li class="${item.passed ? 'passed' : 'failed'}">${item.passed ? '✓' : '×'} ${escapeHtml(item.name)}</li>`).join('');
  const nextActions = (conclusion.nextActions || []).map(item => `<li>${escapeHtml(item)}</li>`).join('');
  return `<div id="pentestReviewResult" class="pentest-review-result">
    <div class="pentest-result-head"><span class="pentest-verdict ${escapeHtml(verdict)}">${escapeHtml(pentestVerdictNames[verdict] || verdict)}</span><b>置信度：${escapeHtml(conclusion.confidence || staticReview.confidence || 'medium')}</b><small>${escapeHtml(review.reviewId || '')}</small></div>
    <div class="pentest-result-grid">
      <div><span>二次审计评分</span><strong>${escapeHtml(staticReview.score ?? 'N/A')}</strong></div>
      <div><span>安全探测</span><strong>${escapeHtml(dynamicReview.mode || 'not_requested')}</strong></div>
      <div><span>HTTP 状态</span><strong>${escapeHtml(dynamicReview.status ?? 'N/A')}</strong></div>
      <div><span>保留正文</span><strong>${dynamicReview.bodyRetained ? '是' : '否'}</strong></div>
    </div>
    ${signals ? `<ul class="pentest-signals">${signals}</ul>` : ''}
    <p>${escapeHtml(conclusion.summary || staticReview.rationale || '')}</p>
    ${nextActions ? `<details class="pentest-next"><summary>安全后续复核建议</summary><ul>${nextActions}</ul></details>` : ''}
  </div>`;
}

function pentestSectionHtml(item) {
  const review = state.pentestReviews[item.id] || item.pentestReview;
  return `<section class="detail-section pentest-section">
    <h3>授权渗透复核</h3>
    <p>复核只执行无害验证和漏洞点二次审计；默认不发送利用载荷、不上传文件、不读取或保留响应正文。</p>
    <div class="pentest-terms">
      ${pentestTerms.map(([id, text]) => `<label><input type="checkbox" data-pentest-term="${id}">${escapeHtml(text)}</label>`).join('')}
    </div>
    <div class="pentest-controls">
      <input id="pentestTargetUrl" type="url" placeholder="可选：授权目标 URL，仅执行 HEAD 可达性探测">
      <button id="pentestReviewButton" class="button primary" type="button" data-finding-id="${escapeHtml(item.id)}">开始安全复核</button>
    </div>
    ${pentestReviewResultHtml(review)}
  </section>`;
}

function findingDetailHtml(item) {
  if (!item) return '<div class="detail-empty">从左侧选择一个漏洞查看完整证据</div>';
  const code = item.snippet.lines.map(line => `<div class="code-line ${line.number === item.snippet.highlight ? 'highlight' : ''}">
    <span>${line.number}</span><code>${escapeHtml(line.text)}</code></div>`).join('');
  const exploit = item.exploit || {};
  const kev = item.kev || null;
  const attackPath = (exploit.attackPath || []).map(escapeHtml).join(' <b>→</b> ');
  const exploitChain = (exploit.exploitChain || []).map(step => `<li>
    <div class="chain-index">${escapeHtml(step.step)}</div>
    <div><strong>${escapeHtml(step.title || '')}</strong><p>${escapeHtml(step.action || '')}</p><small>成功判据：${escapeHtml(step.expected || '')}</small></div>
  </li>`).join('');
  const successIndicators = (exploit.successIndicators || []).map(value => `<li>${escapeHtml(value)}</li>`).join('');
  const escalationConditions = (exploit.escalationConditions || []).map(value => `<li>${escapeHtml(value)}</li>`).join('');
  const missingEvidence = (exploit.missingEvidence || []).map(value => `<li>${escapeHtml(value)}</li>`).join('');
  const exploitabilityClass = (exploit.missingEvidence || []).length ? 'candidate' : 'likely';
  const references = (item.references || []).map(url => `<a href="${escapeHtml(url)}" target="_blank" rel="noreferrer">${escapeHtml(url)}</a>`).join('<br>');
  const delta = baselineStateForFinding(item);
  const deltaLabel = delta === 'new' ? '基线新增' : delta === 'changed' ? '严重级别变化' : delta === 'unchanged' ? '基线已存在' : '';
  return `<div class="detail-head">
      <div class="detail-head-top"><span class="severity-badge ${item.severity}">${severityNames[item.severity]}</span><div class="detail-tags"><span class="detail-tag">${escapeHtml(item.cwe)}</span><span class="detail-tag">置信度 ${escapeHtml(item.confidence)}</span>${deltaLabel ? `<span class="detail-tag delta-tag ${delta}">${escapeHtml(deltaLabel)}</span>` : ''}${item.cvss ? `<span class="detail-tag">CVSS ${escapeHtml(item.cvss)}</span>` : ''}${item.knownExploited ? '<span class="detail-tag kev-tag">CISA KEV 在野利用</span>' : ''}</div></div>
      <h2>${escapeHtml(item.title)}</h2><div class="detail-path">${escapeHtml(item.file)}:${item.line}</div>
    </div>
    <div class="detail-body">
      <section class="detail-section"><h3>风险说明</h3><p>${escapeHtml(item.description)}</p></section>
      <section class="detail-section"><h3>源代码证据</h3><div class="code-block">${code}</div></section>
      <section class="detail-section exploit-section"><h3>完整漏洞利用链</h3>
        <div class="exploit-summary">
          <div><span>漏洞类型</span><strong>${escapeHtml(exploit.vulnerabilityType || `${item.title} / ${item.cwe}`)}</strong></div>
          <div><span>可利用性状态</span><strong class="exploitability ${exploitabilityClass}">${escapeHtml(exploit.exploitability || '历史结果，需重新扫描确认')}</strong></div>
        </div>
        <div class="exploit-grid">
          <div class="wide"><span>危险利用点</span><p>${escapeHtml(exploit.exploitPoint || '需人工确认')}</p><code class="sink-code">${escapeHtml(exploit.sink || '')}</code></div>
          <div class="wide"><span>外部输入入口</span><p>${escapeHtml(exploit.entryPoint || '需沿调用链确认')}</p></div>
          <div class="wide"><span>数据流路径</span><p class="attack-path">${attackPath || '需进行数据流追踪'}</p></div>
          <div class="wide"><span>利用前置条件</span><p>${escapeHtml(exploit.preconditions || '')}</p></div>
          ${exploitChain ? `<div class="wide"><span>逐步复现方法</span><ol class="exploit-chain">${exploitChain}</ol></div>` : ''}
          <div class="wide"><span>无害验证载荷</span><pre>${escapeHtml(exploit.validationPayload || '')}</pre></div>
          ${successIndicators ? `<div class="wide"><span>确认成功判据</span><ul class="evidence-list success-list">${successIndicators}</ul></div>` : ''}
          ${missingEvidence ? `<div class="wide missing-evidence"><span>当前尚缺证据</span><ul class="evidence-list">${missingEvidence}</ul></div>` : ''}
          ${escalationConditions ? `<div class="wide"><span>扩大影响 / 完整接管条件</span><ul class="evidence-list">${escalationConditions}</ul></div>` : ''}
          <div class="wide"><span>潜在影响</span><p>${escapeHtml(exploit.impact || '')}</p></div>
          <div class="wide boundary-note"><span>结论边界</span><p>${escapeHtml(exploit.boundary || exploit.verification || '')}</p></div>
        </div>
      </section>
      ${pentestSectionHtml(item)}
      <section class="detail-section remediation"><h3>修复建议</h3><p>${escapeHtml(item.remediation)}</p></section>
      ${kev ? `<section class="detail-section kev-section"><h3>CISA 已知在野利用</h3><p><b>${escapeHtml(kev.vendor || '')} ${escapeHtml(kev.product || '')}</b><br>${escapeHtml(kev.requiredAction || '')}<br>整改期限：${escapeHtml(kev.dueDate || '未指定')} · 勒索利用：${escapeHtml(kev.ransomware || '未知')}</p></section>` : ''}
      ${references ? `<section class="detail-section reference-list"><h3>漏洞公告</h3><p>${references}</p></section>` : ''}
      <section class="detail-section"><h3>规则信息</h3><div class="detail-tags"><span class="detail-tag">${escapeHtml(item.ruleId)}</span><span class="detail-tag">${escapeHtml(item.language)}</span><span class="detail-tag">状态：待处理</span></div></section>
    </div>`;
}

function renderFindings(preserveControls = false) {
  const data = state.result;
  const items = filteredFindings();
  if (!state.selectedId || !items.some(item => item.id === state.selectedId)) state.selectedId = items[0]?.id || null;
  const languages = [...new Set(data.findings.map(item => item.language))].sort();
  const root = $('#findingsView');

  if (!preserveControls) {
    root.innerHTML = `${headerHtml('漏洞发现', `共发现 ${data.summary.findings} 个安全问题`)}
      <div class="toolbar">
        <div class="search-box"><svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><path d="m20 20-4-4"/></svg><input id="findingSearch" placeholder="搜索漏洞、文件、CWE 或规则编号" value="${escapeHtml(state.filters.query)}"></div>
        <select id="severityFilter" aria-label="风险等级">
          <option value="all">全部等级</option><option value="critical">严重</option><option value="high">高危</option><option value="medium">中危</option><option value="low">低危</option>
        </select>
        <select id="languageFilter" aria-label="代码语言"><option value="all">全部语言</option>${languages.map(lang => `<option value="${escapeHtml(lang)}">${escapeHtml(lang)}</option>`).join('')}</select>
        <select id="typeFilter" aria-label="漏洞类型"><option value="all">全部类型</option><option value="potential">潜在代码漏洞</option><option value="cve">已知 CVE</option><option value="kev">CISA KEV 在野利用</option></select>
        <select id="deltaFilter" aria-label="基线状态"><option value="all">全部基线状态</option><option value="new">仅新增</option><option value="changed">级别变化</option><option value="unchanged">基线已存在</option></select>
      </div>
      <div class="finding-layout"><div id="findingList" class="finding-list"></div><article id="findingDetail" class="finding-detail"></article></div>`;
    $('#severityFilter').value = state.filters.severity;
    $('#languageFilter').value = state.filters.language;
    $('#typeFilter').value = state.filters.type;
    $('#deltaFilter').value = state.filters.delta;
    $('#findingSearch').addEventListener('input', event => { state.filters.query = event.target.value; updateFindingContent(); });
    $('#severityFilter').addEventListener('change', event => { state.filters.severity = event.target.value; updateFindingContent(); });
    $('#languageFilter').addEventListener('change', event => { state.filters.language = event.target.value; updateFindingContent(); });
    $('#typeFilter').addEventListener('change', event => { state.filters.type = event.target.value; updateFindingContent(); });
    $('#deltaFilter').addEventListener('change', event => { state.filters.delta = event.target.value; updateFindingContent(); });
  }
  updateFindingContent();
}

function updateFindingContent() {
  const items = filteredFindings();
  if (!items.some(item => item.id === state.selectedId)) state.selectedId = items[0]?.id || null;
  $('#findingList').innerHTML = findingListHtml(items);
  $('#findingDetail').innerHTML = findingDetailHtml(items.find(item => item.id === state.selectedId));
  $$('#findingList .finding-card').forEach(card => card.addEventListener('click', () => {
    state.selectedId = card.dataset.id;
    updateFindingContent();
  }));
  bindPentestReview();
}

function bindPentestReview() {
  const button = $('#pentestReviewButton');
  if (!button || !state.result) return;
  button.addEventListener('click', async () => {
    const findingId = button.dataset.findingId;
    const finding = state.result.findings.find(item => item.id === findingId);
    if (!finding) return toast('未找到要复核的漏洞点');
    const attestation = {};
    pentestTerms.forEach(([id]) => {
      attestation[id] = Boolean($(`[data-pentest-term="${id}"]`)?.checked);
    });
    const missing = pentestTerms.filter(([id]) => !attestation[id]).map(([, text]) => text);
    if (missing.length) return toast('请先确认全部安全约束后再开始复核', 5000);
    const targetUrl = $('#pentestTargetUrl')?.value.trim();
    button.disabled = true;
    button.textContent = '复核中...';
    const resultRoot = $('#pentestReviewResult');
    if (resultRoot) resultRoot.innerHTML = '正在执行无害二次审计，若填写了 URL 仅发送 HEAD 可达性探测...';
    try {
      const response = await fetch('/api/pentest/review', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          scan: state.result,
          findingId,
          targetUrl: targetUrl || null,
          attestation,
        }),
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.error || '安全复核失败');
      state.pentestReviews[findingId] = data;
      finding.pentestReview = data;
      $('#pentestReviewResult').outerHTML = pentestReviewResultHtml(data);
      toast(`复核完成：${pentestVerdictNames[data.conclusion?.verdict] || data.conclusion?.verdict || '已生成结论'}`);
    } catch (error) {
      if (resultRoot) resultRoot.innerHTML = `<div class="warning-banner">${escapeHtml(error.message || '安全复核失败')}</div>`;
      toast(error.message || '安全复核失败', 7000);
    } finally {
      button.disabled = false;
      button.textContent = '重新安全复核';
    }
  });
}

function renderFiles() {
  const data = state.result;
  const max = Math.max(...data.files.map(file => file.findings), 1);
  $('#filesView').innerHTML = `${headerHtml('文件热点', '按漏洞命中数量定位优先审计文件')}
    <section class="file-table">
      <div class="table-head"><span>文件路径</span><span>语言</span><span>代码行</span><span>漏洞热点</span></div>
      ${data.files.map(file => `<div class="file-row">
        <span class="file-path" title="${escapeHtml(file.path)}">${escapeHtml(file.path)}</span>
        <span>${escapeHtml(file.language)}</span><span>${formatNumber(file.lines)}</span>
        <span class="hotspot"><b class="finding-number ${file.findings ? 'has' : ''}">${file.findings}</b><span class="bar"><i style="width:${file.findings / max * 100}%"></i></span></span>
      </div>`).join('')}
    </section>`;
}

function renderRules() {
  const categories = [
    ['注入与代码执行', '命令注入、SQL 注入、动态代码执行与危险模板插值。', 9],
    ['不安全反序列化', '覆盖 Pickle、YAML、PHP 与 Java 原生对象反序列化风险。', 4],
    ['凭据与密码学', '检测硬编码密钥、私钥材料、弱哈希与证书校验绕过。', 6],
    ['Web 客户端安全', '识别 DOM XSS、危险 HTML 写入与 JWT 签名验证缺失。', 3],
    ['配置与调试暴露', '发现生产调试开关和其他高风险安全配置。', 2],
    ['文件与路径安全', '检测动态文件包含和外部输入驱动的路径风险。', 1],
  ];
  $('#rulesView').innerHTML = `${headerHtml('规则引擎', '当前启用的静态分析能力')}
    <section class="rule-grid"><div class="rule-intro"><div><h2>Sentinel 内置规则集</h2><p>规则命中会自动关联 CWE、置信度、源码证据和针对性修复建议。</p></div><div class="rule-total"><strong>${state.result.engine.rules}</strong><span>已启用规则</span></div></div>
      <div class="rule-categories">${categories.map(category => `<article class="rule-card"><h3>${category[0]}</h3><p>${category[1]}</p><footer><span>SAST / CWE</span><b>${category[2]} 条规则</b></footer></article>`).join('')}</div>
    </section>`;
}

function modelConfigPanelHtml() {
  const cfg = state.modelConfig || {};
  const checked = (name) => cfg[name] ? 'checked' : '';
  return `<div class="model-config-panel">
    <div class="model-config-head">
      <div>
        <h3>模型 / API 手动配置</h3>
        <p>支持 OpenAI 兼容的 <code>/chat/completions</code> 接口。默认仅保存配置；只有勾选“用于代码审计/渗透复核”后才会在扫描后调用模型。</p>
      </div>
      <span class="model-status ${cfg.enabled && cfg.configured ? 'ready' : ''}">${cfg.enabled && cfg.configured ? '已启用' : '未启用'}</span>
    </div>
    <div class="model-config-grid">
      <label class="checkbox-line"><input id="modelEnabled" type="checkbox" ${checked('enabled')}><span>启用模型接入</span></label>
      <label><span>服务商标识</span><input id="modelProvider" value="${escapeHtml(cfg.provider || 'openai-compatible')}" placeholder="openai-compatible / local / custom"></label>
      <label><span>API 地址</span><input id="modelBaseUrl" type="url" value="${escapeHtml(cfg.baseUrl || '')}" placeholder="https://api.example.com/v1"></label>
      <label><span>模型名</span><input id="modelName" value="${escapeHtml(cfg.model || '')}" placeholder="填写实际可用模型名"></label>
      <label><span>API Key</span><input id="modelApiKey" type="password" autocomplete="new-password" placeholder="${cfg.hasApiKey ? `已保存 ${escapeHtml(cfg.apiKeyPreview)}，留空不修改` : '可选；本地模型可留空'}"></label>
      <label><span>超时秒数</span><input id="modelTimeout" type="number" min="1" max="120" value="${escapeHtml(cfg.timeoutSeconds || 30)}"></label>
      <label><span>温度</span><input id="modelTemperature" type="number" min="0" max="2" step="0.1" value="${escapeHtml(cfg.temperature ?? 0.1)}"></label>
      <label class="checkbox-line"><input id="modelAllowPrivate" type="checkbox" ${checked('allowPrivateEndpoint')}><span>允许访问本机 / 内网模型接口</span></label>
      <label class="checkbox-line"><input id="modelUseAudit" type="checkbox" ${checked('useForCodeAudit')}><span>用于代码审计结果复核</span></label>
      <label class="checkbox-line"><input id="modelUsePentest" type="checkbox" ${checked('useForPentestReview')}><span>用于安全渗透复核结论复审</span></label>
      <label class="checkbox-line"><input id="modelSendEvidence" type="checkbox" ${checked('sendSourceEvidence')}><span>允许把少量证据片段发给模型</span></label>
      <label class="checkbox-line"><input id="modelClearKey" type="checkbox"><span>清空已保存 API Key</span></label>
    </div>
    <div class="model-config-actions">
      <button id="saveModelConfigButton" class="button primary" type="button">保存模型配置</button>
      <button id="testModelConfigButton" class="button secondary" type="button">测试连通性</button>
      <small>配置文件保存在本机 instance/model_config.json，不会在接口响应中返回明文密钥。</small>
    </div>
    <div id="modelConfigResult" class="model-config-result muted">${cfg.configured ? `当前接口：${escapeHtml(cfg.chatCompletionsUrl || cfg.baseUrl)}` : '尚未配置 API 地址和模型名'}</div>
  </div>`;
}

function modelConfigPayloadFromForm() {
  const apiKey = $('#modelApiKey')?.value || '';
  const payload = {
    enabled: Boolean($('#modelEnabled')?.checked),
    provider: $('#modelProvider')?.value.trim() || 'openai-compatible',
    baseUrl: $('#modelBaseUrl')?.value.trim() || '',
    model: $('#modelName')?.value.trim() || '',
    timeoutSeconds: Number($('#modelTimeout')?.value || 30),
    temperature: Number($('#modelTemperature')?.value || 0.1),
    allowPrivateEndpoint: Boolean($('#modelAllowPrivate')?.checked),
    useForCodeAudit: Boolean($('#modelUseAudit')?.checked),
    useForPentestReview: Boolean($('#modelUsePentest')?.checked),
    sendSourceEvidence: Boolean($('#modelSendEvidence')?.checked),
  };
  if ($('#modelClearKey')?.checked) payload.apiKey = '';
  else if (apiKey) payload.apiKey = apiKey;
  return payload;
}

function bindModelConfigPanel() {
  const result = $('#modelConfigResult');
  $('#saveModelConfigButton')?.addEventListener('click', async () => {
    const button = $('#saveModelConfigButton');
    button.disabled = true;
    if (result) result.textContent = '正在保存模型配置...';
    try {
      const response = await fetch('/api/model-config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(modelConfigPayloadFromForm()),
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.error || '模型配置保存失败');
      state.modelConfig = data.config;
      toast('模型配置已保存');
      renderRulesV2();
    } catch (error) {
      if (result) result.innerHTML = `<span class="error">${escapeHtml(error.message || '模型配置保存失败')}</span>`;
      toast(error.message || '模型配置保存失败', 6000);
    } finally {
      button.disabled = false;
    }
  });
  $('#testModelConfigButton')?.addEventListener('click', async () => {
    const button = $('#testModelConfigButton');
    button.disabled = true;
    if (result) result.textContent = '正在测试模型 API 连通性...';
    try {
      const response = await fetch('/api/model-config/test', { method: 'POST' });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.error || '模型 API 连通性检查失败');
      state.modelConfig = data.model || state.modelConfig;
      if (result) result.innerHTML = `连通成功 · ${escapeHtml(data.durationMs)} ms · 回复：${escapeHtml(data.reply || '')}`;
      toast('模型 API 连通成功');
    } catch (error) {
      if (result) result.innerHTML = `<span class="error">${escapeHtml(error.message || '模型 API 连通性检查失败')}</span>`;
      toast(error.message || '模型 API 连通性检查失败', 7000);
    } finally {
      button.disabled = false;
    }
  });
}

function vulnerabilitySourcePanelHtml(summary = {}) {
  const items = Array.isArray(summary.items) ? summary.items : [];
  const visible = items.slice(0, 32);
  const stateClass = (status) => ({
    active: 'active',
    configurable: 'configurable',
    needs_key: 'needs-key',
    registered: 'registered',
    disabled: 'disabled',
  }[status] || 'registered');
  return `<div class="source-matrix-panel">
    <div class="source-matrix-head">
      <div>
        <h3>知名漏洞库接入矩阵</h3>
        <p>统一管理 NVD、CISA KEV、OSV/GHSA 与厂商公告；CNVD/CNNVD 可通过授权的标准化 JSON Feed 同步到本地 SQLite。</p>
      </div>
      <div class="source-metrics">
        <b><strong>${formatNumber(summary.total || items.length)}</strong><span>登记源</span></b>
        <b><strong>${formatNumber(summary.active || 0)}</strong><span>已接入</span></b>
        <b><strong>${formatNumber(summary.needsKey || 0)}</strong><span>需密钥</span></b>
      </div>
    </div>
    <div class="source-grid">${visible.map(item => `<article class="source-card">
      <div><strong>${escapeHtml(item.name)}</strong><span class="source-state ${stateClass(item.status)}">${escapeHtml(item.statusText || item.status || '已登记')}</span></div>
      <p>${escapeHtml((item.coverage || []).slice(0, 4).join(' / ') || item.category || '漏洞情报')}</p>
      <footer><span>${escapeHtml(item.adapter || 'registered')}</span><code>${escapeHtml(item.id)}</code></footer>
    </article>`).join('')}</div>
    <small>国内公告：配置 <code>SENTINEL_CNVD_FEED_URL</code> 或 <code>SENTINEL_CNNVD_FEED_URL</code> 后自动启用；Token 只读取环境变量，不会明文返回。</small>
  </div>`;
}

function renderRulesV2() {
  const healthEngine = state.health?.engine || {};
  const engine = state.result?.engine || {
    rules: 0,
    builtInRules: 0,
    dynamicRules: 0,
    vulnerabilityDb: state.health?.vulnerabilityDb || {},
    cveCatalog: state.health?.cveCatalog || {},
    ...healthEngine,
  };
  const db = engine.vulnerabilityDb || {};
  const cve = engine.cveCatalog || {};
  const cveProgress = cve.sync?.running ? cve.sync : cve.catalogProgress;
  const ingestion = state.result?.ingestion || {};
  const categories = [
    ['注入与代码执行', '命令注入、SQL 注入、模板注入、动态代码执行与格式化字符串。', 'SAST'],
    ['数据流与服务端请求', '路径穿越、SSRF、XXE 与外部输入到敏感汇点的利用路径。', 'TAINT'],
    ['反序列化与内存安全', '覆盖多语言危险反序列化、越界写和原型污染候选点。', 'RUNTIME'],
    ['凭据与密码学', '检测硬编码密钥、私钥材料、弱哈希与证书校验绕过。', 'SECRET'],
    ['依赖漏洞扫描', '解析锁文件与清单，联网查询 OSV，失败时自动使用本地缓存。', 'OSV'],
    ['压缩包与超大仓库', '流式扫描、递归 ZIP/TAR/7Z、路径穿越与压缩炸弹防护。', 'INGEST'],
  ];
  const header = state.result
    ? headerHtml('规则与漏洞库', '静态分析、依赖漏洞库与大文件处理能力')
    : standaloneHeaderHtml('规则、API 与模型配置', '先配置模型/API，也可以稍后再导入代码审计');
  $('#rulesView').innerHTML = `${header}
    <section class="rule-grid"><div class="rule-intro"><div><h2>Sentinel 多引擎漏洞扫描</h2><p>自动关联 CWE、证据、利用点、攻击路径、无害验证载荷和修复建议。</p></div><div class="rule-total"><strong>${engine.rules}</strong><span>已启用规则</span></div></div>
      <div class="db-status-panel">
        <div><span>内置规则</span><strong>${engine.builtInRules || engine.rules}</strong></div>
        <div><span>在线扩展规则</span><strong>${engine.dynamicRules || 0}</strong></div>
        <div><span>缓存依赖公告</span><strong>${db.cachedAdvisories || 0}</strong></div>
        <div><span>NVD CVE / 在野利用</span><strong>${formatNumber(cve.cves || 0)} / ${formatNumber(cve.knownExploited || 0)}</strong></div>
        <div><span>国内漏洞公告</span><strong>${formatNumber(cve.localAdvisories || 0)}</strong></div>
        <div><span>压缩包 / 文件</span><strong>${ingestion.archives || 0} / ${ingestion.acceptedFiles || 0}</strong></div>
        <button id="updateDbButton" class="button primary" type="button">联网更新漏洞库</button>
        <button id="syncFullCveButton" class="button secondary" type="button">同步全部 CVE</button>
      </div>
      ${db.lastError ? `<div class="warning-banner">漏洞库联网提示：${escapeHtml(db.lastError)}</div>` : ''}
      ${cveProgress?.running ? `<div class="warning-banner">CVE 后台同步中：${formatNumber(cveProgress.progress || 0)} / ${formatNumber(cveProgress.total || 0)}（${escapeHtml(cveProgress.mode || '')}）</div>` : ''}
      ${vulnerabilitySourcePanelHtml(db.knownSources || cve.knownSources || {})}
      <div class="cve-search-panel"><div><input id="cveSearchInput" placeholder="输入 CVE、CNVD、CNNVD 编号或漏洞关键词"><button id="cveSearchButton" class="button secondary" type="button">查询本地漏洞库</button></div><div id="cveSearchResults" class="cve-search-results"></div></div>
      ${modelConfigPanelHtml()}
      <div class="api-integration-panel">
        <h3>API 接入</h3>
        <p>第三方系统可通过 v1 API 提交源码审计、轮询任务，并对指定漏洞点执行安全渗透复核；模型配置可通过页面保存，也可通过 v1 API 管理。若设置 <code>SENTINEL_API_TOKEN</code>，请使用 <code>Authorization: Bearer &lt;token&gt;</code>。</p>
        <div class="api-endpoint-grid">
          <div class="api-endpoint"><span>能力查询</span><code>GET /api/v1/capabilities</code></div>
          <div class="api-endpoint"><span>代码审计</span><code>POST /api/v1/audit</code></div>
          <div class="api-endpoint"><span>任务结果</span><code>GET /api/v1/jobs/&lt;jobId&gt;/result</code></div>
          <div class="api-endpoint"><span>模型配置</span><code>POST /api/v1/model-config</code></div>
          <div class="api-endpoint"><span>安全复核</span><code>POST /api/v1/pentest/review</code></div>
        </div>
        <pre class="api-example">curl -X POST http://127.0.0.1:8765/api/v1/audit \
  -H "Content-Type: application/json" \
  -d '{"mode":"inline","async":false,"online":false,"files":[{"filename":"app.py","content":"eval(input())"}]}'</pre>
      </div>
      <div class="rule-categories">${categories.map(category => `<article class="rule-card"><h3>${category[0]}</h3><p>${category[1]}</p><footer><span>SAST / CWE</span><b>${category[2]}</b></footer></article>`).join('')}</div>
    </section>`;
  $('#updateDbButton')?.addEventListener('click', updateVulnerabilityDb);
  $('#syncFullCveButton')?.addEventListener('click', syncFullCveCatalog);
  bindModelConfigPanel();
  $('#cveSearchButton')?.addEventListener('click', searchLocalCve);
  $('#cveSearchInput')?.addEventListener('keydown', event => { if (event.key === 'Enter') searchLocalCve(); });
}

async function searchLocalCve() {
  const query = $('#cveSearchInput')?.value.trim();
  const root = $('#cveSearchResults');
  if (!query || !root) return;
  root.innerHTML = '<div class="no-results">正在查询本地漏洞库...</div>';
  try {
    const response = await fetch(`/api/cve/search?q=${encodeURIComponent(query)}&limit=30`);
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || 'CVE 查询失败');
    root.innerHTML = data.items.length ? data.items.map(item => `<article>
      <div><strong>${escapeHtml(item.id)}</strong><span class="severity-badge ${escapeHtml(item.severity || 'unknown')}">${escapeHtml(severityNames[item.severity] || item.severity || '未知')}</span>${item.knownExploited ? '<b class="kev-label">KEV</b>' : ''}${item.source ? `<b class="local-source-label">${escapeHtml(item.source)}</b>` : ''}</div>
      ${item.title ? `<h4>${escapeHtml(item.title)}</h4>` : ''}
      <p>${escapeHtml(item.description || '暂无漏洞描述')}</p>
      <footer><span>CVSS ${escapeHtml(item.cvss ?? 'N/A')}</span><span>${escapeHtml((item.cveIds || item.cwes || []).join(', ') || (item.type === 'local-advisory' ? '暂未映射 CVE' : 'CWE 未标注'))}</span>${item.localAdvisories?.length ? `<span>国内公告 ${formatNumber(item.localAdvisories.length)}</span>` : ''}</footer>
    </article>`).join('') : '<div class="no-results">本地库未找到匹配项；同步尚未完成时可稍后重试</div>';
  } catch (error) {
    root.innerHTML = `<div class="warning-banner">${escapeHtml(error.message)}</div>`;
  }
}

async function updateVulnerabilityDb() {
  const button = $('#updateDbButton');
  if (button) { button.disabled = true; button.textContent = '正在联网更新...'; }
  try {
    const response = await fetch('/api/vulndb/update', { method: 'POST' });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || '漏洞库更新失败');
    if (state.result) {
      state.result.engine.vulnerabilityDb = data;
      if (data.cveCatalog) state.result.engine.cveCatalog = data.cveCatalog;
    } else {
      state.health = state.health || {};
      state.health.vulnerabilityDb = data;
      if (data.cveCatalog) state.health.cveCatalog = data.cveCatalog;
    }
    toast(`漏洞库更新完成：扩展规则 ${data.dynamicRules}，缓存公告 ${data.cachedAdvisories}`);
    renderRulesV2();
  } catch (error) {
    toast(error.message || '当前无法连接漏洞库，离线规则仍可正常扫描');
    if (button) { button.disabled = false; button.textContent = '重新更新漏洞库'; }
  }
}

async function syncFullCveCatalog() {
  const button = $('#syncFullCveButton');
  if (button) { button.disabled = true; button.textContent = '已启动后台同步'; }
  try {
    const response = await fetch('/api/cve/sync', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ mode: 'full' }),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || 'CVE 同步启动失败');
    if (state.result) state.result.engine.cveCatalog = data;
    else {
      state.health = state.health || {};
      state.health.cveCatalog = data;
    }
    toast('NVD、CISA KEV 与已配置的国内公告源已开始后台同步');
    startCveStatusPolling();
  } catch (error) {
    toast(error.message || 'CVE 同步启动失败');
    if (button) { button.disabled = false; button.textContent = '重新同步全部 CVE'; }
  }
}

function startCveStatusPolling() {
  clearInterval(state.cvePoll);
  state.cvePoll = setInterval(async () => {
    try {
      const response = await fetch('/api/cve/status');
      if (!response.ok) return;
      const data = await response.json();
      if (state.result) state.result.engine.cveCatalog = data;
      if (state.view === 'rules' && state.result) renderRulesV2();
      if (!data.sync?.running && !data.catalogProgress?.running) {
        clearInterval(state.cvePoll);
        state.cvePoll = null;
        toast(`漏洞库同步完成：CVE ${formatNumber(data.cves)}，KEV ${formatNumber(data.knownExploited)}，国内公告 ${formatNumber(data.localAdvisories || 0)}`);
      }
    } catch (_) {}
  }, 5000);
}

function renderAll() {
  renderOverview();
  renderFindings();
  renderFiles();
  renderRulesV2();
}

function switchView(view) {
  state.view = view;
  $('#pageTitle').textContent = pageNames[view];
  $$('.nav-item').forEach(item => item.classList.toggle('active', item.dataset.view === view));
  clearTimeout(state.historyPoll);
  state.historyPoll = null;
  if (view === 'history') {
    $$('.view-panel').forEach(panel => panel.classList.add('hidden'));
    $('#historyView').classList.remove('hidden');
    $('#exportMenuWrap').classList.toggle('hidden', !state.result);
    setScreen('results');
    loadJobHistory();
    window.scrollTo({ top: 0, behavior: 'smooth' });
  } else if (view === 'rules' && !state.result) {
    $$('.view-panel').forEach(panel => panel.classList.add('hidden'));
    $('#rulesView').classList.remove('hidden');
    $('#exportMenuWrap').classList.add('hidden');
    renderRulesV2();
    setScreen('results');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  } else if (state.result) {
    $$('.view-panel').forEach(panel => panel.classList.add('hidden'));
    $(`#${view}View`).classList.remove('hidden');
    if (view === 'findings') renderFindings();
    setScreen('results');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  } else {
    if (view !== 'overview') toast('请先导入代码或运行示例扫描');
    state.view = 'overview';
    $('#pageTitle').textContent = pageNames.overview;
    $$('.nav-item').forEach(item => item.classList.toggle('active', item.dataset.view === 'overview'));
    $('#exportMenuWrap').classList.add('hidden');
    setScreen('empty');
  }
  $('.sidebar').classList.remove('open');
}

function closeExportMenu() {
  $('#exportMenu').classList.add('hidden');
  $('#exportButton').setAttribute('aria-expanded', 'false');
}

async function exportReport(format = 'markdown') {
  if (!state.result) return;
  const formats = {
    markdown: { endpoint: '/api/report', extension: 'md', label: 'Markdown' },
    sarif: { endpoint: '/api/report/sarif', extension: 'sarif', label: 'SARIF' },
    json: { endpoint: '/api/report/json', extension: 'json', label: 'JSON' },
  };
  const selected = formats[format] || formats.markdown;
  closeExportMenu();
  try {
    const response = await fetch(selected.endpoint, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(state.result),
    });
    const errorData = response.ok ? null : await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(errorData.error || '报告生成失败');
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `sentinel-${state.result.scanId}.${selected.extension}`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
    toast(`${selected.label} 审计报告已导出`);
  } catch (error) { toast(error.message); }
}

$('#chooseFolder').addEventListener('click', event => { event.stopPropagation(); openFilePicker(true); });
$('#chooseFiles').addEventListener('click', event => { event.stopPropagation(); openFilePicker(false); });
$('#scanUrlButton').addEventListener('click', event => { event.stopPropagation(); scanRemoteUrl(); });
$('#crawlWebsiteButton').addEventListener('click', event => { event.stopPropagation(); scanWebsite(); });
$('#sourceUrl').addEventListener('keydown', event => { if (event.key === 'Enter') scanRemoteUrl(); });
['dragenter', 'dragover'].forEach(name => $('#dropzone').addEventListener(name, event => { event.preventDefault(); $('#dropzone').classList.add('dragging'); }));
['dragleave', 'drop'].forEach(name => $('#dropzone').addEventListener(name, event => { event.preventDefault(); $('#dropzone').classList.remove('dragging'); }));
$('#dropzone').addEventListener('drop', event => scanFiles(event.dataTransfer.files));
$('#demoButton').addEventListener('click', () => runScan(() => fetch('/api/jobs/demo', { method: 'POST' })));
$('#newScanButton').addEventListener('click', resetScan);
$('#cancelScanButton').addEventListener('click', cancelActiveScan);
$('#exportButton').addEventListener('click', event => {
  event.stopPropagation();
  const menu = $('#exportMenu');
  const opening = menu.classList.contains('hidden');
  menu.classList.toggle('hidden', !opening);
  $('#exportButton').setAttribute('aria-expanded', String(opening));
});
$$('[data-report-format]').forEach(button => button.addEventListener('click', () => exportReport(button.dataset.reportFormat)));
document.addEventListener('click', event => { if (!event.target.closest('#exportMenuWrap')) closeExportMenu(); });
document.addEventListener('keydown', event => { if (event.key === 'Escape') closeExportMenu(); });
$('#menuButton').addEventListener('click', () => $('.sidebar').classList.toggle('open'));
$$('.nav-item').forEach(item => item.addEventListener('click', () => switchView(item.dataset.view)));

checkHealth();
loadModelConfig();
loadJobHistory({ quiet: true });
resumeActiveScan();
