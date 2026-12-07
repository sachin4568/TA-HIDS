/**
 * HIDS Web Dashboard & Navigation Engine
 * Design: Strictly monochrome White & Magenta (#F1A7FE / #8a168f) with neutral text shades.
 * Features:
 * - Database-backed /api/overview for durable totals, 24h hourly timeline, and filtered/sorted/paged alerts
 * - Single unified Monitoring Header without duplicated status panels
 * - Alert triage filters (time, severity, detection source, text search, sort, pagination)
 * - Audible gentle 3s chime with browser autoplay handling
 * - Targeted Quick Fix guidance drawer with explicit confirmation before file/process actions
 * - Grouped Permission Manager (Detection, Automatic Response, Quarantine, Manual Actions)
 * - Safe DOM escaping & inline monochrome SVG icons
 */

const riskColors = {
  Critical: '#8a168f',
  High: '#a229a7',
  Medium: '#d46be6',
  Low: '#4a404c',
  Info: '#665d68'
};

let currentAlerts = [];
let currentStatusData = null;
let activeView = 'home';
let selectedAlertForDetails = null;

// Durable Home Overview state
let homeCurrentPage = 1;
let homePageSize = 25;
let homeTotalCount = 0;
let homeTotalPages = 1;
let homeHourlyTimeline = [];
let homeIncludeCleared = false;
let homeSearchTimer = null;

// Audible Alerts, On-Screen Risk Notifications & Acknowledged State
let audioCtx = null;
let isAudioMuted = localStorage.getItem('hids_audio_enabled') !== 'true';
const playedAlertSoundIds = new Set();
const notifiedAlertIds = new Set();
const dismissedNotificationIds = new Set(JSON.parse(sessionStorage.getItem('hids_dismissed_notifications') || '[]'));
let acknowledgedAlertIds = new Set(JSON.parse(localStorage.getItem('hids_acknowledged_alerts') || '[]'));
let isInitialOverviewLoaded = false;

function getAlertId(alert) {
  if (!alert) return '';
  return String(alert.finding_id || alert.event_id || `${alert.timestamp || ''}-${alert.pid || '0'}`);
}

/* ==========================================================================
   Monochrome SVG Icon Factory (No Colorful Emoji Icons)
   ========================================================================== */

const SVG_PATHS = {
  'volume-on': '<polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/><path d="M15.54 8.46a5 5 0 0 1 0 7.07"/><path d="M19.07 4.93a10 10 0 0 1 0 14.14"/>',
  'volume-off': '<polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/><line x1="23" y1="9" x2="17" y2="15"/><line x1="17" y1="9" x2="23" y2="15"/>',
  'bell': '<path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/>',
  'shield': '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
  'alert-octagon': '<polygon points="7.86 2 16.14 2 22 7.86 22 16.14 16.14 22 7.86 22 2 16.14 2 7.86 7.86 2"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>',
  'alert-triangle': '<path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>',
  'alert-circle': '<circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>',
  'minus-square': '<rect x="3" y="3" width="18" height="18" rx="2" ry="2"/><line x1="8" y1="12" x2="16" y2="12"/>',
  'info': '<circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/>',
  'check': '<polyline points="20 6 9 17 4 12"/>',
  'check-circle': '<path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/>',
  'copy': '<rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
  'lightbulb': '<path d="M9 18h6"/><path d="M10 22h4"/><path d="M15.09 14c.18-.98.65-1.74 1.41-2.5A4.65 4.65 0 0 0 18 8 6 6 0 0 0 6 8c0 1 .23 2.23 1.5 3.5A4.61 4.61 0 0 1 8.91 14"/>',
  'terminate': '<circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/>',
  'box': '<path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/>'
};

function createSvgIcon(name, className = 'btn-svg-icon', size = 15) {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('width', String(size));
  svg.setAttribute('height', String(size));
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  if (className) svg.setAttribute('class', className);
  svg.innerHTML = SVG_PATHS[name] || SVG_PATHS.info;
  return svg;
}

function getSvgHtml(name, className = 'btn-svg-icon', size = 14) {
  const body = SVG_PATHS[name] || SVG_PATHS.info;
  return `<svg class="${escapeHtml(className)}" viewBox="0 0 24 24" width="${size}" height="${size}" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${body}</svg>`;
}

/* ==========================================================================
   Audible Alerts Engine (Web Audio API + Autoplay Guardrail)
   ========================================================================== */

function getAudioContext() {
  if (!audioCtx) {
    const AudioContextClass = window.AudioContext || window.webkitAudioContext;
    if (AudioContextClass) {
      audioCtx = new AudioContextClass();
    }
  }
  return audioCtx;
}

function updateAudioUI() {
  const toggleBtn = document.getElementById('sound-toggle-btn');
  const banner = document.getElementById('audio-blocked-alert');
  if (toggleBtn) {
    toggleBtn.setAttribute('aria-pressed', isAudioMuted ? 'false' : 'true');
    toggleBtn.replaceChildren(
      createSvgIcon(isAudioMuted ? 'volume-off' : 'volume-on', 'btn-svg-icon', 15),
      document.createTextNode(isAudioMuted ? 'Sound Muted' : 'Sound On')
    );
    toggleBtn.classList.toggle('sound-muted', isAudioMuted);
    toggleBtn.classList.toggle('sound-enabled', !isAudioMuted);
  }
  if (banner) {
    if (!isAudioMuted && audioCtx && audioCtx.state === 'suspended') {
      banner.hidden = false;
      banner.removeAttribute('hidden');
    } else {
      banner.hidden = true;
      banner.setAttribute('hidden', '');
    }
  }
}

async function enableAudioFromBanner() {
  const ctx = getAudioContext();
  if (ctx && ctx.state === 'suspended') {
    try {
      await ctx.resume();
    } catch (e) {
      console.warn('Audio resume failed:', e);
    }
  }
  isAudioMuted = false;
  localStorage.setItem('hids_audio_enabled', 'true');
  updateAudioUI();
  showToast('Audible alerts enabled.', 'success');
}

async function toggleAudio() {
  isAudioMuted = !isAudioMuted;
  localStorage.setItem('hids_audio_enabled', isAudioMuted ? 'false' : 'true');
  const ctx = getAudioContext();
  if (!isAudioMuted && ctx && ctx.state === 'suspended') {
    try {
      await ctx.resume();
    } catch (e) {
      console.warn('Audio resume blocked on toggle:', e);
    }
  }
  updateAudioUI();
  showToast(
    isAudioMuted
      ? 'Audible alerts muted.'
      : 'Audible alerts enabled (gentle 3s chime on new unacknowledged alerts).',
    'info'
  );
}

async function playGentleAlertSound(isTest = false) {
  if (isAudioMuted && !isTest) return;
  try {
    const ctx = getAudioContext();
    if (!ctx) return;
    if (ctx.state === 'suspended') {
      try {
        await ctx.resume();
      } catch (e) {
        console.warn('AudioContext resume blocked by browser policy:', e);
        const banner = document.getElementById('audio-blocked-alert');
        if (banner) {
          banner.hidden = false;
          banner.removeAttribute('hidden');
        }
        return;
      }
    }
    updateAudioUI();

    const now = ctx.currentTime;
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();

    osc.type = 'sine';
    osc.frequency.setValueAtTime(520, now);
    osc.frequency.setValueAtTime(660, now + 0.75);
    osc.frequency.setValueAtTime(520, now + 1.5);
    osc.frequency.setValueAtTime(660, now + 2.25);

    gain.gain.setValueAtTime(0.0001, now);
    gain.gain.exponentialRampToValueAtTime(0.12, now + 0.15);
    gain.gain.setValueAtTime(0.12, now + 2.6);
    gain.gain.exponentialRampToValueAtTime(0.0001, now + 3.0);

    osc.connect(gain);
    gain.connect(ctx.destination);

    osc.start(now);
    osc.stop(now + 3.0);
  } catch (err) {
    console.warn('Audible alert playback failed:', err);
    const banner = document.getElementById('audio-blocked-alert');
    if (banner) {
      banner.hidden = false;
      banner.removeAttribute('hidden');
    }
  }
}

/* ==========================================================================
   Severity Formatting, Distinct Sources, Explanations & Acknowledgement
   ========================================================================== */

function formatSeverityBadge(severity) {
  const sev = String(severity || 'Medium').toLowerCase();
  let iconName = 'alert-circle';
  let label = 'MEDIUM';
  let badgeClass = 'risk-medium';

  if (sev.includes('crit')) {
    iconName = 'alert-octagon';
    label = 'CRITICAL';
    badgeClass = 'risk-critical';
  } else if (sev.includes('high')) {
    iconName = 'alert-triangle';
    label = 'HIGH';
    badgeClass = 'risk-high';
  } else if (sev.includes('low')) {
    iconName = 'minus-square';
    label = 'LOW';
    badgeClass = 'risk-low';
  } else if (sev.includes('info')) {
    iconName = 'info';
    label = 'INFO';
    badgeClass = 'risk-info';
  }

  return { iconName, label, badgeClass };
}

function buildSeverityBadgeElement(severity) {
  const info = formatSeverityBadge(severity);
  const badge = document.createElement('span');
  badge.className = `risk-badge ${info.badgeClass}`;
  badge.setAttribute('aria-label', `Severity: ${severity || info.label}`);
  badge.append(createSvgIcon(info.iconName, 'sev-svg-icon', 13), document.createTextNode(info.label));
  return badge;
}

function getDistinctSourceLabel(alert) {
  const detSrc = (alert.detection_source || '').toLowerCase();
  const detMethods = Array.isArray(alert.detection_methods)
    ? alert.detection_methods.map(m => String(m).toLowerCase())
    : [];
  const src = (alert.source || '').toLowerCase();
  const ruleVer = (alert.rule_or_detector_version || alert.rule_or_model_version || '').toLowerCase();
  const yara = alert.yara_rules || [];
  const ev = alert.evidence || {};
  const msg = (alert.message || '').toLowerCase();

  if (detSrc === 'correlated' || detMethods.length > 1) {
    return 'Correlated (' + (detMethods.length ? detMethods.join(' + ') : 'Multi-Detector') + ')';
  }
  if (detSrc === 'yara' || yara.length > 0 || ruleVer.includes('yara:') || (Array.isArray(ev.matched_yara_rules) && ev.matched_yara_rules.length > 0)) {
    return 'Signature (YARA)';
  }
  if (detSrc === 'hash_ioc' || ev.hash_ioc || ruleVer.includes('ioc:') || msg.includes('known malicious hash')) {
    return 'Signature (Hash IOC)';
  }
  if (detSrc === 'isolation_forest' || ruleVer.includes('isolation_forest') || ev.model === 'isolation_forest' || (src === 'ml_anomaly' && !ruleVer.includes('lstm') && !msg.includes('lstm'))) {
    return 'ML Anomaly (Isolation Forest)';
  }
  if (detSrc === 'lstm' || ruleVer.includes('lstm') || ev.model === 'lstm_sequence' || msg.includes('lstm')) {
    return 'ML Anomaly (LSTM Sequence)';
  }
  if (detSrc === 'integrity' || src === 'integrity') {
    return 'Integrity Monitor';
  }
  if (detSrc === 'heuristic' || src === 'behavior' || src === 'process' || src === 'file' || src === 'registry') {
    const cleanSrc = src || 'behavior';
    return `Heuristic (${cleanSrc.charAt(0).toUpperCase() + cleanSrc.slice(1)})`;
  }
  if (src === 'correlation' || msg.includes('correlated')) {
    return 'Incident Correlation';
  }
  return alert.source ? String(alert.source).toUpperCase() : 'SYSTEM';
}

function getPlainLanguageExplanation(alert) {
  const msg = (alert.message || '').toLowerCase();
  const ev = alert.evidence || {};
  const yaraList = alert.yara_rules && alert.yara_rules.length ? alert.yara_rules : (ev.matched_yara_rules || []);
  const yara = Array.isArray(yaraList) ? yaraList.join(', ') : '';
  const proc = alert.process_name || extractProcessName(alert.message) || 'Target Process';
  const ruleVer = (alert.rule_or_detector_version || alert.rule_or_model_version || '').toLowerCase();

  if (yara) {
    return `Detected content matching YARA rule signature "${yara}". A recognized threat pattern matched in the inspected binary or process memory.`;
  }
  if (msg.includes('hash') || ev.hash_ioc) {
    const hash = alert.sha256 || ev.sha256 || ev.file_hash || 'Target binary';
    return `Cryptographic SHA-256 hash (${String(hash).substring(0, 16)}...) matches a cataloged malicious indicator of compromise (IOC).`;
  }
  if (ruleVer.includes('isolation_forest') || alert.source === 'ml_anomaly' || ev.model === 'isolation_forest') {
    const score = ev.score ?? alert.risk_score ?? 'N/A';
    const thresh = ev.threshold ?? '0.65';
    return `Isolation Forest flagged an anomaly (Score: ${score}, Threshold: ${thresh}). Signatures did not match, but behavior deviated from the learned benign baseline.`;
  }
  if (ruleVer.includes('lstm') || ev.model === 'lstm_sequence') {
    const score = ev.score ?? alert.risk_score ?? 'N/A';
    const thresh = ev.threshold ?? '0.70';
    return `LSTM sequence model detected abnormal event transitions (Score: ${score}, Threshold: ${thresh}) compared with baseline execution order.`;
  }
  if (msg.includes('injection')) {
    return `Process memory manipulation or injection behavior observed targeting ${proc}.`;
  }
  if (msg.includes('ransomware') || msg.includes('vssadmin')) {
    return `Shadow copy inhibition or bulk encryption activity detected for ${proc}.`;
  }
  if (msg.includes('script') || msg.includes('powershell')) {
    return `Suspicious script cradle or obfuscated command execution observed.`;
  }
  return alert.message || 'Suspicious host activity flagged by detection sensors.';
}

async function acknowledgeAlert(alert) {
  const findingId = getAlertId(alert);

  try {
    let token = getCsrfToken();
    if (!token) token = await refreshCsrfToken();
    const res = await fetch(`/api/findings/${encodeURIComponent(findingId)}/acknowledge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': token },
      body: JSON.stringify({ finding_id: findingId, analyst_id: 'web_operator_local' })
    });
    const payload = await res.json().catch(() => ({}));
    if (!res.ok || payload.success === false) {
      showToast(`Failed to persist acknowledgement: ${payload.error || payload.message || res.statusText}`, 'error');
      return;
    }
  } catch (err) {
    showToast(`Failed to acknowledge alert: ${err?.message || 'network error'}`, 'error');
    return;
  }

  acknowledgedAlertIds.add(findingId);
  alert.acknowledged = true;
  dismissRiskNotification(findingId);
  try {
    localStorage.setItem('hids_acknowledged_alerts', JSON.stringify(Array.from(acknowledgedAlertIds).slice(-500)));
  } catch (_) {}

  showToast('Alert acknowledged.', 'info');
  await loadHomeOverview();
  const detailsSidebar = document.getElementById('details-sidebar');
  if (detailsSidebar && detailsSidebar.classList.contains('open') && selectedAlertForDetails && getAlertId(selectedAlertForDetails) === findingId) {
    showDetails(alert);
  }
}

function getAlertActionSummary(alert) {
  const status = String(alert.action_result || alert.response_status || alert.action_taken || 'detected_only').toLowerCase();
  const src = String(alert.source || '').toLowerCase();
  if (status.includes('quarantined')) {
    return 'Action taken: File moved to quarantine';
  }
  if (status.includes('terminated')) {
    return 'Action taken: Process terminated';
  }
  if (status.includes('failed')) {
    return `Action attempted: ${alert.action_result || alert.response_status} — manual review needed`;
  }
  if (src === 'ml_anomaly') {
    return 'Recommended: Alert-only ML detection — inspect evidence or Quick Fix';
  }
  return 'Recommended: Detected only — review details or open Quick Fix';
}

function dismissRiskNotification(findingId) {
  if (!findingId) return;
  dismissedNotificationIds.add(findingId);
  try {
    sessionStorage.setItem('hids_dismissed_notifications', JSON.stringify(Array.from(dismissedNotificationIds).slice(-200)));
  } catch (_) {}
  const region = document.getElementById('risk-notifications-region');
  if (region) {
    const existing = region.querySelector(`[data-finding-id="${CSS.escape(String(findingId))}"]`);
    if (existing) existing.remove();
  }
}

function showRiskNotification(alert) {
  const region = document.getElementById('risk-notifications-region');
  if (!region || !alert) return;

  const findingId = getAlertId(alert);
  if (!findingId || dismissedNotificationIds.has(findingId)) return;
  if (region.querySelector(`[data-finding-id="${CSS.escape(String(findingId))}"]`)) return;

  // Cap stack cleanly to avoid overflowing screen on burst events
  while (region.children.length >= 4) {
    region.removeChild(region.lastElementChild);
  }

  const risk = getRisk(alert);
  const sevInfo = formatSeverityBadge(risk.severity);
  const targetName = alert.process_name || extractProcessName(alert.message) || alert.file_path || alert.process_path || 'Host Target';
  const sourceLabel = getDistinctSourceLabel(alert);
  const shortReason = getPlainLanguageExplanation(alert);
  const actionSummary = getAlertActionSummary(alert);

  const card = document.createElement('article');
  card.className = `risk-notification-card ${sevInfo.badgeClass}`;
  card.setAttribute('data-finding-id', findingId);
  card.setAttribute('role', 'alert');

  // Header row: Severity badge + Target + Dismiss
  const header = document.createElement('div');
  header.className = 'risk-notif-header';

  const leftTitle = document.createElement('div');
  leftTitle.className = 'risk-notif-title-group';
  const targetStrong = document.createElement('strong');
  targetStrong.className = 'risk-notif-target';
  targetStrong.textContent = targetName;
  targetStrong.title = alert.file_path || alert.process_path || targetName;
  leftTitle.append(buildSeverityBadgeElement(risk.severity), targetStrong);

  const dismissBtn = document.createElement('button');
  dismissBtn.type = 'button';
  dismissBtn.className = 'icon-button risk-notif-dismiss';
  dismissBtn.textContent = '×';
  dismissBtn.setAttribute('aria-label', `Dismiss risk alert for ${targetName}`);
  dismissBtn.title = 'Dismiss notification';
  dismissBtn.addEventListener('click', () => dismissRiskNotification(findingId));

  header.append(leftTitle, dismissBtn);

  // Meta row: Detection Source + PID/Score
  const meta = document.createElement('div');
  meta.className = 'risk-notif-meta';
  const srcSpan = document.createElement('span');
  srcSpan.className = 'source-tag';
  srcSpan.textContent = sourceLabel;
  const metaExtra = document.createElement('span');
  metaExtra.className = 'muted small';
  metaExtra.textContent = alert.pid ? `PID ${alert.pid} · Score ${risk.score}/100` : `Score ${risk.score}/100`;
  meta.append(srcSpan, metaExtra);

  // Reason + Action taken/recommended
  const reasonP = document.createElement('p');
  reasonP.className = 'risk-notif-reason';
  reasonP.textContent = shortReason.length > 170 ? `${shortReason.slice(0, 167)}...` : shortReason;

  const actionP = document.createElement('p');
  actionP.className = 'risk-notif-action-summary';
  actionP.textContent = actionSummary;

  // Buttons: View details, Quick Fix, Acknowledge
  const actionsRow = document.createElement('div');
  actionsRow.className = 'risk-notif-buttons';

  const detailsBtn = document.createElement('button');
  detailsBtn.type = 'button';
  detailsBtn.className = 'btn-secondary btn-sm';
  detailsBtn.textContent = 'View details';
  detailsBtn.addEventListener('click', () => showDetails(alert));

  const fixBtn = document.createElement('button');
  fixBtn.type = 'button';
  fixBtn.className = 'table-action-btn btn-fix';
  fixBtn.append(createSvgIcon('shield', 'btn-svg-icon', 13), document.createTextNode('Quick Fix'));
  fixBtn.addEventListener('click', () => openFixSystem(alert));

  const ackBtn = document.createElement('button');
  ackBtn.type = 'button';
  ackBtn.className = 'btn-secondary btn-sm';
  ackBtn.append(createSvgIcon('check', 'btn-svg-icon', 13), document.createTextNode('Acknowledge'));
  ackBtn.addEventListener('click', () => acknowledgeAlert(alert));

  actionsRow.append(detailsBtn, fixBtn, ackBtn);
  card.append(header, meta, reasonP, actionP, actionsRow);

  region.prepend(card);
}

function processIncomingAlertsForNotifications(alerts) {
  if (!Array.isArray(alerts)) return;
  let hasNewUnacknowledged = false;

  alerts.forEach(alert => {
    const fid = getAlertId(alert);
    if (!fid) return;
    const isAck = Boolean(alert.acknowledged || acknowledgedAlertIds.has(fid));

    if (!isInitialOverviewLoaded) {
      // Initial page load: record existing history without notifying or replaying sound
      notifiedAlertIds.add(fid);
      playedAlertSoundIds.add(fid);
      return;
    }

    if (!isAck && !notifiedAlertIds.has(fid)) {
      notifiedAlertIds.add(fid);
      if (!dismissedNotificationIds.has(fid)) {
        showRiskNotification(alert);
      }
    }

    if (!isAck && !playedAlertSoundIds.has(fid)) {
      playedAlertSoundIds.add(fid);
      hasNewUnacknowledged = true;
    }
  });

  if (hasNewUnacknowledged && isInitialOverviewLoaded) {
    playGentleAlertSound(false);
  }
  isInitialOverviewLoaded = true;
}

async function pollRecentAlertsForNotifications() {
  try {
    const res = await fetch('/api/alerts/recent?limit=15&unacknowledged_only=true');
    if (!res.ok) return;
    const data = await res.json();
    if (data && data.success && Array.isArray(data.alerts)) {
      processIncomingAlertsForNotifications(data.alerts);
    }
  } catch (_) {}
}

/* ==========================================================================
   Utility Helpers & Safe Escaping
   ========================================================================== */

function escapeHtml(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

/* ==========================================================================
   Navigation & View Routing Engine
   ========================================================================== */

const viewConfigs = {
  home: {
    title: 'Home',
    subtitle: 'Host activity and persisted security alerts',
    docTitle: 'HIDS Dashboard · Home',
    panelId: 'view-home',
    linkId: 'nav-link-home'
  },
  logs: {
    title: 'System Logs',
    subtitle: 'Tamper-evident audit ledger and persisted system events',
    docTitle: 'HIDS Dashboard · System Logs',
    panelId: 'view-logs',
    linkId: 'nav-link-logs'
  },
  permissions: {
    title: 'Permission Manager',
    subtitle: 'Detection toggles, response policy, quarantine, and manual actions',
    docTitle: 'HIDS Dashboard · Permission Manager',
    panelId: 'view-permissions',
    linkId: 'nav-link-permissions'
  }
};

function navigateTo(targetView, updateHash = true) {
  const normalized = String(targetView || '').toLowerCase().replace(/^#/, '').trim();
  const validKey = Object.prototype.hasOwnProperty.call(viewConfigs, normalized) ? normalized : 'home';
  activeView = validKey;
  const config = viewConfigs[validKey];

  if (updateHash && window.location.hash !== `#${validKey}`) {
    window.location.hash = validKey;
  }

  document.title = config.docTitle;
  const pageTitleEl = document.getElementById('page-title');
  const pageSubtitleEl = document.getElementById('page-subtitle');
  if (pageTitleEl) pageTitleEl.textContent = config.title;
  if (pageSubtitleEl) pageSubtitleEl.textContent = config.subtitle;

  Object.keys(viewConfigs).forEach(key => {
    const link = document.getElementById(viewConfigs[key].linkId);
    if (link) {
      if (key === validKey) {
        link.classList.add('active');
        link.setAttribute('aria-current', 'page');
      } else {
        link.classList.remove('active');
        link.removeAttribute('aria-current');
      }
    }
  });

  Object.keys(viewConfigs).forEach(key => {
    const panel = document.getElementById(viewConfigs[key].panelId);
    if (panel) {
      if (key === validKey) {
        panel.hidden = false;
        panel.removeAttribute('hidden');
      } else {
        panel.hidden = true;
        panel.setAttribute('hidden', '');
      }
    }
  });

  closeMobileDrawer();

  if (validKey === 'home') {
    requestAnimationFrame(() => {
      renderTimeline(homeHourlyTimeline);
    });
  } else if (validKey === 'logs') {
    fetchLogs(logsCurrentPage);
  } else if (validKey === 'permissions') {
    fetchPermissionPolicy();
    fetchQuarantineInventory();
    fetchWindowsSecuritySettings();
  }
}

function handleHashChange() {
  const hash = window.location.hash.replace(/^#/, '');
  navigateTo(hash, false);
}

/* ==========================================================================
   Sidebar Collapse & Mobile Drawer
   ========================================================================== */

const STORAGE_KEY_SIDEBAR_COLLAPSED = 'hids_sidebar_collapsed';

function setSidebarCollapsed(collapsed) {
  const sidebar = document.getElementById('sidebar-nav');
  const layout = document.getElementById('app-layout');
  const toggleBtn = document.getElementById('toggle-sidebar-btn');
  if (!sidebar || !layout || !toggleBtn) return;

  const labelSpan = toggleBtn.querySelector('.collapse-label');
  if (collapsed) {
    sidebar.classList.add('collapsed');
    layout.classList.add('sidebar-is-collapsed');
    toggleBtn.setAttribute('aria-expanded', 'false');
    toggleBtn.setAttribute('aria-label', 'Expand sidebar');
    toggleBtn.setAttribute('title', 'Expand sidebar');
    if (labelSpan) labelSpan.textContent = 'Expand';
    localStorage.setItem(STORAGE_KEY_SIDEBAR_COLLAPSED, 'true');
  } else {
    sidebar.classList.remove('collapsed');
    layout.classList.remove('sidebar-is-collapsed');
    toggleBtn.setAttribute('aria-expanded', 'true');
    toggleBtn.setAttribute('aria-label', 'Collapse sidebar');
    toggleBtn.setAttribute('title', 'Collapse sidebar');
    if (labelSpan) labelSpan.textContent = 'Collapse Menu';
    localStorage.setItem(STORAGE_KEY_SIDEBAR_COLLAPSED, 'false');
  }

  setTimeout(() => {
    if (activeView === 'home') {
      renderTimeline(homeHourlyTimeline);
    }
  }, 220);
}

function toggleSidebar() {
  const sidebar = document.getElementById('sidebar-nav');
  const isCurrentlyCollapsed = sidebar ? sidebar.classList.contains('collapsed') : false;
  setSidebarCollapsed(!isCurrentlyCollapsed);
}

function initSidebarState() {
  const saved = localStorage.getItem(STORAGE_KEY_SIDEBAR_COLLAPSED);
  setSidebarCollapsed(saved === 'true');
}

function openMobileDrawer() {
  const sidebar = document.getElementById('sidebar-nav');
  const backdrop = document.getElementById('nav-backdrop');
  if (sidebar && backdrop) {
    sidebar.classList.add('drawer-open');
    backdrop.hidden = false;
    backdrop.removeAttribute('hidden');
    document.body.classList.add('drawer-active');
  }
}

function closeMobileDrawer() {
  const sidebar = document.getElementById('sidebar-nav');
  const backdrop = document.getElementById('nav-backdrop');
  if (sidebar && backdrop) {
    sidebar.classList.remove('drawer-open');
    backdrop.hidden = true;
    backdrop.setAttribute('hidden', '');
    document.body.classList.remove('drawer-active');
  }
}

/* ==========================================================================
   Runtime Monitoring Status & Durable Home Overview Polling
   ========================================================================== */

function getHomeOverviewParams(page = 1) {
  const searchInput = document.getElementById('home-search-input');
  const timeFilter = document.getElementById('home-time-filter');
  const severityFilter = document.getElementById('home-severity-filter');
  const sourceFilter = document.getElementById('home-source-filter');
  const sortSelect = document.getElementById('home-sort-select');

  const params = new URLSearchParams();
  params.set('hours', '24');
  params.set('page', String(page));
  params.set('page_size', String(homePageSize));

  if (searchInput && searchInput.value.trim()) {
    params.set('q', searchInput.value.trim());
  }
  if (timeFilter && timeFilter.value && timeFilter.value !== 'all') {
    params.set('time_range', timeFilter.value);
  }
  if (severityFilter && severityFilter.value) {
    params.set('severity', severityFilter.value);
  }
  if (sourceFilter && sourceFilter.value) {
    params.set('detection_source', sourceFilter.value);
  }
  if (sortSelect && sortSelect.value) {
    const [sortBy, sortDir] = sortSelect.value.split(':');
    params.set('sort_by', sortBy || 'time');
    params.set('sort_dir', sortDir || 'desc');
  }
  if (homeIncludeCleared) {
    params.set('include_cleared', 'true');
  }

  return params;
}

async function loadStatus() {
  try {
    const response = await fetch('/api/status?limit=1');
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const data = await response.json();
    currentStatusData = data;

    // Single Monitoring Header update
    const isMonitoring = Boolean(data.monitoring);
    const statusText = isMonitoring ? 'Active' : 'Inactive';
    const statusClass = `status-indicator ${isMonitoring ? 'is-active' : 'is-inactive'}`;

    const mainStatusEl = document.getElementById('monitoring-status');
    if (mainStatusEl) {
      mainStatusEl.textContent = statusText;
      mainStatusEl.className = statusClass;
    }

    const watchPathsEl = document.getElementById('watch-paths');
    if (watchPathsEl) {
      const formatted = (data.paths || 'Not configured').replace(/\n/g, '; ');
      watchPathsEl.textContent = formatted;
      watchPathsEl.title = formatted;
    }

    const startBtn = document.getElementById('start-btn');
    const stopBtn = document.getElementById('stop-btn');
    if (startBtn) startBtn.disabled = isMonitoring;
    if (stopBtn) stopBtn.disabled = !isMonitoring;

    if (data.readiness_summary) {
      updateReadinessChip(data.readiness_summary);
    }

    // Update System Logs ledger metadata (inside expandable details)
    const components = data.components || {};
    const logsIntegrityEl = document.getElementById('logs-ledger-integrity');
    if (logsIntegrityEl) {
      logsIntegrityEl.textContent = components.audit_ledger_valid ? 'Active (HMAC Verified)' : 'Compromised / Fail-Closed';
      logsIntegrityEl.className = `metric-value ${components.audit_ledger_valid ? 'text-healthy' : 'text-critical'}`;
    }
    const logsModeEl = document.getElementById('logs-ledger-mode');
    if (logsModeEl) {
      logsModeEl.textContent = components.ledger_security_mode || 'windows_enforced';
    }
    const logsProtEl = document.getElementById('logs-ledger-protection');
    if (logsProtEl) {
      if (components.dpapi_active) {
        logsProtEl.textContent = components.key_acl_protected ? 'DPAPI & ACL Protected' : 'DPAPI Protected (ACL unverified)';
      } else {
        logsProtEl.textContent = 'Portable Mode';
      }
    }
    const logsRecordsEl = document.getElementById('logs-ledger-records');
    if (logsRecordsEl) {
      logsRecordsEl.textContent = `${components.ledger_records || 0} records committed`;
    }
  } catch (error) {
    console.error('Failed to load status:', error);
  }
}

async function loadHomeOverview(pageOverride = null) {
  if (pageOverride !== null) {
    homeCurrentPage = Math.max(1, pageOverride);
  }
  const errorBanner = document.getElementById('home-db-error-banner');
  const errorText = document.getElementById('home-db-error-text');
  const clearedNotice = document.getElementById('home-cleared-notice');

  try {
    const params = getHomeOverviewParams(homeCurrentPage);
    const response = await fetch(`/api/overview?${params.toString()}`);
    const data = await response.json().catch(() => ({}));
    if (!response.ok || !data.success) {
      throw new Error(data.error || `Overview API returned HTTP ${response.status}`);
    }

    if (errorBanner) {
      errorBanner.hidden = true;
      errorBanner.setAttribute('hidden', '');
    }

    if (clearedNotice) {
      const showClearedBanner = Boolean(data.cleared_in_session && !homeIncludeCleared);
      clearedNotice.hidden = !showClearedBanner;
      if (showClearedBanner) clearedNotice.removeAttribute('hidden');
      else clearedNotice.setAttribute('hidden', '');
    }

    // 1. Durable Totals from Database
    const totals = data.totals || {};
    const cardTotalAlerts = document.getElementById('card-total-alerts');
    if (cardTotalAlerts) cardTotalAlerts.textContent = String(totals.total_alerts ?? 0);

    const highCritCount = totals.high_critical_count ?? 0;
    const cardHighCrit = document.getElementById('card-high-critical');
    if (cardHighCrit) {
      cardHighCrit.textContent = String(highCritCount);
      cardHighCrit.className = `kpi-value ${highCritCount > 0 ? 'text-critical' : 'text-healthy'}`;
    }

    const cardUnack = document.getElementById('card-unacknowledged');
    if (cardUnack) cardUnack.textContent = String(totals.unacknowledged_count ?? 0);

    // 2. Durable 24h Hourly Timeline
    homeHourlyTimeline = data.hourly_timeline || [];
    if (activeView === 'home') {
      renderTimeline(homeHourlyTimeline);
    }

    // 3. Paginated / Filtered Alerts Table
    currentAlerts = data.alerts || [];
    const pg = data.pagination || {};
    homeTotalCount = pg.total_count ?? currentAlerts.length;
    homeCurrentPage = pg.page ?? homeCurrentPage;
    homeTotalPages = pg.total_pages ?? 1;

    // Process notifications & optional sound (only after initial load)
    processIncomingAlertsForNotifications(currentAlerts);

    renderAlerts(currentAlerts);
    updateHomePaginationUI();
  } catch (err) {
    console.error('Failed to load durable Home overview:', err);
    if (errorBanner) {
      errorBanner.hidden = false;
      errorBanner.removeAttribute('hidden');
      if (errorText) errorText.textContent = err.message || 'Unable to reach persisted database overview.';
    }
    const tableBody = document.getElementById('activity-table-body');
    if (tableBody && !currentAlerts.length) {
      tableBody.innerHTML = '<tr><td colspan="8" class="empty-state">Unable to load persisted alerts from database.</td></tr>';
    }
  }
}

function updateHomePaginationUI() {
  const rangeText = document.getElementById('home-range-text');
  const pageIndicator = document.getElementById('home-page-indicator');
  const prevBtn = document.getElementById('home-prev-page-btn');
  const nextBtn = document.getElementById('home-next-page-btn');

  if (rangeText) {
    if (homeTotalCount === 0) {
      rangeText.textContent = 'Showing 0–0 of 0 alerts';
    } else {
      const start = (homeCurrentPage - 1) * homePageSize + 1;
      const end = Math.min(homeCurrentPage * homePageSize, homeTotalCount);
      rangeText.textContent = `Showing ${start}–${end} of ${homeTotalCount.toLocaleString()} alerts`;
    }
  }
  if (pageIndicator) {
    pageIndicator.textContent = `Page ${homeCurrentPage} of ${homeTotalPages}`;
  }
  if (prevBtn) prevBtn.disabled = homeCurrentPage <= 1;
  if (nextBtn) nextBtn.disabled = homeCurrentPage >= homeTotalPages;
}

/* ==========================================================================
   Alert Table & Evidence Detail Panel
   ========================================================================== */

function getRisk(alert) {
  const score = Number(alert.risk_score) || 0;
  const severity = alert.severity || (score >= 80 ? 'Critical' : score >= 60 ? 'High' : score >= 30 ? 'Medium' : 'Low');
  return {
    score,
    severity,
    color: score === 0 && alert.alert_type === 'Info' ? riskColors.Info : riskColors[severity] || riskColors.Info
  };
}

function renderAlerts(alerts) {
  const tableBody = document.getElementById('activity-table-body');
  if (!tableBody) return;
  const countEl = document.getElementById('alert-count');
  if (countEl) {
    countEl.textContent = `${homeTotalCount.toLocaleString()} ${homeTotalCount === 1 ? 'alert' : 'alerts'}`;
  }
  tableBody.replaceChildren();

  if (!alerts.length) {
    const row = document.createElement('tr');
    const cell = document.createElement('td');
    cell.colSpan = 8;
    cell.className = 'empty-state';
    cell.textContent = 'No security alerts match the current view.';
    row.appendChild(cell);
    tableBody.appendChild(row);
    return;
  }

  alerts.forEach(alert => {
    const row = document.createElement('tr');
    row.className = 'alert-row';
    row.tabIndex = 0;
    row.setAttribute('role', 'row');

    const findingId = getAlertId(alert);
    const isAcknowledged = Boolean(alert.acknowledged || acknowledgedAlertIds.has(findingId));
    if (isAcknowledged) {
      row.classList.add('alert-acknowledged');
    }

    const risk = getRisk(alert);
    const detectorSource = getDistinctSourceLabel(alert);
    const targetProcess = alert.process_name || extractProcessName(alert.message) || alert.process_path || alert.file_path || 'System';

    // 1. Timestamp
    const tdTime = document.createElement('td');
    let timeDisplay = alert.timestamp || '—';
    try {
      const dt = alert.timestamp_epoch ? new Date(alert.timestamp_epoch * 1000) : new Date(alert.timestamp || '');
      if (!Number.isNaN(dt.getTime())) {
        timeDisplay = dt.toLocaleDateString() + ' ' + dt.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
      }
    } catch (_) {}
    tdTime.textContent = timeDisplay;
    tdTime.title = alert.timestamp || '';
    row.appendChild(tdTime);

    // 2. Severity Badge (Monochrome SVG + text + border weight)
    const tdSev = document.createElement('td');
    tdSev.appendChild(buildSeverityBadgeElement(risk.severity));
    row.appendChild(tdSev);

    // 3. Source / Detector
    const tdSource = document.createElement('td');
    tdSource.className = 'source-cell';
    const sourceBadge = document.createElement('span');
    sourceBadge.className = 'source-tag';
    sourceBadge.textContent = detectorSource;
    tdSource.appendChild(sourceBadge);
    row.appendChild(tdSource);

    // 4. Affected Process / File
    const tdTarget = document.createElement('td');
    tdTarget.className = 'target-cell';
    tdTarget.textContent = targetProcess;
    tdTarget.title = alert.process_path || alert.file_path || targetProcess;
    row.appendChild(tdTarget);

    // 5. PID
    const tdPid = document.createElement('td');
    tdPid.textContent = alert.pid !== null && alert.pid !== undefined ? String(alert.pid) : '—';
    row.appendChild(tdPid);

    // 6. Risk Score
    const tdScore = document.createElement('td');
    tdScore.textContent = `${risk.score}/100`;
    row.appendChild(tdScore);

    // 7. Response Status
    const tdStatus = document.createElement('td');
    const statusPill = document.createElement('span');
    const respStatus = alert.response_status || alert.action_taken || 'detected_only';
    statusPill.className = `response-status-pill status-${respStatus.toLowerCase().replace(/[^a-z0-9]/g, '-')}`;
    statusPill.textContent = respStatus;
    tdStatus.appendChild(statusPill);
    row.appendChild(tdStatus);

    // 8. Actions
    const tdActions = document.createElement('td');
    tdActions.className = 'table-actions-cell';

    const detailsBtn = document.createElement('button');
    detailsBtn.type = 'button';
    detailsBtn.className = 'table-action-btn btn-secondary';
    detailsBtn.textContent = 'Details';
    detailsBtn.setAttribute('aria-label', `View details for ${targetProcess}`);
    detailsBtn.addEventListener('click', e => {
      e.stopPropagation();
      showDetails(alert);
    });

    const fixBtn = document.createElement('button');
    fixBtn.type = 'button';
    fixBtn.className = 'table-action-btn btn-fix';
    fixBtn.append(createSvgIcon('shield', 'btn-svg-icon', 13), document.createTextNode('Quick Fix'));
    fixBtn.setAttribute('aria-label', `Open Quick Fix guidance for ${targetProcess}`);
    fixBtn.addEventListener('click', e => {
      e.stopPropagation();
      openFixSystem(alert);
    });

    const ackBtn = document.createElement('button');
    ackBtn.type = 'button';
    ackBtn.className = `table-action-btn ${isAcknowledged ? 'btn-acknowledged' : 'btn-secondary'}`;
    if (isAcknowledged) {
      ackBtn.append(createSvgIcon('check', 'btn-svg-icon', 13), document.createTextNode('Read'));
      ackBtn.disabled = true;
    } else {
      ackBtn.textContent = 'Acknowledge';
    }
    ackBtn.setAttribute('aria-label', isAcknowledged ? 'Alert acknowledged' : `Acknowledge alert for ${targetProcess}`);
    ackBtn.addEventListener('click', e => {
      e.stopPropagation();
      if (!isAcknowledged) acknowledgeAlert(alert);
    });

    tdActions.append(detailsBtn, fixBtn, ackBtn);
    row.appendChild(tdActions);

    row.addEventListener('click', () => showDetails(alert));
    row.addEventListener('keydown', event => {
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        showDetails(alert);
      }
    });

    tableBody.appendChild(row);
  });
}

function extractProcessName(message = '') {
  const match = message.match(/SUSPICIOUS PROCESS:\s*([^\s(]+)/i) || message.match(/SUSPICIOUS FILE [^:]+:\s*([^ ]+)/i);
  return match ? match[1].split(/[\\/]/).pop() : '';
}

function showDetails(alert) {
  selectedAlertForDetails = alert;
  const sidebar = document.getElementById('details-sidebar');
  const backdrop = document.getElementById('details-backdrop');
  const content = document.getElementById('detail-content');
  if (!sidebar || !backdrop || !content) return;

  const risk = getRisk(alert);
  const titleEl = document.getElementById('detail-title');
  if (titleEl) {
    titleEl.textContent = alert.process_name || extractProcessName(alert.message) || alert.process_path || alert.file_path || 'Security alert';
  }
  content.replaceChildren();

  // 1. Plain-Language Explanation
  const whyBox = document.createElement('div');
  whyBox.className = 'detail-why-box';
  const whyHeader = document.createElement('div');
  whyHeader.className = 'why-header';
  const whyTitle = document.createElement('strong');
  whyTitle.textContent = 'Why was this alert triggered?';
  whyHeader.append(createSvgIcon('lightbulb', 'btn-svg-icon', 15), whyTitle);
  const whyText = document.createElement('p');
  whyText.className = 'why-text';
  whyText.textContent = getPlainLanguageExplanation(alert);
  whyBox.append(whyHeader, whyText);
  content.appendChild(whyBox);

  // 2. Risk & Severity Badge
  const sevInfo = formatSeverityBadge(risk.severity);
  const riskPanel = document.createElement('div');
  riskPanel.className = `detail-risk ${sevInfo.badgeClass}`;
  riskPanel.append(
    createSvgIcon(sevInfo.iconName, 'sev-svg-icon', 15),
    document.createTextNode(`${sevInfo.label} · Risk Score: ${risk.score}/100`)
  );
  content.appendChild(riskPanel);

  // 3. Rule / Model Evidence Card (Prominent Evidence Summary)
  const ev = alert.evidence || {};
  const matchedYara = (alert.yara_rules && alert.yara_rules.length)
    ? alert.yara_rules
    : (Array.isArray(ev.matched_yara_rules) ? ev.matched_yara_rules : []);
  const ruleMetaList = Array.isArray(ev.rule_metadata) ? ev.rule_metadata : [];
  const scoreVal = ev.score !== undefined ? ev.score : alert.risk_score;
  const threshVal = ev.threshold !== undefined ? ev.threshold : (alert.source === 'ml_anomaly' ? '0.65' : null);
  const findingId = getAlertId(alert);
  const isAck = Boolean(alert.acknowledged || acknowledgedAlertIds.has(findingId));

  const fields = [
    ['Finding ID', alert.finding_id || alert.event_id],
    ['Timestamp', alert.timestamp],
    ['Detection Source', getDistinctSourceLabel(alert)],
    ['Rule / Model Version', alert.rule_or_model_version || alert.rule_or_detector_version || 'unknown'],
    ['Matched YARA Rule(s)', matchedYara.length ? matchedYara.join(', ') : null],
    ['Rule Details', ruleMetaList.length ? ruleMetaList.map(m => `${m.rule || 'rule'} (v${m.version || '1.0'}: ${m.description || m.category || 'match'})`).join('; ') : null],
    ['IOC Threat Name', ev.hash_ioc?.threat_name || null],
    ['Model / Risk Score', scoreVal !== undefined && scoreVal !== null ? String(scoreVal) : null],
    ['Detection Threshold', threshVal !== null ? String(threshVal) : null],
    ['Confidence', alert.confidence !== undefined ? `${Math.round(Number(alert.confidence) * 100)}%` : null],
    ['Affected Target', alert.process_name || alert.file_path || extractProcessName(alert.message) || 'System'],
    ['File SHA-256 Hash', alert.sha256 || ev.sha256 || ev.file_hash || null],
    ['PID', alert.pid],
    ['Parent PID', alert.parent_pid],
    ['Executable / File Path', alert.process_path || alert.file_path || ev.file_path || null],
    ['Command Line', alert.command_line || null],
    ['Response Result', alert.action_result || alert.action_taken || alert.response_status || 'detected_only'],
    ['Acknowledgement', isAck ? 'Acknowledged / Read' : 'Unacknowledged'],
  ];

  fields.forEach(([label, value]) => {
    if (value !== null && value !== undefined && value !== '') {
      const section = document.createElement('section');
      section.className = 'detail-field';
      const heading = document.createElement('h3');
      heading.textContent = label;
      const text = document.createElement('p');
      text.textContent = String(value);
      section.append(heading, text);
      content.appendChild(section);
    }
  });

  const respRationale = ev.response_policy?.rationale ||
    (alert.source === 'ml_anomaly'
      ? 'Automated containment prohibited for standalone ML anomaly detections (alert-only policy).'
      : alert.action_taken === 'Detected' || alert.response_status === 'detected_only'
      ? 'Alert-only policy enforced: Automated process termination is disabled by default.'
      : 'Policy action evaluated by HIDS containment rules.');

  addDetailField(content, 'Response Policy Rationale', respRationale);

  if (ev && Object.keys(ev).length) {
    addDetailField(content, 'Observed Evidence Payload', JSON.stringify(ev, null, 2));
  }

  // Action buttons
  const ackBtn = document.getElementById('detail-ack-btn');
  if (ackBtn) {
    ackBtn.replaceChildren(
      createSvgIcon('check', 'btn-svg-icon', 14),
      document.createTextNode(isAck ? 'Acknowledged' : 'Mark Acknowledged')
    );
    ackBtn.disabled = isAck;
    ackBtn.onclick = () => {
      acknowledgeAlert(alert);
    };
  }

  const fixBtn = document.getElementById('detail-fix-system-btn');
  if (fixBtn) {
    fixBtn.onclick = () => {
      closeDetails();
      openFixSystem(alert);
    };
  }

  const termBtn = document.getElementById('detail-term-btn');
  if (termBtn) {
    if (alert.pid) {
      termBtn.hidden = false;
      termBtn.onclick = () => {
        closeDetails();
        openActionConfirmModal({
          actionType: 'terminate',
          title: 'Authorize Process Termination',
          target: `${alert.process_name || extractProcessName(alert.message) || 'Process'} (PID: ${alert.pid})`,
          reversibility: 'irreversible',
          effectDescription: `Sends termination signal to process "${alert.process_name || 'process'}" (PID ${alert.pid}) after revalidating process creation timestamp and executable path. This action is IRREVERSIBLE.`,
          pid: alert.pid,
          findingId: findingId,
          processName: alert.process_name || extractProcessName(alert.message)
        });
      };
    } else {
      termBtn.hidden = true;
    }
  }

  const viewLogsBtn = document.getElementById('detail-view-logs-btn');
  if (viewLogsBtn) {
    viewLogsBtn.onclick = () => {
      closeDetails();
      navigateTo('logs', true);
      const searchInput = document.getElementById('logs-search-input');
      if (searchInput) {
        searchInput.value = alert.finding_id || alert.event_id || alert.process_name || alert.file_path || '';
      }
      fetchLogs(1);
    };
  }

  const managePermBtn = document.getElementById('detail-manage-perm-btn');
  if (managePermBtn) {
    if (alert.pid || alert.process_name) {
      managePermBtn.hidden = false;
      managePermBtn.onclick = () => {
        closeDetails();
        navigateTo('permissions', true);
        const pidInput = document.getElementById('perm-manual-pid-input');
        const nameInput = document.getElementById('perm-manual-name-input');
        const justInput = document.getElementById('perm-manual-just-input');
        if (pidInput) pidInput.value = alert.pid || '';
        if (nameInput) nameInput.value = alert.process_name || extractProcessName(alert.message) || '';
        if (justInput) justInput.value = `Containment investigation for finding ${findingId}`;
      };
    } else {
      managePermBtn.hidden = true;
    }
  }

  sidebar.classList.add('open');
  sidebar.setAttribute('aria-hidden', 'false');
  backdrop.hidden = false;
  backdrop.removeAttribute('hidden');
}

function addDetailField(parent, label, value) {
  const section = document.createElement('section');
  section.className = 'detail-field';
  const heading = document.createElement('h3');
  heading.textContent = label;
  const text = document.createElement('pre');
  text.textContent = String(value);
  section.append(heading, text);
  parent.appendChild(section);
}

function closeDetails() {
  const sidebar = document.getElementById('details-sidebar');
  const backdrop = document.getElementById('details-backdrop');
  if (sidebar && backdrop) {
    sidebar.classList.remove('open');
    sidebar.setAttribute('aria-hidden', 'true');
    backdrop.hidden = true;
    backdrop.setAttribute('hidden', '');
  }
}

/* ==========================================================================
   Quick Fix Guidance Drawer Engine
   ========================================================================== */

async function openFixSystem(alert) {
  if (!alert) return;

  const drawer = document.getElementById('fix-system-drawer');
  const backdrop = document.getElementById('fix-system-backdrop');
  if (!drawer || !backdrop) return;

  closeDetails();

  const risk = getRisk(alert);
  const targetName = alert.process_name || extractProcessName(alert.message) || alert.process_path || alert.file_path || 'Target';
  const targetPath = alert.file_path || alert.process_path || alert.evidence?.file_path || '';
  const findingId = getAlertId(alert);

  document.getElementById('fix-target-name').textContent = targetName;
  const targetDetailEl = document.getElementById('fix-target-detail');
  if (targetDetailEl) {
    const parts = [];
    if (alert.pid) parts.push(`PID: ${alert.pid}`);
    if (targetPath) parts.push(`Path: ${targetPath}`);
    if (alert.sha256) parts.push(`SHA-256: ${alert.sha256.substring(0, 16)}...`);
    if (parts.length) {
      targetDetailEl.textContent = parts.join(' | ');
      targetDetailEl.hidden = false;
    } else {
      targetDetailEl.hidden = true;
    }
  }

  const sevBadge = document.getElementById('fix-severity-badge');
  if (sevBadge) {
    const sevInfo = formatSeverityBadge(risk.severity);
    sevBadge.className = `risk-badge ${sevInfo.badgeClass}`;
    sevBadge.replaceChildren(createSvgIcon(sevInfo.iconName, 'sev-svg-icon', 12), document.createTextNode(sevInfo.label));
  }
  document.getElementById('fix-risk-score').textContent = String(risk.score);
  document.getElementById('fix-explanation').textContent = 'Generating targeted investigation & remediation steps...';
  document.getElementById('fix-steps-list').replaceChildren();

  const recBox = document.getElementById('fix-recommended-actions-box');
  if (recBox) recBox.hidden = true;

  drawer.classList.add('open');
  drawer.setAttribute('aria-hidden', 'false');
  backdrop.hidden = false;
  backdrop.removeAttribute('hidden');

  try {
    let guidance = null;
    if (findingId) {
      const resp = await fetch(`/api/guidance/${encodeURIComponent(findingId)}`);
      if (resp.ok) {
        guidance = await resp.json();
      }
    }

    if (!guidance) {
      const resp = await fetch('/api/guidance', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(alert)
      });
      if (resp.ok) {
        guidance = await resp.json();
      }
    }

    renderFixSystemGuidance(guidance || createClientFallbackGuidance(alert, risk), alert);
  } catch (err) {
    console.warn('Backend guidance fetch failed; rendering grounded client guidance', err);
    renderFixSystemGuidance(createClientFallbackGuidance(alert, risk), alert);
  }
}

function closeFixSystem() {
  const drawer = document.getElementById('fix-system-drawer');
  const backdrop = document.getElementById('fix-system-backdrop');
  if (drawer && backdrop) {
    drawer.classList.remove('open');
    drawer.setAttribute('aria-hidden', 'true');
    backdrop.hidden = true;
    backdrop.setAttribute('hidden', '');
  }
}

function renderFixSystemGuidance(guidance, sourceAlert = null) {
  if (!guidance) return;

  const explEl = document.getElementById('fix-explanation');
  if (explEl) explEl.textContent = guidance.why_flagged || guidance.explanation || 'No detailed explanation available.';

  const rationaleEl = document.getElementById('fix-policy-rationale');
  if (rationaleEl) rationaleEl.textContent = guidance.response_policy_rationale || 'Policy evaluation details recorded in finding.';

  // Telemetry gaps
  const gapsBox = document.getElementById('fix-telemetry-gaps-box');
  const gapsList = document.getElementById('fix-telemetry-gaps-list');
  if (gapsBox && gapsList) {
    const limitations = guidance.telemetry_limitations || [];
    if (limitations.length > 0) {
      gapsBox.hidden = false;
      gapsBox.removeAttribute('hidden');
      gapsList.replaceChildren();
      limitations.forEach(lim => {
        const li = document.createElement('li');
        li.textContent = String(lim);
        gapsList.appendChild(li);
      });
    } else {
      gapsBox.hidden = true;
      gapsBox.setAttribute('hidden', '');
    }
  }

  // Specific Recommended Containment Actions (Require explicit confirmation modal)
  const recBox = document.getElementById('fix-recommended-actions-box');
  const recList = document.getElementById('fix-recommended-actions-list');
  if (recBox && recList) {
    const recActions = guidance.recommended_actions || [];
    recList.replaceChildren();
    if (recActions.length > 0) {
      recBox.hidden = false;
      recBox.removeAttribute('hidden');
      recActions.forEach(act => {
        const card = document.createElement('div');
        card.className = 'rec-action-card';

        const infoCol = document.createElement('div');
        infoCol.className = 'rec-action-info';

        const titleRow = document.createElement('div');
        titleRow.className = 'rec-action-title-row';
        const strong = document.createElement('strong');
        strong.textContent = act.label || 'Host Action';
        const revPill = document.createElement('span');
        revPill.className = `reversibility-pill ${act.reversibility === 'reversible' ? 'reversibility-reversible' : 'reversibility-irreversible'}`;
        revPill.textContent = act.reversibility === 'reversible' ? 'Reversible' : 'Irreversible';
        titleRow.append(strong, revPill);

        const targetP = document.createElement('p');
        targetP.className = 'rec-action-target monospace small';
        targetP.textContent = `Exact Target: ${act.target || '—'}`;

        const effP = document.createElement('p');
        effP.className = 'muted small';
        effP.textContent = act.expected_effect || '';

        infoCol.append(titleRow, targetP, effP);

        const execBtn = document.createElement('button');
        execBtn.type = 'button';
        execBtn.className = act.action_type === 'terminate' ? 'btn-danger-magenta btn-sm' : 'btn-primary-magenta btn-sm';
        execBtn.textContent = `${act.label || 'Review'}…`;
        execBtn.addEventListener('click', () => {
          closeFixSystem();
          openActionConfirmModal({
            actionType: act.action_type,
            title: `Confirm ${act.label || 'Host Action'}`,
            target: act.target,
            reversibility: act.reversibility || 'irreversible',
            effectDescription: act.expected_effect || '',
            filePath: act.file_path,
            sha256: act.sha256,
            pid: act.pid,
            processName: act.process_name,
            findingId: act.finding_id || (sourceAlert ? getAlertId(sourceAlert) : null)
          });
        });

        card.append(infoCol, execBtn);
        recList.appendChild(card);
      });
    } else {
      recBox.hidden = true;
      recBox.setAttribute('hidden', '');
    }
  }

  // Ordered Remediation & Verification Steps
  const stepsList = document.getElementById('fix-steps-list');
  if (!stepsList) return;
  stepsList.replaceChildren();

  const steps = guidance.steps || [];
  if (!steps.length) {
    const emptyNotice = document.createElement('p');
    emptyNotice.className = 'muted';
    emptyNotice.textContent = 'No specific remediation steps required for this finding.';
    stepsList.appendChild(emptyNotice);
    return;
  }

  steps.forEach(step => {
    const stepCard = document.createElement('div');
    stepCard.className = `step-card risk-level-${(step.risk_level || 'low').toLowerCase()}`;

    const stepHeader = document.createElement('div');
    stepHeader.className = 'step-header';

    const titleArea = document.createElement('div');
    titleArea.className = 'step-title-area';

    const numBadge = document.createElement('span');
    numBadge.className = 'step-number';
    numBadge.textContent = String(step.step_number || '•');

    const titleText = document.createElement('h4');
    titleText.className = 'step-title';
    titleText.textContent = step.title;

    titleArea.append(numBadge, titleText);

    const badgesArea = document.createElement('div');
    badgesArea.className = 'step-badges';

    const catBadge = document.createElement('span');
    catBadge.className = `step-cat-badge cat-${(step.category || 'investigation').toLowerCase()}`;
    catBadge.textContent = step.category || 'Investigation';

    const riskBadge = document.createElement('span');
    riskBadge.className = `step-risk-badge risk-${(step.risk_level || 'low').toLowerCase()}`;
    riskBadge.textContent = `${step.risk_level || 'Low'} Risk`;

    badgesArea.append(catBadge, riskBadge);
    stepHeader.append(titleArea, badgesArea);
    stepCard.appendChild(stepHeader);

    const descP = document.createElement('p');
    descP.className = 'step-desc';
    descP.textContent = step.description;
    stepCard.appendChild(descP);

    if (step.expected_effect) {
      const effectDiv = document.createElement('div');
      effectDiv.className = 'step-effect-box';
      const effLabel = document.createElement('span');
      effLabel.className = 'effect-label';
      effLabel.textContent = 'Expected Effect: ';
      effectDiv.append(effLabel, document.createTextNode(step.expected_effect));
      stepCard.appendChild(effectDiv);
    }

    if (step.windows_settings_path) {
      const settingsBox = document.createElement('div');
      settingsBox.className = 'step-settings-box';
      const setLabel = document.createElement('span');
      setLabel.className = 'settings-icon';
      setLabel.textContent = 'Windows Settings Destination: ';
      const setPath = document.createElement('code');
      setPath.className = 'settings-path';
      setPath.textContent = step.windows_settings_path;
      settingsBox.append(setLabel, setPath);
      stepCard.appendChild(settingsBox);
    }

    if (step.command) {
      const cmdBox = document.createElement('div');
      cmdBox.className = 'step-command-box';

      const codeEl = document.createElement('code');
      codeEl.className = 'step-code';
      codeEl.textContent = step.command;

      const copyBtn = document.createElement('button');
      copyBtn.className = 'copy-cmd-btn';
      copyBtn.type = 'button';
      copyBtn.append(createSvgIcon('copy', 'btn-svg-icon', 13), document.createTextNode('Copy'));
      copyBtn.setAttribute('aria-label', `Copy command for step: ${step.title}`);

      copyBtn.addEventListener('click', async () => {
        try {
          await navigator.clipboard.writeText(step.command);
          copyBtn.replaceChildren(createSvgIcon('check', 'btn-svg-icon', 13), document.createTextNode('Copied'));
          copyBtn.classList.add('copied');
          setTimeout(() => {
            copyBtn.replaceChildren(createSvgIcon('copy', 'btn-svg-icon', 13), document.createTextNode('Copy'));
            copyBtn.classList.remove('copied');
          }, 2000);
        } catch (copyErr) {
          window.prompt('Copy command to clipboard (Ctrl+C):', step.command);
        }
      });

      cmdBox.append(codeEl, copyBtn);
      stepCard.appendChild(cmdBox);
    }

    stepsList.appendChild(stepCard);
  });
}

function createClientFallbackGuidance(alert, risk) {
  const targetName = alert.process_name || extractProcessName(alert.message) || alert.process_path || 'process';
  const pidStr = alert.pid ? String(alert.pid) : '<PID>';
  return {
    explanation: `HIDS recorded suspicious behavior or rule matches involving '${targetName}'. Review the evidence before taking containment action.`,
    response_policy_rationale: 'Alert-only policy active. Automated process termination is disabled by default.',
    telemetry_limitations: alert.data_availability?.connections?.startsWith('UNAVAILABLE')
      ? ['Network socket table query was unavailable at detection time.']
      : [],
    recommended_actions: [],
    steps: [
      {
        step_number: 1,
        title: 'Verify Process Existence & Integrity',
        description: `Check whether process ${targetName} (PID ${pidStr}) is running and verify its binary location.`,
        category: 'investigation',
        risk_level: 'Low',
        expected_effect: 'Outputs process status and executable location without modifying system state.',
        command: `Get-Process -Id ${pidStr} -ErrorAction SilentlyContinue | Select-Object Id, ProcessName, Path`
      },
      {
        step_number: 2,
        title: 'Inspect Authenticode Digital Signature',
        description: 'Verify if the binary is legitimately signed by Microsoft or an authorized software publisher.',
        category: 'investigation',
        risk_level: 'Low',
        expected_effect: 'Displays Authenticode verification status (Valid, Unknown, HashMismatch).',
        command: `Get-AuthenticodeSignature -FilePath "${alert.process_path || alert.file_path || targetName}"`
      },
      {
        step_number: 3,
        title: 'Run Endpoint Security Scan',
        description: 'Execute a full endpoint scan using Windows Security to detect related artifacts.',
        category: 'settings',
        risk_level: 'Low',
        expected_effect: 'Initiates a background malware scan across local storage.',
        windows_settings_path: 'Windows Security > Virus & threat protection > Full scan'
      }
    ]
  };
}

/* ==========================================================================
   24-Hour Persistent Timeline Chart (White & Magenta Theme)
   ========================================================================== */

function prepareCanvas(canvas) {
  const ctx = canvas.getContext('2d');
  const ratio = window.devicePixelRatio || 1;
  const width = canvas.clientWidth || 300;
  const height = canvas.clientHeight || 200;
  canvas.width = width * ratio;
  canvas.height = height * ratio;
  ctx.scale(ratio, ratio);
  return ctx;
}

function renderTimeline(timelineInput) {
  const canvas = document.getElementById('timeline-chart');
  const emptyStateEl = document.getElementById('timeline-empty-state');
  if (!canvas || canvas.clientWidth === 0) return;
  const ctx = prepareCanvas(canvas);

  const width = canvas.clientWidth;
  const height = canvas.clientHeight;
  let buckets = [];
  let labels = [];

  if (Array.isArray(timelineInput) && timelineInput.length > 0 && Object.prototype.hasOwnProperty.call(timelineInput[0], 'hour_start')) {
    buckets = timelineInput.map(item => Number(item.count || 0));
    labels = timelineInput.map(item => {
      const d = new Date(item.hour_start);
      if (!Number.isNaN(d.getTime())) {
        return `${String(d.getHours()).padStart(2, '0')}:00`;
      }
      return String(item.hour_start).slice(11, 16) || '00:00';
    });
  } else {
    const alerts = Array.isArray(timelineInput) ? timelineInput : [];
    const now = new Date();
    const start = new Date(now);
    start.setMinutes(0, 0, 0);
    start.setHours(start.getHours() - 23);
    buckets = Array(24).fill(0);
    alerts.forEach(alert => {
      const timestamp = new Date((alert.timestamp || '').replace(' ', 'T'));
      const index = Math.floor((timestamp - start) / 3600000);
      if (!Number.isNaN(timestamp.getTime()) && index >= 0 && index < 24) {
        buckets[index] += 1;
      }
    });
    for (let i = 0; i < 24; i++) {
      labels.push(`${String((start.getHours() + i) % 24).padStart(2, '0')}:00`);
    }
  }

  const totalInTimeline = buckets.reduce((a, b) => a + b, 0);
  if (emptyStateEl) {
    emptyStateEl.textContent = 'No detections yet.';
    emptyStateEl.hidden = (totalInTimeline > 0);
  }

  ctx.clearRect(0, 0, width, height);
  if (totalInTimeline === 0 || buckets.length < 2) {
    return;
  }

  const pad = { top: 18, right: 16, bottom: 30, left: 36 };
  const chartWidth = Math.max(10, width - pad.left - pad.right);
  const chartHeight = Math.max(10, height - pad.top - pad.bottom);
  const maxValue = Math.max(4, Math.ceil(Math.max(...buckets) / 4) * 4);

  ctx.font = '10px Inter, "Segoe UI", Arial';
  ctx.textAlign = 'right';
  for (let line = 0; line <= 4; line += 1) {
    const y = pad.top + (chartHeight * line) / 4;
    ctx.strokeStyle = '#eaddec';
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(pad.left, y);
    ctx.lineTo(width - pad.right, y);
    ctx.stroke();

    ctx.fillStyle = '#665d68';
    ctx.fillText(String(Math.round((maxValue * (4 - line)) / 4)), pad.left - 8, y + 3);
  }

  const points = buckets.map((value, index) => ({
    x: pad.left + (chartWidth * index) / (buckets.length - 1),
    y: pad.top + chartHeight - (value / maxValue) * chartHeight
  }));

  const gradient = ctx.createLinearGradient(0, pad.top, 0, pad.top + chartHeight);
  gradient.addColorStop(0, 'rgba(241, 167, 254, 0.42)');
  gradient.addColorStop(1, 'rgba(241, 167, 254, 0.03)');

  ctx.beginPath();
  ctx.moveTo(points[0].x, pad.top + chartHeight);
  points.forEach(point => ctx.lineTo(point.x, point.y));
  ctx.lineTo(points[points.length - 1].x, pad.top + chartHeight);
  ctx.closePath();
  ctx.fillStyle = gradient;
  ctx.fill();

  ctx.beginPath();
  points.forEach((point, index) => (index ? ctx.lineTo(point.x, point.y) : ctx.moveTo(point.x, point.y)));
  ctx.strokeStyle = '#8a168f';
  ctx.lineWidth = 2;
  ctx.stroke();

  ctx.fillStyle = '#665d68';
  ctx.textAlign = 'center';
  const tickIndices = [0, Math.floor(buckets.length * 0.25), Math.floor(buckets.length * 0.5), Math.floor(buckets.length * 0.75), buckets.length - 1];
  tickIndices.forEach(index => {
    if (points[index] && labels[index]) {
      ctx.fillText(labels[index], points[index].x, height - 8);
    }
  });
}

/* ==========================================================================
   Export & Remote Actions Engine
   ========================================================================== */

function downloadExport(format) {
  const records = currentAlerts.map(alert => ({
    timestamp: alert.timestamp || '',
    process_name: alert.process_name || extractProcessName(alert.message),
    pid: alert.pid ?? '',
    parent_pid: alert.parent_pid ?? '',
    risk_score: Number(alert.risk_score) || 0,
    severity: getRisk(alert).severity,
    detection_source: getDistinctSourceLabel(alert),
    yara_rules: alert.yara_rules || [],
    action_taken: alert.action_taken || alert.response_status || 'Detected',
    process_path: alert.process_path || alert.file_path || '',
    command_line: alert.command_line || '',
    message: alert.message || ''
  }));

  let content;
  let mimeType;
  let extension;
  if (format === 'csv') {
    const columns = [
      'timestamp', 'process_name', 'pid', 'parent_pid', 'risk_score',
      'severity', 'detection_source', 'yara_rules', 'action_taken',
      'process_path', 'command_line', 'message'
    ];
    const escapeCsv = value => `"${String(value ?? '').replace(/"/g, '""')}"`;
    content = [
      columns.join(','),
      ...records.map(record => columns.map(col => escapeCsv(Array.isArray(record[col]) ? record[col].join('; ') : record[col])).join(','))
    ].join('\r\n');
    mimeType = 'text/csv;charset=utf-8';
    extension = 'csv';
  } else {
    content = JSON.stringify(records, null, 2);
    mimeType = 'application/json';
    extension = 'json';
  }

  const url = URL.createObjectURL(new Blob([content], { type: mimeType }));
  const link = document.createElement('a');
  link.href = url;
  link.download = `hids-alerts-${new Date().toISOString().replace(/[:.]/g, '-')}.${extension}`;
  link.click();
  URL.revokeObjectURL(url);
}

async function postAction(endpoint) {
  try {
    let token = getCsrfToken();
    if (!token) token = await refreshCsrfToken();
    const response = await fetch(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': token
      }
    });
    const result = await response.json();
    if (!response.ok || !result.success) throw new Error(result.error || result.message || 'Request failed');
    showToast(result.message || 'Action executed successfully.', 'success');
    await Promise.all([loadStatus(), loadHomeOverview()]);
  } catch (error) {
    showToast(error.message || 'Request failed', 'error');
  }
}

function openClearConfirmModal() {
  const backdrop = document.getElementById('clear-confirm-backdrop');
  const modal = document.getElementById('clear-confirm-modal');
  if (backdrop) {
    backdrop.hidden = false;
    backdrop.removeAttribute('hidden');
    backdrop.style.display = 'block';
  }
  if (modal) {
    modal.hidden = false;
    modal.removeAttribute('hidden');
    modal.style.display = 'flex';
  }
}

function closeClearConfirmModal() {
  const backdrop = document.getElementById('clear-confirm-backdrop');
  const modal = document.getElementById('clear-confirm-modal');
  if (backdrop) {
    backdrop.hidden = true;
    backdrop.setAttribute('hidden', '');
    backdrop.style.display = 'none';
  }
  if (modal) {
    modal.hidden = true;
    modal.setAttribute('hidden', '');
    modal.style.display = 'none';
  }
}

/* ==========================================================================
   Phase 3: Persistent Database-Backed System Logs & Event Browsing
   ========================================================================== */

let logsCurrentPage = 1;
let logsPageSize = 25;
let logsTotalCount = 0;
let logsTotalPages = 1;
let currentLogEvents = [];
let selectedLogEvent = null;

function getLogFilterParams(page = 1) {
  const searchInput = document.getElementById('logs-search-input');
  const datePreset = document.getElementById('logs-date-preset');
  const startDate = document.getElementById('logs-start-date');
  const endDate = document.getElementById('logs-end-date');
  const severityFilter = document.getElementById('logs-severity-filter');
  const sourceFilter = document.getElementById('logs-source-filter');
  const typeFilter = document.getElementById('logs-type-filter');

  const params = new URLSearchParams();
  params.set('page', String(page));
  params.set('page_size', String(logsPageSize));

  if (searchInput && searchInput.value.trim()) params.set('q', searchInput.value.trim());
  if (severityFilter && severityFilter.value) params.set('severity', severityFilter.value);
  if (sourceFilter && sourceFilter.value) params.set('source', sourceFilter.value);
  if (typeFilter && typeFilter.value) params.set('type', typeFilter.value);

  const preset = datePreset ? datePreset.value : 'all';
  const now = Date.now() / 1000;
  if (preset === '1h') params.set('start_time', String(now - 3600));
  else if (preset === '24h') params.set('start_time', String(now - 86400));
  else if (preset === '7d') params.set('start_time', String(now - 7 * 86400));
  else if (preset === 'custom') {
    if (startDate && startDate.value) params.set('start_time', new Date(startDate.value).toISOString());
    if (endDate && endDate.value) params.set('end_time', new Date(endDate.value).toISOString());
  }

  return params;
}

async function fetchLogs(page = 1) {
  logsCurrentPage = Math.max(1, page);

  const loadingEl = document.getElementById('logs-loading-state');
  const emptyEl = document.getElementById('logs-empty-state');
  const errorEl = document.getElementById('logs-error-state');
  const tableEl = document.getElementById('logs-events-table');

  if (loadingEl) {
    loadingEl.hidden = false;
    loadingEl.removeAttribute('hidden');
    loadingEl.style.display = 'flex';
  }
  if (emptyEl) {
    emptyEl.hidden = true;
    emptyEl.setAttribute('hidden', '');
    emptyEl.style.display = 'none';
  }
  if (errorEl) {
    errorEl.hidden = true;
    errorEl.setAttribute('hidden', '');
    errorEl.style.display = 'none';
  }
  if (tableEl) tableEl.style.opacity = '0.6';

  try {
    const params = getLogFilterParams(logsCurrentPage);
    const response = await fetch(`/api/logs?${params.toString()}`);
    if (!response.ok) throw new Error(`Server returned HTTP ${response.status}`);
    const data = await response.json();
    if (!data.success) throw new Error(data.error || 'Failed to query logs');

    currentLogEvents = data.events || [];
    logsTotalCount = data.total_count || 0;
    logsTotalPages = data.total_pages || 1;
    logsCurrentPage = data.page || 1;

    const totalCountBadge = document.getElementById('logs-total-count-badge');
    if (totalCountBadge) totalCountBadge.textContent = `${logsTotalCount.toLocaleString()} Events Indexed`;

    const dbStatusBadge = document.getElementById('logs-db-status-badge');
    if (dbStatusBadge) {
      dbStatusBadge.textContent = 'Connected (SQLite WAL)';
      dbStatusBadge.className = 'health-badge badge-healthy';
    }
    const ledgerAuthorityBadge = document.getElementById('logs-ledger-authority-badge');
    if (ledgerAuthorityBadge && data.audit_ledger_status) {
      const isOp = data.audit_ledger_status.operational;
      ledgerAuthorityBadge.textContent = isOp ? 'Audit Ledger Active' : 'Ledger Unavailable';
      ledgerAuthorityBadge.className = `health-badge ${isOp ? 'badge-healthy' : 'badge-failed'}`;
    }

    renderLogsTable(currentLogEvents);
    updateLogsPaginationUI();

    if (currentLogEvents.length === 0 && emptyEl) {
      emptyEl.hidden = false;
      emptyEl.removeAttribute('hidden');
      emptyEl.style.display = 'flex';
    }
  } catch (err) {
    console.error('Failed to fetch system logs:', err);
    if (errorEl) {
      errorEl.hidden = false;
      errorEl.removeAttribute('hidden');
      errorEl.style.display = 'flex';
      const descEl = document.getElementById('logs-error-desc');
      if (descEl) descEl.textContent = err.message || 'SQLite query failed';
    }
    const tbody = document.getElementById('logs-table-body');
    if (tbody) tbody.innerHTML = '';
  } finally {
    if (loadingEl) {
      loadingEl.hidden = true;
      loadingEl.setAttribute('hidden', '');
      loadingEl.style.display = 'none';
    }
    if (tableEl) tableEl.style.opacity = '1.0';
  }
}

function renderLogsTable(events) {
  const tbody = document.getElementById('logs-table-body');
  if (!tbody) return;
  tbody.innerHTML = '';

  events.forEach(event => {
    const tr = document.createElement('tr');
    tr.className = 'log-table-row';

    let localTimeStr = '—';
    const utcTimeStr = event.timestamp_utc || '—';
    try {
      const d = event.timestamp_epoch ? new Date(event.timestamp_epoch * 1000) : new Date(event.timestamp_utc);
      if (!Number.isNaN(d.getTime())) {
        localTimeStr = d.toLocaleDateString() + ' ' + d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
      }
    } catch (_) {}

    const sevInfo = formatSeverityBadge(event.severity || 'Informational');
    const source = escapeHtml(event.source || 'system');
    const eventType = escapeHtml(event.event_type || 'finding');
    const target = escapeHtml(event.resource_target || event.process_name || event.file_path || '—');
    const msg = escapeHtml(event.message || '—');

    const ledgerBadgeHtml = event.ledger_verified
      ? `<span class="health-badge badge-verified-ledger" title="Verified in HMAC Audit Ledger (Seq #${event.ledger_seq})">${getSvgHtml('check-circle', 'btn-svg-icon', 12)} Verified (#${event.ledger_seq})</span>`
      : `<span class="health-badge badge-unverified-ledger" title="Operational or unlinked telemetry">${getSvgHtml('info', 'btn-svg-icon', 12)} Unlinked</span>`;

    tr.innerHTML = `
      <td class="log-cell-time" title="UTC: ${escapeHtml(utcTimeStr)}">
        <span class="local-time">${escapeHtml(localTimeStr)}</span>
      </td>
      <td>
        <span class="risk-badge ${sevInfo.badgeClass}">${getSvgHtml(sevInfo.iconName, 'sev-svg-icon', 12)}${sevInfo.label}</span>
      </td>
      <td>
        <span class="source-tag">${source}</span>
        <span class="muted small d-block">${eventType}</span>
      </td>
      <td>
        <span class="cell-path monospace" title="${target}">${target}</span>
      </td>
      <td>
        <div class="cell-message" title="${msg}">${msg}</div>
      </td>
      <td>
        ${ledgerBadgeHtml}
      </td>
      <td style="text-align: center;">
        <button type="button" class="table-action-btn btn-secondary log-inspect-btn" aria-label="Inspect event ${escapeHtml(event.event_id)}">Inspect</button>
      </td>
    `;

    const inspectBtn = tr.querySelector('.log-inspect-btn');
    if (inspectBtn) {
      inspectBtn.addEventListener('click', e => {
        e.stopPropagation();
        openLogDetail(event);
      });
    }
    tr.addEventListener('click', () => openLogDetail(event));
    tbody.appendChild(tr);
  });
}

function updateLogsPaginationUI() {
  const rangeText = document.getElementById('logs-range-text');
  const pageIndicator = document.getElementById('logs-page-indicator');
  const firstBtn = document.getElementById('logs-first-page-btn');
  const prevBtn = document.getElementById('logs-prev-page-btn');
  const nextBtn = document.getElementById('logs-next-page-btn');
  const lastBtn = document.getElementById('logs-last-page-btn');

  if (rangeText) {
    if (logsTotalCount === 0) {
      rangeText.textContent = 'Showing 0–0 of 0 events';
    } else {
      const start = (logsCurrentPage - 1) * logsPageSize + 1;
      const end = Math.min(logsCurrentPage * logsPageSize, logsTotalCount);
      rangeText.textContent = `Showing ${start}–${end} of ${logsTotalCount.toLocaleString()} events`;
    }
  }
  if (pageIndicator) pageIndicator.textContent = `Page ${logsCurrentPage} of ${logsTotalPages}`;
  if (firstBtn) firstBtn.disabled = logsCurrentPage <= 1;
  if (prevBtn) prevBtn.disabled = logsCurrentPage <= 1;
  if (nextBtn) nextBtn.disabled = logsCurrentPage >= logsTotalPages;
  if (lastBtn) lastBtn.disabled = logsCurrentPage >= logsTotalPages;
}

function openLogDetail(event) {
  selectedLogEvent = event;
  const drawer = document.getElementById('log-detail-drawer');
  const backdrop = document.getElementById('log-detail-backdrop');
  if (!drawer || !backdrop) return;

  const titleEl = document.getElementById('log-detail-title');
  if (titleEl) {
    titleEl.textContent = event.message ? (event.message.length > 50 ? event.message.substring(0, 50) + '…' : event.message) : 'Event Details';
  }

  const sevEl = document.getElementById('log-detail-severity');
  if (sevEl) {
    const sevInfo = formatSeverityBadge(event.severity || 'Informational');
    sevEl.className = `risk-badge ${sevInfo.badgeClass}`;
    sevEl.replaceChildren(createSvgIcon(sevInfo.iconName, 'sev-svg-icon', 12), document.createTextNode(sevInfo.label));
  }

  const sourceEl = document.getElementById('log-detail-source');
  if (sourceEl) sourceEl.textContent = `${event.source || 'system'} · ${event.event_type || 'finding'}`;

  const riskEl = document.getElementById('log-detail-risk');
  if (riskEl) riskEl.textContent = String(event.risk_score || 0);

  const msgEl = document.getElementById('log-detail-message');
  if (msgEl) msgEl.textContent = event.message || '—';

  const resEl = document.getElementById('log-detail-resource');
  if (resEl) resEl.textContent = event.resource_target || event.process_name || event.file_path || '—';

  const utcEl = document.getElementById('log-detail-ts-utc');
  if (utcEl) utcEl.textContent = event.timestamp_utc || '—';

  const localEl = document.getElementById('log-detail-ts-local');
  if (localEl) {
    try {
      const d = event.timestamp_epoch ? new Date(event.timestamp_epoch * 1000) : new Date(event.timestamp_utc);
      localEl.textContent = d.toLocaleString();
    } catch (_) {
      localEl.textContent = event.timestamp_utc || '—';
    }
  }

  const procEl = document.getElementById('log-detail-process-pid');
  if (procEl) procEl.textContent = event.process_name ? `${event.process_name} (PID: ${event.pid || 'N/A'})` : 'N/A';

  const respEl = document.getElementById('log-detail-response-status');
  if (respEl) respEl.textContent = event.response_status || 'detected_only';

  const ledgerBadge = document.getElementById('log-detail-ledger-badge');
  const ledgerNote = document.getElementById('log-detail-ledger-note');
  if (ledgerBadge && ledgerNote) {
    if (event.ledger_verified) {
      ledgerBadge.className = 'health-badge badge-verified-ledger';
      ledgerBadge.textContent = `Verified in Audit Ledger (Record #${event.ledger_seq})`;
      ledgerNote.textContent = `Cryptographically referenced in HMAC-SHA256 audit ledger with hash ${event.ledger_hash || 'N/A'}. SQLite is an indexed replica.`;
    } else {
      ledgerBadge.className = 'health-badge badge-unverified-ledger';
      ledgerBadge.textContent = 'Unlinked / Operational Telemetry';
      ledgerNote.textContent = 'Operational sensor telemetry not linked to an append-only ledger sequence.';
    }
  }

  const availBox = document.getElementById('log-detail-availability-box');
  const availList = document.getElementById('log-detail-availability-list');
  if (availBox && availList) {
    availList.innerHTML = '';
    const gaps = [];
    if (event.data_availability && typeof event.data_availability === 'object') {
      Object.entries(event.data_availability).forEach(([field, status]) => {
        if (typeof status === 'string' && status.startsWith('UNAVAILABLE')) gaps.push(`${field}: ${status}`);
      });
    }
    if (gaps.length > 0) {
      availBox.hidden = false;
      gaps.forEach(gap => {
        const li = document.createElement('li');
        li.textContent = gap;
        availList.appendChild(li);
      });
    } else {
      availBox.hidden = true;
    }
  }

  const evidencePre = document.getElementById('log-detail-evidence-pre');
  if (evidencePre) {
    try {
      evidencePre.textContent = JSON.stringify(event.evidence || {}, null, 2);
    } catch (_) {
      evidencePre.textContent = String(event.evidence_json || '{}');
    }
  }

  const metaSection = document.getElementById('log-detail-metadata-section');
  const metaPre = document.getElementById('log-detail-metadata-pre');
  if (metaSection && metaPre) {
    const hasMeta = event.metadata && Object.keys(event.metadata).length > 0;
    metaSection.hidden = !hasMeta;
    if (hasMeta) metaPre.textContent = JSON.stringify(event.metadata, null, 2);
  }

  const guidanceBtn = document.getElementById('log-detail-guidance-btn');
  if (guidanceBtn) {
    guidanceBtn.onclick = () => {
      closeLogDetail();
      openFixSystem({
        finding_id: event.event_id,
        message: event.message,
        severity: event.severity,
        risk_score: event.risk_score,
        process_name: event.process_name,
        pid: event.pid,
        file_path: event.file_path || event.resource_target,
        process_path: event.file_path || event.resource_target,
        sha256: event.sha256,
        source: event.source,
        response_status: event.response_status,
        evidence: event.evidence || {},
        data_availability: event.data_availability || {}
      });
    };
  }

  const managePermBtn = document.getElementById('log-detail-permissions-btn');
  if (managePermBtn) {
    if (event.pid || event.process_name || event.resource_target) {
      managePermBtn.hidden = false;
      managePermBtn.onclick = () => {
        closeLogDetail();
        navigateTo('permissions', true);
        const pidInput = document.getElementById('perm-manual-pid-input');
        const nameInput = document.getElementById('perm-manual-name-input');
        const justInput = document.getElementById('perm-manual-just-input');
        if (pidInput) pidInput.value = event.pid || '';
        if (nameInput) nameInput.value = event.process_name || event.resource_target || '';
        if (justInput) justInput.value = `Containment review for log event ${event.event_id || ''}`;
      };
    } else {
      managePermBtn.hidden = true;
    }
  }

  drawer.classList.add('open');
  drawer.setAttribute('aria-hidden', 'false');
  backdrop.hidden = false;
  document.body.classList.add('drawer-open');
}

function closeLogDetail() {
  const drawer = document.getElementById('log-detail-drawer');
  const backdrop = document.getElementById('log-detail-backdrop');
  if (drawer && backdrop) {
    drawer.classList.remove('open');
    drawer.setAttribute('aria-hidden', 'true');
    backdrop.hidden = true;
    document.body.classList.remove('drawer-open');
  }
}

function exportLogs(format = 'csv') {
  const params = getLogFilterParams(1);
  params.set('format', format);
  params.set('limit', '5000');
  window.open(`/api/logs/export?${params.toString()}`, '_blank');
}

/* ==========================================================================
   Phase 4: Permission Manager & Controlled Response Action Handling
   ========================================================================== */

let cachedCsrfToken = null;
let currentQuarantineInventory = [];
let pendingActionData = null;

const FRONTEND_CRITICAL_PROCESSES = new Set([
  'system', 'smss.exe', 'csrss.exe', 'wininit.exe', 'services.exe',
  'lsass.exe', 'winlogon.exe', 'svchost.exe', 'explorer.exe',
  'spoolsv.exe', 'dwm.exe', 'fontdrvhost.exe'
]);

function getCsrfToken() {
  if (cachedCsrfToken) return cachedCsrfToken;
  const meta = document.querySelector('meta[name="csrf-token"]');
  if (meta && meta.content) {
    cachedCsrfToken = meta.content;
    return cachedCsrfToken;
  }
  return '';
}

async function refreshCsrfToken() {
  try {
    const res = await fetch('/api/csrf-token');
    const data = await res.json();
    if (data && data.csrf_token) {
      cachedCsrfToken = data.csrf_token;
      const meta = document.querySelector('meta[name="csrf-token"]');
      if (meta) meta.content = data.csrf_token;
      return cachedCsrfToken;
    }
  } catch (err) {
    console.error('Failed to fetch CSRF token:', err);
  }
  return getCsrfToken();
}

function showToast(message, type = 'info', duration = 4000) {
  const container = document.getElementById('toast-container');
  if (!container) return;

  const toast = document.createElement('div');
  toast.className = `toast toast-${type}`;

  const iconName = type === 'success' ? 'check-circle' : type === 'error' ? 'alert-triangle' : 'info';
  const iconEl = createSvgIcon(iconName, 'toast-svg-icon', 16);

  const msgSpan = document.createElement('span');
  msgSpan.className = 'toast-message';
  msgSpan.textContent = message;

  const closeBtn = document.createElement('button');
  closeBtn.type = 'button';
  closeBtn.className = 'toast-close';
  closeBtn.innerHTML = '&times;';
  closeBtn.setAttribute('aria-label', 'Close');
  closeBtn.onclick = () => toast.remove();

  toast.append(iconEl, msgSpan, closeBtn);
  container.appendChild(toast);

  setTimeout(() => {
    toast.style.opacity = '0';
    setTimeout(() => toast.remove(), 250);
  }, duration);
}

function renderMlStatus(policyData) {
  const pipeState = document.getElementById('ml-pipeline-state');
  const ifState = document.getElementById('ml-if-state');
  const lstmState = document.getElementById('ml-lstm-state');
  const modelVer = document.getElementById('ml-model-version');
  const lastTrained = document.getElementById('ml-last-trained');
  const unavailReason = document.getElementById('ml-unavailable-reason');
  const threshInfo = document.getElementById('ml-threshold-info');

  const anom = policyData?.anomaly_detection || {};
  const isEnabled = Boolean(anom.enabled);
  const isIfTrained = Boolean(anom.isolation_forest_trained);
  const isLstmTrained = Boolean(anom.lstm_sequence_trained);
  const isIfTampered = Boolean(anom.isolation_forest_tampered);
  const isLstmTampered = Boolean(anom.lstm_sequence_tampered);

  if (pipeState) {
    if (isIfTampered || isLstmTampered) {
      pipeState.textContent = 'Unavailable / Tampered';
      pipeState.className = 'health-badge badge-failed';
    } else if (!isEnabled) {
      pipeState.textContent = 'Disabled';
      pipeState.className = 'health-badge badge-stopped';
    } else if (isIfTrained && isLstmTrained) {
      pipeState.textContent = anom.shadow_mode === false ? 'Trained · Active' : 'Trained · Alert-Only';
      pipeState.className = 'health-badge badge-healthy';
    } else {
      pipeState.textContent = 'Untrained Baseline';
      pipeState.className = 'health-badge badge-degraded';
    }
  }
  if (ifState) {
    if (isIfTampered) ifState.textContent = 'Tampered / Rejected';
    else ifState.textContent = isIfTrained ? 'Trained' : 'Untrained';
  }
  if (lstmState) {
    if (isLstmTampered) lstmState.textContent = 'Tampered / Rejected';
    else lstmState.textContent = isLstmTrained ? 'Trained' : 'Untrained';
  }
  if (modelVer) modelVer.textContent = `v${anom.model_version || '1.0.0'}`;
  if (lastTrained) lastTrained.textContent = anom.last_trained ? new Date(anom.last_trained).toLocaleString() : 'Not yet calibrated';
  if (unavailReason) {
    if (!isEnabled) {
      unavailReason.textContent = 'Anomaly detection is toggled OFF in Detection settings.';
    } else if (isIfTampered || isLstmTampered) {
      unavailReason.textContent = anom.unavailable_reason || 'Model integrity check failed; ML anomaly detection unavailable.';
    } else if (!isIfTrained || !isLstmTrained) {
      unavailReason.textContent = anom.unavailable_reason || 'ML models await baseline calibration on benign observations.';
    } else {
      unavailReason.textContent = 'Models authenticated and running in alert-only mode.';
    }
  }
  if (threshInfo) {
    const ifT = anom.if_threshold ?? 0.65;
    const lstmT = anom.lstm_threshold ?? 0.70;
    threshInfo.textContent = `Thresholds — Isolation Forest: ${ifT} | LSTM Sequence: ${lstmT}`;
  }
}

async function fetchPermissionPolicy() {
  try {
    const response = await fetch('/api/permissions/policy');
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const data = await response.json();
    if (!data.success) throw new Error(data.error || 'Failed to query policy');

    const policy = data.policy || {};
    const storage = data.storage || {};
    const audit = data.audit_ledger_status || {};
    const killToggle = document.getElementById('perm-kill-policy-toggle');
    const quarantineToggle = document.getElementById('perm-quarantine-policy-toggle');
    const anomalyToggle = document.getElementById('perm-anomaly-policy-toggle');
    const saveStatus = document.getElementById('policy-save-status');
    const changesAllowed = Boolean(audit.operational && audit.valid);

    if (killToggle) {
      killToggle.checked = Boolean(policy.kill_process);
      killToggle.disabled = !changesAllowed;
    }
    if (quarantineToggle) {
      quarantineToggle.checked = Boolean(policy.quarantine);
      quarantineToggle.disabled = !changesAllowed;
    }
    if (anomalyToggle) {
      anomalyToggle.checked = Boolean(data.anomaly_detection?.enabled ?? true);
      anomalyToggle.disabled = !changesAllowed;
    }
    if (saveStatus) {
      saveStatus.textContent = changesAllowed ? 'Settings active' : 'Unavailable: audit verification required';
      saveStatus.classList.toggle('text-warning', !changesAllowed);
    }

    renderMlStatus(data);

    const pathEl = document.getElementById('perm-storage-path');
    if (pathEl) pathEl.textContent = storage.path || 'quarantine/';

    const countEl = document.getElementById('perm-storage-count');
    if (countEl) countEl.textContent = `${storage.file_count || 0} files`;

    const sizeEl = document.getElementById('perm-storage-size');
    if (sizeEl) sizeEl.textContent = `${storage.total_size_kb || 0} KB`;

    const storageAclEl = document.getElementById('perm-storage-acl');
    if (storageAclEl) {
      const aclActive = Boolean(storage.acl_protected ?? storage.acl_enforced);
      storageAclEl.textContent = aclActive ? 'Verified ACL Protected' : 'ACL Not Verified';
    }
  } catch (err) {
    console.error('Failed to load permission policy:', err);
  }
}

async function saveResponsePolicyToggle(setting, enabled, toggle) {
  const saveStatus = document.getElementById('policy-save-status');
  const previous = !enabled;
  if (setting === 'kill_process' && enabled && !window.confirm(
    'Enable automated process termination?\n\n' +
    'HIDS may terminate non-protected processes when strict severity and confidence thresholds are met.\n\n' +
    '13 core Windows OS system processes remain permanently protected.'
  )) {
    toggle.checked = previous;
    return;
  }

  const controls = [
    document.getElementById('perm-kill-policy-toggle'),
    document.getElementById('perm-quarantine-policy-toggle'),
    document.getElementById('perm-anomaly-policy-toggle'),
  ].filter(Boolean);
  controls.forEach(control => { control.disabled = true; });
  if (saveStatus) saveStatus.textContent = 'Saving…';

  try {
    let token = getCsrfToken();
    if (!token) token = await refreshCsrfToken();
    const response = await fetch('/api/permissions/policy', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': token },
      body: JSON.stringify({
        setting,
        enabled,
        confirmed: true,
        analyst_id: 'web_operator_local',
        justification: `Policy ${setting} ${enabled ? 'enabled' : 'disabled'} from Permission Manager`,
      }),
    });
    const result = await response.json();
    if (!response.ok || !result.success) throw new Error(result.error || result.message || `HTTP ${response.status}`);
    if (saveStatus) saveStatus.textContent = 'Applied';
    showToast(result.message || 'Response policy updated.', 'success');
    await Promise.all([fetchPermissionPolicy(), loadStatus()]);
  } catch (error) {
    toggle.checked = previous;
    await fetchPermissionPolicy();
    if (saveStatus) saveStatus.textContent = error.message || 'Save failed';
    showToast(`Policy update failed: ${error.message}`, 'error', 5000);
  } finally {
    controls.forEach(control => { control.disabled = false; });
  }
}

async function fetchQuarantineInventory() {
  const loadingEl = document.getElementById('perm-quarantine-loading');
  const emptyEl = document.getElementById('perm-quarantine-empty');
  const errorEl = document.getElementById('perm-quarantine-error');
  const tbody = document.getElementById('perm-quarantine-table-body');

  if (loadingEl) {
    loadingEl.hidden = false;
    loadingEl.removeAttribute('hidden');
    loadingEl.style.display = 'flex';
  }
  if (emptyEl) {
    emptyEl.hidden = true;
    emptyEl.setAttribute('hidden', '');
    emptyEl.style.display = 'none';
  }
  if (errorEl) {
    errorEl.hidden = true;
    errorEl.setAttribute('hidden', '');
    errorEl.style.display = 'none';
  }

  try {
    const res = await fetch('/api/permissions/quarantine');
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    if (!data.success) throw new Error(data.error || 'Failed to load inventory');

    currentQuarantineInventory = data.items || [];
    if (loadingEl) {
      loadingEl.hidden = true;
      loadingEl.setAttribute('hidden', '');
      loadingEl.style.display = 'none';
    }

    if (currentQuarantineInventory.length === 0) {
      if (emptyEl) {
        emptyEl.hidden = false;
        emptyEl.removeAttribute('hidden');
        emptyEl.style.display = 'flex';
      }
      if (tbody) tbody.innerHTML = '';
      return;
    }

    if (tbody) {
      tbody.innerHTML = '';
      currentQuarantineInventory.forEach(item => {
        const tr = document.createElement('tr');

        const tdFile = document.createElement('td');
        tdFile.className = 'font-bold';
        tdFile.textContent = item.filename || '-';
        tr.appendChild(tdFile);

        const tdOrig = document.createElement('td');
        tdOrig.className = 'path-cell monospace small';
        tdOrig.textContent = item.original_path || '-';
        tdOrig.title = item.original_path || '';
        tr.appendChild(tdOrig);

        const tdHash = document.createElement('td');
        tdHash.className = 'hash-cell';
        const shortHash = item.sha256 ? `${item.sha256.substring(0, 10)}...${item.sha256.substring(item.sha256.length - 8)}` : '-';
        tdHash.textContent = shortHash;
        tdHash.title = item.sha256 || '';
        tr.appendChild(tdHash);

        const tdTime = document.createElement('td');
        tdTime.className = 'small';
        if (item.quarantined_at) {
          const d = new Date(item.quarantined_at);
          tdTime.textContent = isNaN(d.getTime()) ? item.quarantined_at : d.toLocaleString();
        } else {
          tdTime.textContent = '-';
        }
        tr.appendChild(tdTime);

        const tdReason = document.createElement('td');
        tdReason.className = 'small';
        tdReason.textContent = item.reason || 'Security threat quarantined';
        tr.appendChild(tdReason);

        const tdStatus = document.createElement('td');
        const badge = document.createElement('span');
        badge.className = 'health-badge badge-warning';
        badge.textContent = item.review_status || 'Isolated';
        tdStatus.appendChild(badge);
        tr.appendChild(tdStatus);

        const tdActions = document.createElement('td');
        tdActions.className = 'perm-table-actions';

        const logsBtn = document.createElement('button');
        logsBtn.type = 'button';
        logsBtn.className = 'btn-secondary btn-sm';
        logsBtn.textContent = 'Logs';
        logsBtn.onclick = () => {
          navigateTo('logs', true);
          const searchInput = document.getElementById('logs-search-input');
          if (searchInput) searchInput.value = item.filename || item.original_path || '';
          fetchLogs(1);
        };

        const restoreBtn = document.createElement('button');
        restoreBtn.type = 'button';
        restoreBtn.className = 'btn-secondary btn-sm';
        restoreBtn.textContent = 'Restore';
        restoreBtn.onclick = () => {
          openActionConfirmModal({
            actionType: 'restore',
            title: 'Restore Quarantined File',
            target: item.filename,
            reversibility: 'reversible',
            effectDescription: `Restores "${item.filename}" to disk after verifying SHA-256 fingerprint (${shortHash}).`,
            filename: item.filename,
            originalPath: item.original_path,
            sha256: item.sha256
          });
        };

        const purgeBtn = document.createElement('button');
        purgeBtn.type = 'button';
        purgeBtn.className = 'btn-danger-magenta btn-sm';
        purgeBtn.textContent = 'Purge';
        purgeBtn.onclick = () => {
          openActionConfirmModal({
            actionType: 'purge',
            title: 'Permanently Purge Quarantined File',
            target: item.filename,
            reversibility: 'irreversible',
            effectDescription: `Permanently deletes isolated artifact "${item.filename}" and metadata. This action is IRREVERSIBLE.`,
            filename: item.filename,
            originalPath: item.original_path,
            sha256: item.sha256
          });
        };

        tdActions.append(logsBtn, restoreBtn, purgeBtn);
        tr.appendChild(tdActions);
        tbody.appendChild(tr);
      });
    }
  } catch (err) {
    if (loadingEl) {
      loadingEl.hidden = true;
      loadingEl.setAttribute('hidden', '');
      loadingEl.style.display = 'none';
    }
    if (errorEl) {
      errorEl.hidden = false;
      errorEl.removeAttribute('hidden');
      errorEl.style.display = 'flex';
      const desc = document.getElementById('perm-quarantine-error-desc');
      if (desc) desc.textContent = err.message || 'Unable to read quarantine directory.';
    }
    console.error('Failed to query quarantine inventory:', err);
  }
}

/* ==========================================================================
   Area 2: Read-Only Windows Security Settings Inspector & Open Settings
   ========================================================================== */

async function fetchWindowsSecuritySettings() {
  const loadingEl = document.getElementById('winsec-loading');
  const errorEl = document.getElementById('winsec-error');
  const gridEl = document.getElementById('winsec-settings-grid');
  const checkedAtEl = document.getElementById('winsec-checked-at');

  if (loadingEl) {
    loadingEl.hidden = false;
    loadingEl.removeAttribute('hidden');
    loadingEl.style.display = 'flex';
  }
  if (errorEl) {
    errorEl.hidden = true;
    errorEl.setAttribute('hidden', '');
    errorEl.style.display = 'none';
  }

  try {
    const res = await fetch('/api/permissions/windows-settings');
    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data.success) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }

    if (checkedAtEl && data.checked_at) {
      try {
        checkedAtEl.textContent = `Checked: ${new Date(data.checked_at).toLocaleTimeString()}`;
      } catch (_) {
        checkedAtEl.textContent = '';
      }
    }

    renderWindowsSecuritySettings(data.settings || []);
  } catch (err) {
    console.error('Failed to fetch Windows security settings:', err);
    if (gridEl) gridEl.replaceChildren();
    if (errorEl) {
      errorEl.hidden = false;
      errorEl.removeAttribute('hidden');
      errorEl.style.display = 'flex';
      const desc = document.getElementById('winsec-error-desc');
      if (desc) desc.textContent = err.message || 'Failed to check Windows security configuration.';
    }
  } finally {
    if (loadingEl) {
      loadingEl.hidden = true;
      loadingEl.setAttribute('hidden', '');
      loadingEl.style.display = 'none';
    }
  }
}

function getWinSecStateAppearance(item) {
  const cat = String(item.state_category || 'unknown').toLowerCase();
  if (cat === 'recommended') return { badgeClass: 'badge-healthy', iconName: 'check-circle' };
  if (cat === 'managed') return { badgeClass: 'badge-active', iconName: 'shield' };
  if (cat === 'attention') return { badgeClass: 'badge-warning', iconName: 'alert-triangle' };
  return { badgeClass: 'badge-stopped', iconName: 'info' };
}

function renderWindowsSecuritySettings(settings) {
  const gridEl = document.getElementById('winsec-settings-grid');
  if (!gridEl) return;
  gridEl.replaceChildren();

  if (!settings.length) {
    const emptyMsg = document.createElement('p');
    emptyMsg.className = 'muted';
    emptyMsg.textContent = 'No Windows security settings checks returned by backend.';
    gridEl.appendChild(emptyMsg);
    return;
  }

  settings.forEach(item => {
    const card = document.createElement('article');
    card.className = 'winsec-card';
    card.setAttribute('data-setting-id', item.id || '');

    const header = document.createElement('div');
    header.className = 'winsec-card-header';

    const title = document.createElement('h4');
    title.className = 'winsec-card-title';
    title.textContent = item.name || item.id;

    const app = getWinSecStateAppearance(item);
    const stateBadge = document.createElement('span');
    stateBadge.className = `health-badge winsec-state-pill ${app.badgeClass}`;
    stateBadge.append(
      createSvgIcon(app.iconName, 'sev-svg-icon', 13),
      document.createTextNode(item.current_state || 'Unknown')
    );

    header.append(title, stateBadge);

    const whyP = document.createElement('p');
    whyP.className = 'winsec-why';
    whyP.textContent = item.why_it_matters || '';

    const metaList = document.createElement('div');
    metaList.className = 'winsec-meta';

    const recLine = document.createElement('div');
    recLine.className = 'winsec-meta-line';
    const recLabel = document.createElement('span');
    recLabel.className = 'winsec-meta-label';
    recLabel.textContent = 'Recommended: ';
    const recVal = document.createElement('span');
    recVal.textContent = item.recommended_state || '—';
    recLine.append(recLabel, recVal);

    const detailLine = document.createElement('div');
    detailLine.className = 'winsec-meta-line muted small';
    detailLine.textContent = item.detail || '';

    const pathLine = document.createElement('div');
    pathLine.className = 'winsec-meta-line muted small';
    const pathLabel = document.createElement('span');
    pathLabel.className = 'winsec-meta-label';
    pathLabel.textContent = 'Location: ';
    const pathCode = document.createElement('code');
    pathCode.textContent = item.settings_path || 'Windows Settings';
    pathLine.append(pathLabel, pathCode);

    metaList.append(recLine, detailLine, pathLine);

    const footer = document.createElement('div');
    footer.className = 'winsec-footer';

    const srcSpan = document.createElement('span');
    srcSpan.className = 'muted small';
    srcSpan.textContent = `Source: ${item.verification_source || 'Host check'}`;

    const openBtn = document.createElement('button');
    openBtn.type = 'button';
    openBtn.className = 'btn-secondary btn-sm winsec-open-btn';
    openBtn.textContent = 'Open Settings';
    openBtn.setAttribute('aria-label', `Open Windows Settings for ${item.name}`);
    openBtn.addEventListener('click', () => openWindowsSetting(item, openBtn));

    footer.append(srcSpan, openBtn);
    card.append(header, whyP, metaList, footer);
    gridEl.appendChild(card);
  });
}

async function openWindowsSetting(item, buttonEl) {
  if (!item || !item.id) return;
  const origText = buttonEl ? buttonEl.textContent : 'Open Settings';
  if (buttonEl) {
    buttonEl.disabled = true;
    buttonEl.textContent = 'Opening…';
  }
  try {
    let token = getCsrfToken();
    if (!token) token = await refreshCsrfToken();
    const res = await fetch('/api/permissions/windows-settings/open', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': token
      },
      body: JSON.stringify({ setting_id: item.id })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data.success) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    if (data.launched) {
      showToast(data.message || `Opened Windows Settings for ${item.name}.`, 'success');
    } else {
      showToast(data.message || `Open manually: ${item.settings_path}`, 'info', 6000);
    }
  } catch (err) {
    showToast(`Could not open Settings automatically. Path: ${item.settings_path || 'Windows Security'} (${err.message})`, 'error', 6000);
  } finally {
    if (buttonEl) {
      buttonEl.disabled = false;
      buttonEl.textContent = origText;
    }
  }
}

function openActionConfirmModal(config) {
  pendingActionData = config;

  const backdrop = document.getElementById('action-confirm-backdrop');
  const modal = document.getElementById('action-confirm-modal');
  const titleEl = document.getElementById('confirm-modal-title');
  const targetEl = document.getElementById('confirm-target-display');
  const typeEl = document.getElementById('confirm-type-display');
  const revEl = document.getElementById('confirm-reversibility-display');
  const effectEl = document.getElementById('confirm-effect-display');
  const badgeEl = document.getElementById('confirm-modal-action-badge');
  const restorePathGroup = document.getElementById('confirm-restore-path-group');
  const destInput = document.getElementById('confirm-restore-dest-input');
  const justInput = document.getElementById('confirm-justification-input');
  const checkbox = document.getElementById('confirm-explicit-checkbox');
  const submitBtn = document.getElementById('confirm-submit-btn');
  const errorBanner = document.getElementById('confirm-error-banner');

  if (titleEl) titleEl.textContent = config.title || 'Confirm Action';
  if (targetEl) targetEl.textContent = config.target || '—';
  if (typeEl) typeEl.textContent = (config.actionType || '').toUpperCase();
  if (effectEl) effectEl.textContent = config.effectDescription || '—';

  if (revEl) {
    if (config.reversibility === 'reversible') {
      revEl.textContent = 'Reversible';
      revEl.className = 'reversibility-pill reversibility-reversible';
    } else {
      revEl.textContent = 'Irreversible';
      revEl.className = 'reversibility-pill reversibility-irreversible';
    }
  }

  if (badgeEl) {
    const isReversible = config.actionType === 'restore' || config.actionType === 'quarantine';
    badgeEl.textContent = config.actionType === 'restore'
      ? 'VERIFIED RESTORE'
      : config.actionType === 'quarantine'
      ? 'QUARANTINE CONTAINMENT'
      : 'DESTRUCTIVE CONTAINMENT';
    badgeEl.className = `action-badge ${isReversible ? 'badge-warning' : 'badge-danger'}`;
  }

  if (restorePathGroup) {
    if (config.actionType === 'restore') {
      restorePathGroup.hidden = false;
      if (destInput) destInput.value = config.originalPath || '';
    } else {
      restorePathGroup.hidden = true;
    }
  }

  if (justInput) justInput.value = '';
  if (checkbox) checkbox.checked = false;
  if (submitBtn) submitBtn.disabled = true;
  if (errorBanner) errorBanner.hidden = true;

  if (backdrop) {
    backdrop.hidden = false;
    backdrop.removeAttribute('hidden');
    backdrop.style.display = 'block';
  }
  if (modal) {
    modal.hidden = false;
    modal.removeAttribute('hidden');
    modal.style.display = 'flex';
  }
}

function closeActionConfirmModal() {
  const backdrop = document.getElementById('action-confirm-backdrop');
  const modal = document.getElementById('action-confirm-modal');
  if (backdrop) {
    backdrop.hidden = true;
    backdrop.setAttribute('hidden', '');
    backdrop.style.display = 'none';
  }
  if (modal) {
    modal.hidden = true;
    modal.setAttribute('hidden', '');
    modal.style.display = 'none';
  }
  pendingActionData = null;
}

function updateConfirmSubmitState() {
  const justInput = document.getElementById('confirm-justification-input');
  const checkbox = document.getElementById('confirm-explicit-checkbox');
  const submitBtn = document.getElementById('confirm-submit-btn');

  const justification = justInput ? justInput.value.trim() : '';
  const isChecked = checkbox ? checkbox.checked : false;

  if (submitBtn) {
    submitBtn.disabled = !(isChecked && justification.length >= 5);
  }
}

async function executeConfirmedAction() {
  if (!pendingActionData) return;
  const action = pendingActionData;

  const submitBtn = document.getElementById('confirm-submit-btn');
  const errorBanner = document.getElementById('confirm-error-banner');
  const errorText = document.getElementById('confirm-error-text');
  const justInput = document.getElementById('confirm-justification-input');
  const analystInput = document.getElementById('confirm-analyst-input');
  const destInput = document.getElementById('confirm-restore-dest-input');

  const justification = justInput ? justInput.value.trim() : '';
  const analyst = analystInput ? analystInput.value.trim() : 'secops_operator';

  if (submitBtn) {
    submitBtn.disabled = true;
    submitBtn.textContent = 'Executing...';
  }
  if (errorBanner) errorBanner.hidden = true;

  try {
    let token = getCsrfToken();
    if (!token) token = await refreshCsrfToken();

    let endpoint = '';
    const payload = {
      justification,
      analyst,
      analyst_id: analyst,
      confirmed: true
    };

    if (action.actionType === 'restore') {
      endpoint = '/api/permissions/restore';
      payload.filename = action.filename;
      if (destInput && destInput.value.trim()) payload.destination_path = destInput.value.trim();
    } else if (action.actionType === 'purge') {
      endpoint = '/api/permissions/purge';
      payload.filename = action.filename;
    } else if (action.actionType === 'quarantine') {
      endpoint = '/api/permissions/quarantine';
      payload.file_path = action.filePath;
      if (action.findingId) payload.finding_id = action.findingId;
    } else if (action.actionType === 'terminate') {
      endpoint = '/api/permissions/terminate';
      payload.pid = action.pid;
      payload.process_name = action.processName;
      if (action.findingId) payload.finding_id = action.findingId;
      if (action.createTime) payload.create_time = action.createTime;
    }

    const response = await fetch(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': token
      },
      body: JSON.stringify(payload)
    });

    const result = await response.json();
    if (!response.ok || !result.success) {
      throw new Error(result.error || `Action failed with HTTP ${response.status}`);
    }

    closeActionConfirmModal();
    showToast(result.message || 'Action executed successfully.', 'success');

    await Promise.all([fetchPermissionPolicy(), fetchQuarantineInventory(), loadHomeOverview()]);

    if (action.actionType === 'terminate') {
      const pidInput = document.getElementById('perm-manual-pid-input');
      const nameInput = document.getElementById('perm-manual-name-input');
      const manJustInput = document.getElementById('perm-manual-just-input');
      if (pidInput) pidInput.value = '';
      if (nameInput) nameInput.value = '';
      if (manJustInput) manJustInput.value = '';
    }
  } catch (err) {
    if (errorBanner) {
      errorBanner.hidden = false;
      if (errorText) errorText.textContent = err.message || 'Action execution failed.';
    }
  } finally {
    if (submitBtn) {
      submitBtn.textContent = 'Confirm & Execute Action';
      updateConfirmSubmitState();
    }
  }
}

/* ==========================================================================
   Phase 5: Operational Readiness Diagnostics (Concise Chip + Collapsible Details)
   ========================================================================== */

function updateReadinessChip(summary) {
  const chipBtn = document.getElementById('topbar-readiness-btn');
  const dotEl = document.getElementById('topbar-readiness-dot');
  const statusEl = document.getElementById('topbar-readiness-status');
  if (!chipBtn || !dotEl || !statusEl) return;

  const isReady = Boolean(summary.ready_for_production);
  const dotColor = isReady ? '#8a168f' : (summary.status_code === 'PILOT_STANDBY' ? '#d46be6' : '#665d68');
  const label = summary.status_label || (isReady ? 'Production Ready' : 'Pilot Standby');
  const blockerCount = summary.blocker_count || 0;

  dotEl.style.backgroundColor = dotColor;
  statusEl.textContent = label;
  chipBtn.title = isReady
    ? 'All operational prerequisites verified. Click for system health details.'
    : `${label} (${blockerCount} prerequisite${blockerCount === 1 ? '' : 's'} pending). Click for system health details.`;
}

async function fetchReadinessStatus(showToastOnRefresh = false) {
  try {
    const res = await fetch('/api/readiness');
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();

    updateReadinessChip({
      ready_for_production: data.ready_for_production,
      status_code: data.overall_status,
      status_label: data.overall_status === 'PRODUCTION_READY' ? 'Production Ready' : (data.overall_status === 'PILOT_STANDBY' ? 'Pilot Standby' : 'Degraded'),
      blocker_count: (data.production_blockers || []).length
    });

    const verdictEl = document.getElementById('readiness-verdict-display');
    const verdictDescEl = document.getElementById('readiness-verdict-desc');
    if (verdictEl) {
      if (data.ready_for_production) {
        verdictEl.textContent = 'PRODUCTION READY';
        verdictEl.className = 'health-badge badge-healthy';
      } else if (data.overall_status === 'PILOT_STANDBY') {
        verdictEl.textContent = 'PILOT STANDBY';
        verdictEl.className = 'health-badge badge-warning';
      } else {
        verdictEl.textContent = 'DEGRADED / NOT READY';
        verdictEl.className = 'health-badge badge-danger';
      }
    }
    if (verdictDescEl) {
      if (data.ready_for_production) {
        verdictDescEl.textContent = 'Host meets all operational prerequisites for production monitoring.';
      } else {
        const count = (data.production_blockers || []).length;
        verdictDescEl.textContent = `HIDS is active in Standby mode (${count} prerequisite${count === 1 ? '' : 's'} pending for production).`;
      }
    }

    const blockersContainer = document.getElementById('readiness-blockers-container');
    const blockersList = document.getElementById('readiness-blockers-list');
    if (blockersContainer && blockersList) {
      const blockers = data.production_blockers || [];
      if (blockers.length > 0) {
        blockersContainer.hidden = false;
        blockersContainer.removeAttribute('hidden');
        blockersList.replaceChildren();
        blockers.forEach(b => {
          const li = document.createElement('li');
          li.textContent = String(b);
          blockersList.appendChild(li);
        });
      } else {
        blockersContainer.hidden = true;
        blockersContainer.setAttribute('hidden', '');
      }
    }

    const subs = data.subsystems || {};
    const elev = subs.elevation || {};
    const elevBadge = document.getElementById('subsystem-status-elevation');
    const elevDesc = document.getElementById('subsystem-desc-elevation');
    if (elevBadge) {
      elevBadge.textContent = elev.status || (elev.is_elevated ? 'HEALTHY' : 'DEGRADED');
      elevBadge.className = `health-badge ${elev.is_elevated ? 'badge-healthy' : 'badge-warning'}`;
    }
    if (elevDesc) {
      elevDesc.textContent = `${elev.is_elevated ? 'Elevated Administrator' : 'Standard non-elevated user'}. SeDebugPrivilege: ${elev.debug_privilege_held ? 'Held' : 'Missing'}.`;
    }

    const telem = subs.telemetry || {};
    const telemBadge = document.getElementById('subsystem-status-telemetry');
    const telemDesc = document.getElementById('subsystem-desc-telemetry');
    if (telemBadge) {
      telemBadge.textContent = telem.status || (telem.sysmon_active ? 'HEALTHY' : 'DEGRADED');
      telemBadge.className = `health-badge ${telem.sysmon_active ? 'badge-healthy' : 'badge-warning'}`;
    }
    if (telemDesc) {
      telemDesc.textContent = `Channel: ${telem.channel || 'process_snapshot_polling'}. Sysmon: ${telem.sysmon_active ? 'Active' : 'Unavailable (fallback)'}.`;
    }

    const ml = subs.anomaly_models || {};
    const mlBadge = document.getElementById('subsystem-status-ml');
    const mlDesc = document.getElementById('subsystem-desc-ml');
    if (mlBadge) {
      const statusText = ml.status || 'UNTRAINED_FALLBACK';
      mlBadge.textContent = statusText;
      const isHealthyMl = statusText === 'TRAINED_OPERATIONAL' || statusText === 'TRAINED';
      const isDangerMl = statusText === 'TAMPERED_UNAVAILABLE' || Boolean(ml.isolation_forest_tampered) || Boolean(ml.lstm_sequence_tampered);
      mlBadge.className = `health-badge ${isDangerMl ? 'badge-danger' : (isHealthyMl ? 'badge-healthy' : 'badge-safe')}`;
    }
    if (mlDesc) {
      const ifTxt = ml.isolation_forest_tampered ? 'Tampered' : (ml.isolation_forest_trained ? 'Trained' : 'Untrained');
      const lstmTxt = ml.lstm_sequence_tampered ? 'Tampered' : (ml.lstm_sequence_trained ? 'Trained' : 'Untrained');
      mlDesc.textContent = `Isolation Forest: ${ifTxt}. LSTM: ${lstmTxt}. ${ml.unavailable_reason || 'Alert-only mode enforced.'}`;
    }

    const db = subs.database_storage || {};
    const dbBadge = document.getElementById('subsystem-status-database');
    const dbDesc = document.getElementById('subsystem-desc-database');
    if (dbBadge) {
      dbBadge.textContent = db.status || (db.available ? 'HEALTHY' : 'OFFLINE');
      dbBadge.className = `health-badge ${db.available && !db.write_failure_count ? 'badge-healthy' : 'badge-danger'}`;
    }
    if (dbDesc) {
      const eventCount = db.stats?.total_events || 0;
      dbDesc.textContent = `SQLite WAL journal active. ${eventCount} events recorded.`;
    }

    const audit = subs.audit_ledger || {};
    const auditBadge = document.getElementById('subsystem-status-audit');
    const auditDesc = document.getElementById('subsystem-desc-audit');
    if (auditBadge) {
      auditBadge.textContent = audit.status || (audit.operational && audit.integrity_valid ? 'HEALTHY' : 'DEGRADED');
      auditBadge.className = `health-badge ${audit.operational && audit.integrity_valid ? 'badge-healthy' : 'badge-danger'}`;
    }
    if (auditDesc) {
      auditDesc.textContent = audit.operational && audit.integrity_valid
        ? `Key protection: ${audit.protection_status || 'Active'}. HMAC verified.`
        : 'FAIL-CLOSED: Integrity check failed.';
    }

    const resp = subs.response_policy || {};
    const respBadge = document.getElementById('subsystem-status-response');
    const respDesc = document.getElementById('subsystem-desc-response');
    if (respBadge) {
      respBadge.textContent = resp.status || 'SAFE';
      respBadge.className = 'health-badge badge-safe';
    }
    if (respDesc) {
      respDesc.textContent = `Auto-kill: ${resp.kill_process_enabled ? 'Enabled' : 'Disabled'}. 13 system processes protected.`;
    }

    if (showToastOnRefresh) {
      showToast('System health status refreshed', 'info', 2000);
    }
  } catch (err) {
    console.error('Failed to fetch readiness status:', err);
    if (showToastOnRefresh) showToast(`Diagnostics error: ${err.message}`, 'error', 4000);
  }
}

function openReadinessModal() {
  const backdrop = document.getElementById('readiness-backdrop');
  const modal = document.getElementById('readiness-modal');
  if (backdrop) {
    backdrop.hidden = false;
    backdrop.removeAttribute('hidden');
    backdrop.style.display = 'block';
  }
  if (modal) {
    modal.hidden = false;
    modal.removeAttribute('hidden');
    modal.style.display = 'flex';
  }
  fetchReadinessStatus(false);
}

function closeReadinessModal() {
  const backdrop = document.getElementById('readiness-backdrop');
  const modal = document.getElementById('readiness-modal');
  if (backdrop) {
    backdrop.hidden = true;
    backdrop.setAttribute('hidden', '');
    backdrop.style.display = 'none';
  }
  if (modal) {
    modal.hidden = true;
    modal.setAttribute('hidden', '');
    modal.style.display = 'none';
  }
}

window.openReadinessModal = openReadinessModal;
window.closeReadinessModal = closeReadinessModal;
window.openActionConfirmModal = openActionConfirmModal;
window.closeActionConfirmModal = closeActionConfirmModal;

/* ==========================================================================
   DOM Ready & Event Wiring
   ========================================================================== */

document.addEventListener('DOMContentLoaded', () => {
  // 0. Audio Controls
  const soundToggleBtn = document.getElementById('sound-toggle-btn');
  if (soundToggleBtn) soundToggleBtn.addEventListener('click', toggleAudio);

  const testSoundBtn = document.getElementById('test-sound-btn');
  if (testSoundBtn) testSoundBtn.addEventListener('click', () => playGentleAlertSound(true));

  const enableAudioBtn = document.getElementById('enable-audio-btn');
  if (enableAudioBtn) enableAudioBtn.addEventListener('click', enableAudioFromBanner);
  updateAudioUI();

  // Floating Quick Fix button
  const floatingQuickFixBtn = document.getElementById('floating-quick-fix-btn');
  if (floatingQuickFixBtn) {
    floatingQuickFixBtn.addEventListener('click', () => {
      if (selectedAlertForDetails) {
        openFixSystem(selectedAlertForDetails);
      } else if (currentAlerts && currentAlerts.length > 0) {
        const targetAlert = currentAlerts.find(a => !acknowledgedAlertIds.has(getAlertId(a))) || currentAlerts[0];
        selectedAlertForDetails = targetAlert;
        openFixSystem(targetAlert);
      } else {
        showToast('No active alerts to remediate yet. Select an alert once detected.', 'info', 4000);
      }
    });
  }

  // 1. Sidebar & Navigation
  initSidebarState();
  ['home', 'logs', 'permissions'].forEach(view => {
    const link = document.getElementById(`nav-link-${view}`);
    if (link) {
      link.addEventListener('click', e => {
        e.preventDefault();
        navigateTo(view, true);
      });
    }
  });
  window.addEventListener('hashchange', handleHashChange);
  navigateTo(window.location.hash.replace(/^#/, '') || 'home', false);

  const toggleBtn = document.getElementById('toggle-sidebar-btn');
  if (toggleBtn) toggleBtn.addEventListener('click', toggleSidebar);
  const mobileMenuBtn = document.getElementById('mobile-menu-btn');
  if (mobileMenuBtn) mobileMenuBtn.addEventListener('click', openMobileDrawer);
  const closeDrawerBtn = document.getElementById('close-drawer-btn');
  if (closeDrawerBtn) closeDrawerBtn.addEventListener('click', closeMobileDrawer);
  const navBackdrop = document.getElementById('nav-backdrop');
  if (navBackdrop) navBackdrop.addEventListener('click', closeMobileDrawer);

  // 2. Monitoring Controls & Confirmed Clear Active Alerts
  const startBtn = document.getElementById('start-btn');
  if (startBtn) startBtn.addEventListener('click', () => postAction('/api/start'));
  const stopBtn = document.getElementById('stop-btn');
  if (stopBtn) stopBtn.addEventListener('click', () => postAction('/api/stop'));

  const clearBtn = document.getElementById('clear-btn');
  if (clearBtn) clearBtn.addEventListener('click', openClearConfirmModal);
  const clearCloseBtn = document.getElementById('close-clear-modal-btn');
  if (clearCloseBtn) clearCloseBtn.addEventListener('click', closeClearConfirmModal);
  const clearCancelBtn = document.getElementById('clear-cancel-btn');
  if (clearCancelBtn) clearCancelBtn.addEventListener('click', closeClearConfirmModal);
  const clearBackdrop = document.getElementById('clear-confirm-backdrop');
  if (clearBackdrop) clearBackdrop.addEventListener('click', closeClearConfirmModal);
  const clearConfirmBtn = document.getElementById('clear-confirm-btn');
  if (clearConfirmBtn) {
    clearConfirmBtn.addEventListener('click', async () => {
      closeClearConfirmModal();
      homeIncludeCleared = false;
      await postAction('/api/clear');
    });
  }

  const showClearedBtn = document.getElementById('home-show-cleared-btn');
  if (showClearedBtn) {
    showClearedBtn.addEventListener('click', () => {
      homeIncludeCleared = true;
      loadHomeOverview(1);
    });
  }

  const exportJsonBtn = document.getElementById('export-json-btn');
  if (exportJsonBtn) exportJsonBtn.addEventListener('click', () => downloadExport('json'));
  const exportCsvBtn = document.getElementById('export-csv-btn');
  if (exportCsvBtn) exportCsvBtn.addEventListener('click', () => downloadExport('csv'));

  // 3. Home Triage Filters, Sorting, Pagination & Retry
  const triggerHomeFilterRefresh = () => loadHomeOverview(1);
  const homeSearchInput = document.getElementById('home-search-input');
  if (homeSearchInput) {
    homeSearchInput.addEventListener('input', () => {
      if (homeSearchTimer) clearTimeout(homeSearchTimer);
      homeSearchTimer = setTimeout(triggerHomeFilterRefresh, 250);
    });
    homeSearchInput.addEventListener('keydown', e => {
      if (e.key === 'Enter') {
        e.preventDefault();
        if (homeSearchTimer) clearTimeout(homeSearchTimer);
        triggerHomeFilterRefresh();
      }
    });
  }
  ['home-time-filter', 'home-severity-filter', 'home-source-filter', 'home-sort-select'].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.addEventListener('change', triggerHomeFilterRefresh);
  });

  const homeResetBtn = document.getElementById('home-filter-reset-btn');
  if (homeResetBtn) {
    homeResetBtn.addEventListener('click', () => {
      if (homeSearchInput) homeSearchInput.value = '';
      const tf = document.getElementById('home-time-filter');
      const sf = document.getElementById('home-severity-filter');
      const srcf = document.getElementById('home-source-filter');
      const sortF = document.getElementById('home-sort-select');
      if (tf) tf.value = 'all';
      if (sf) sf.value = '';
      if (srcf) srcf.value = '';
      if (sortF) sortF.value = 'time:desc';
      homeIncludeCleared = false;
      loadHomeOverview(1);
    });
  }

  const homePrevBtn = document.getElementById('home-prev-page-btn');
  if (homePrevBtn) homePrevBtn.addEventListener('click', () => loadHomeOverview(homeCurrentPage - 1));
  const homeNextBtn = document.getElementById('home-next-page-btn');
  if (homeNextBtn) homeNextBtn.addEventListener('click', () => loadHomeOverview(homeCurrentPage + 1));
  const homePageSizeSelect = document.getElementById('home-page-size-select');
  if (homePageSizeSelect) {
    homePageSizeSelect.addEventListener('change', e => {
      homePageSize = parseInt(e.target.value, 10) || 25;
      loadHomeOverview(1);
    });
  }
  const homeRetryBtn = document.getElementById('home-retry-btn');
  if (homeRetryBtn) homeRetryBtn.addEventListener('click', () => loadHomeOverview(homeCurrentPage));

  // 4. Details & Fix System Drawers
  const closeDetailsBtn = document.getElementById('close-details-btn');
  if (closeDetailsBtn) closeDetailsBtn.addEventListener('click', closeDetails);
  const detailsBackdrop = document.getElementById('details-backdrop');
  if (detailsBackdrop) detailsBackdrop.addEventListener('click', closeDetails);

  const detailFixBtn = document.getElementById('detail-fix-system-btn');
  if (detailFixBtn) {
    detailFixBtn.addEventListener('click', () => {
      if (selectedAlertForDetails) openFixSystem(selectedAlertForDetails);
    });
  }

  const closeFixBtn = document.getElementById('close-fix-system-btn');
  if (closeFixBtn) closeFixBtn.addEventListener('click', closeFixSystem);
  const fixBackdrop = document.getElementById('fix-system-backdrop');
  if (fixBackdrop) fixBackdrop.addEventListener('click', closeFixSystem);

  // 5. System Logs Controls
  const logsApplyBtn = document.getElementById('logs-apply-btn');
  if (logsApplyBtn) logsApplyBtn.addEventListener('click', () => fetchLogs(1));

  const resetLogsFilters = () => {
    const sInput = document.getElementById('logs-search-input');
    const dPreset = document.getElementById('logs-date-preset');
    const sDate = document.getElementById('logs-start-date');
    const eDate = document.getElementById('logs-end-date');
    const sevF = document.getElementById('logs-severity-filter');
    const srcF = document.getElementById('logs-source-filter');
    const typeF = document.getElementById('logs-type-filter');
    const customD = document.getElementById('logs-custom-date-container');
    if (sInput) sInput.value = '';
    if (dPreset) dPreset.value = 'all';
    if (sDate) sDate.value = '';
    if (eDate) eDate.value = '';
    if (sevF) sevF.value = '';
    if (srcF) srcF.value = '';
    if (typeF) typeF.value = '';
    if (customD) customD.hidden = true;
    fetchLogs(1);
  };

  const logsResetBtn = document.getElementById('logs-reset-btn');
  if (logsResetBtn) logsResetBtn.addEventListener('click', resetLogsFilters);
  const logsEmptyResetBtn = document.getElementById('logs-empty-reset-btn');
  if (logsEmptyResetBtn) logsEmptyResetBtn.addEventListener('click', resetLogsFilters);

  const logsDatePreset = document.getElementById('logs-date-preset');
  const customDateContainer = document.getElementById('logs-custom-date-container');
  if (logsDatePreset && customDateContainer) {
    logsDatePreset.addEventListener('change', () => {
      customDateContainer.hidden = (logsDatePreset.value !== 'custom');
    });
  }

  const logsSearchInput = document.getElementById('logs-search-input');
  if (logsSearchInput) {
    logsSearchInput.addEventListener('keydown', e => {
      if (e.key === 'Enter') {
        e.preventDefault();
        fetchLogs(1);
      }
    });
  }

  const logsPageSizeSelect = document.getElementById('logs-page-size-select');
  if (logsPageSizeSelect) {
    logsPageSizeSelect.addEventListener('change', e => {
      logsPageSize = parseInt(e.target.value, 10) || 25;
      fetchLogs(1);
    });
  }

  const logsFirstPageBtn = document.getElementById('logs-first-page-btn');
  if (logsFirstPageBtn) logsFirstPageBtn.addEventListener('click', () => fetchLogs(1));
  const logsPrevPageBtn = document.getElementById('logs-prev-page-btn');
  if (logsPrevPageBtn) logsPrevPageBtn.addEventListener('click', () => fetchLogs(logsCurrentPage - 1));
  const logsNextPageBtn = document.getElementById('logs-next-page-btn');
  if (logsNextPageBtn) logsNextPageBtn.addEventListener('click', () => fetchLogs(logsCurrentPage + 1));
  const logsLastPageBtn = document.getElementById('logs-last-page-btn');
  if (logsLastPageBtn) logsLastPageBtn.addEventListener('click', () => fetchLogs(logsTotalPages));
  const logsRetryBtn = document.getElementById('logs-retry-btn');
  if (logsRetryBtn) logsRetryBtn.addEventListener('click', () => fetchLogs(logsCurrentPage));

  const logsExportCsvBtn = document.getElementById('logs-export-csv-btn');
  if (logsExportCsvBtn) logsExportCsvBtn.addEventListener('click', () => exportLogs('csv'));
  const logsExportJsonBtn = document.getElementById('logs-export-json-btn');
  if (logsExportJsonBtn) logsExportJsonBtn.addEventListener('click', () => exportLogs('json'));

  const closeLogDetailBtn = document.getElementById('close-log-detail-btn');
  if (closeLogDetailBtn) closeLogDetailBtn.addEventListener('click', closeLogDetail);
  const logDetailBackdrop = document.getElementById('log-detail-backdrop');
  if (logDetailBackdrop) logDetailBackdrop.addEventListener('click', closeLogDetail);

  const copyLogEvidenceBtn = document.getElementById('copy-log-evidence-btn');
  if (copyLogEvidenceBtn) {
    copyLogEvidenceBtn.addEventListener('click', () => {
      const pre = document.getElementById('log-detail-evidence-pre');
      if (pre && navigator.clipboard) {
        navigator.clipboard.writeText(pre.textContent).then(() => {
          const orig = copyLogEvidenceBtn.textContent;
          copyLogEvidenceBtn.textContent = 'Copied';
          setTimeout(() => { copyLogEvidenceBtn.textContent = orig; }, 2000);
        }).catch(() => {});
      }
    });
  }

  // 6. Permission Manager & Response Controls
  const permRefreshWinSecBtn = document.getElementById('perm-refresh-winsec-btn');
  if (permRefreshWinSecBtn) {
    permRefreshWinSecBtn.addEventListener('click', () => {
      fetchWindowsSecuritySettings();
      showToast('Re-checking Windows security settings...', 'info', 2000);
    });
  }

  const permRefreshBtn = document.getElementById('perm-refresh-quarantine-btn');
  if (permRefreshBtn) {
    permRefreshBtn.addEventListener('click', () => {
      fetchPermissionPolicy();
      fetchQuarantineInventory();
      showToast('Quarantine inventory refreshed', 'info', 2000);
    });
  }

  const anomalyPolicyToggle = document.getElementById('perm-anomaly-policy-toggle');
  if (anomalyPolicyToggle) {
    anomalyPolicyToggle.addEventListener('change', () => {
      saveResponsePolicyToggle('anomaly_detection', anomalyPolicyToggle.checked, anomalyPolicyToggle);
    });
  }
  const killPolicyToggle = document.getElementById('perm-kill-policy-toggle');
  if (killPolicyToggle) {
    killPolicyToggle.addEventListener('change', () => {
      saveResponsePolicyToggle('kill_process', killPolicyToggle.checked, killPolicyToggle);
    });
  }
  const quarantinePolicyToggle = document.getElementById('perm-quarantine-policy-toggle');
  if (quarantinePolicyToggle) {
    quarantinePolicyToggle.addEventListener('change', () => {
      saveResponsePolicyToggle('quarantine', quarantinePolicyToggle.checked, quarantinePolicyToggle);
    });
  }

  const manualTermBtn = document.getElementById('perm-manual-terminate-btn');
  if (manualTermBtn) {
    manualTermBtn.addEventListener('click', () => {
      const pidInput = document.getElementById('perm-manual-pid-input');
      const nameInput = document.getElementById('perm-manual-name-input');
      const justInput = document.getElementById('perm-manual-just-input');

      const pid = parseInt(pidInput ? pidInput.value : '', 10);
      const name = nameInput ? nameInput.value.trim() : '';
      const just = justInput ? justInput.value.trim() : '';

      if (!pid || pid <= 0) {
        showToast('Please provide a valid numeric Process ID (PID).', 'error');
        if (pidInput) pidInput.focus();
        return;
      }
      if (!name) {
        showToast('Please provide the expected executable name.', 'error');
        if (nameInput) nameInput.focus();
        return;
      }
      if (FRONTEND_CRITICAL_PROCESSES.has(name.toLowerCase())) {
        showToast(`Termination refused: "${name}" is a protected Windows infrastructure process and can never be killed.`, 'error', 6000);
        return;
      }

      openActionConfirmModal({
        actionType: 'terminate',
        title: 'Authorize Process Termination',
        target: `${name} (PID: ${pid})`,
        reversibility: 'irreversible',
        effectDescription: `Sends termination signal to process "${name}" (PID ${pid}) after revalidating creation timestamp and executable path. This action is IRREVERSIBLE.`,
        pid: pid,
        processName: name
      });

      if (just) {
        const modalJust = document.getElementById('confirm-justification-input');
        if (modalJust) modalJust.value = just;
        updateConfirmSubmitState();
      }
    });
  }

  // Action Modal controls
  const closeConfirmModalBtn = document.getElementById('close-confirm-modal-btn');
  if (closeConfirmModalBtn) closeConfirmModalBtn.addEventListener('click', closeActionConfirmModal);
  const confirmCancelBtn = document.getElementById('confirm-cancel-btn');
  if (confirmCancelBtn) confirmCancelBtn.addEventListener('click', closeActionConfirmModal);
  const confirmBackdrop = document.getElementById('action-confirm-backdrop');
  if (confirmBackdrop) confirmBackdrop.addEventListener('click', closeActionConfirmModal);
  const confirmJustInput = document.getElementById('confirm-justification-input');
  if (confirmJustInput) confirmJustInput.addEventListener('input', updateConfirmSubmitState);
  const confirmCheckbox = document.getElementById('confirm-explicit-checkbox');
  if (confirmCheckbox) confirmCheckbox.addEventListener('change', updateConfirmSubmitState);
  const confirmSubmitBtn = document.getElementById('confirm-submit-btn');
  if (confirmSubmitBtn) confirmSubmitBtn.addEventListener('click', executeConfirmedAction);

  // Readiness Modal controls
  const readinessBtn = document.getElementById('topbar-readiness-btn');
  if (readinessBtn) readinessBtn.addEventListener('click', openReadinessModal);
  const closeReadinessBtn = document.getElementById('close-readiness-modal-btn');
  if (closeReadinessBtn) closeReadinessBtn.addEventListener('click', closeReadinessModal);
  const modalCloseBtn = document.getElementById('readiness-close-btn');
  if (modalCloseBtn) modalCloseBtn.addEventListener('click', closeReadinessModal);
  const readinessBackdrop = document.getElementById('readiness-backdrop');
  if (readinessBackdrop) readinessBackdrop.addEventListener('click', closeReadinessModal);
  const readinessRefreshBtn = document.getElementById('readiness-refresh-btn');
  if (readinessRefreshBtn) readinessRefreshBtn.addEventListener('click', () => fetchReadinessStatus(true));

  // Global Escape key handler
  document.addEventListener('keydown', event => {
    if (event.key === 'Escape') {
      closeDetails();
      closeFixSystem();
      closeLogDetail();
      closeActionConfirmModal();
      closeClearConfirmModal();
      closeReadinessModal();
      closeMobileDrawer();
    }
  });

  // Viewport resize handling
  window.addEventListener('resize', () => {
    if (activeView === 'home') {
      renderTimeline(homeHourlyTimeline);
    }
  });

  // Initial loads & polling (durable DB overview + runtime monitoring state)
  loadStatus();
  loadHomeOverview(1);
  fetchReadinessStatus(false);
  setInterval(() => {
    loadStatus();
    if (activeView === 'home') {
      loadHomeOverview(homeCurrentPage);
    } else {
      pollRecentAlertsForNotifications();
    }
  }, 3000);
});
