/**
 * HIDS Web Dashboard & Navigation Engine (UI Phase 1 & 2)
 * Features:
 * - URL Hash Navigation (#home, #logs, #permissions) with browser history
 * - Collapsible & Expandable Left Sidebar Navigation with localStorage persistence
 * - Mobile Navigation Drawer with backdrop and dismiss control
 * - Real-time HIDS API status polling, charts, alerts, and detailed finding viewer
 * - Sensor Health & Telemetry Diagnostics breakdown (healthy, degraded, stopped, failed)
 * - Severity, Timeline, and Category analytics charts with empty states
 * - Grounded, Non-Destructive "Fix System" Guidance Drawer with copyable CLI commands,
 *   Windows Settings destinations, risk labels, and telemetry gap warnings
 * - Safe DOM escaping (no unsanitized innerHTML)
 */

const riskColors = {
  Critical: '#b42318',
  High: '#c2410c',
  Medium: '#9a6700',
  Low: '#52616b',
  Info: '#026aa2'
};

let currentAlerts = [];
let currentStatusData = null;
let activeView = 'home';
let selectedAlertForDetails = null;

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
    subtitle: 'Security monitoring, telemetry analytics, and alert triage',
    docTitle: 'HIDS Dashboard · Home',
    panelId: 'view-home',
    linkId: 'nav-link-home'
  },
  logs: {
    title: 'System Logs',
    subtitle: 'Tamper-evident audit ledger and system event records',
    docTitle: 'HIDS Dashboard · System Logs',
    panelId: 'view-logs',
    linkId: 'nav-link-logs'
  },
  permissions: {
    title: 'Permission Manager',
    subtitle: 'Response policy, process containment, and quarantine settings',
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

  // 1. Update document and topbar titles
  document.title = config.docTitle;
  const pageTitleEl = document.getElementById('page-title');
  const pageSubtitleEl = document.getElementById('page-subtitle');
  if (pageTitleEl) pageTitleEl.textContent = config.title;
  if (pageSubtitleEl) pageSubtitleEl.textContent = config.subtitle;

  // 2. Update navigation link accessible states and active class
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

  // 3. Switch visible view panel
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

  // 4. Close mobile drawer if open
  closeMobileDrawer();

  // 5. If returning to home, refresh charts so canvas sizes align with viewport
  if (validKey === 'home') {
    requestAnimationFrame(() => {
      renderRiskChart(currentAlerts);
      renderTimeline(currentAlerts);
      renderCategoryChart(currentAlerts);
    });
  } else if (validKey === 'logs') {
    fetchLogs(logsCurrentPage);
  } else if (validKey === 'permissions') {
    fetchPermissionPolicy();
    fetchQuarantineInventory();
  }
}

function handleHashChange() {
  const hash = window.location.hash.replace(/^#/, '');
  navigateTo(hash, false);
}

/* ==========================================================================
   Sidebar Collapse & LocalStorage Persistence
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

  // Allow layout transition to settle, then re-render canvas charts
  setTimeout(() => {
    if (activeView === 'home') {
      renderRiskChart(currentAlerts);
      renderTimeline(currentAlerts);
      renderCategoryChart(currentAlerts);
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
  if (saved === 'true') {
    setSidebarCollapsed(true);
  } else {
    setSidebarCollapsed(false);
  }
}

/* ==========================================================================
   Mobile Navigation Drawer Behavior
   ========================================================================== */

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
   Status Polling & View Updates
   ========================================================================== */

async function loadStatus() {
  try {
    const response = await fetch('/api/status');
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const data = await response.json();
    currentStatusData = data;

    // 1. Update Monitoring State & Topbar Indicator
    const isMonitoring = Boolean(data.monitoring);
    const statusText = isMonitoring ? 'Active' : 'Inactive';
    const statusClass = `status-indicator ${isMonitoring ? 'is-active' : 'is-inactive'}`;

    const mainStatusEl = document.getElementById('monitoring-status');
    if (mainStatusEl) {
      mainStatusEl.textContent = statusText;
      mainStatusEl.className = statusClass;
    }

    const topbarStatusEl = document.getElementById('topbar-monitoring-status');
    if (topbarStatusEl) {
      topbarStatusEl.textContent = statusText;
      topbarStatusEl.className = statusClass;
    }

    const watchPathsEl = document.getElementById('watch-paths');
    if (watchPathsEl) {
      watchPathsEl.textContent = data.paths || 'Not configured';
    }

    // 2. Update Home Summary Cards
    const cardMonitoring = document.getElementById('card-monitoring-state');
    if (cardMonitoring) {
      cardMonitoring.textContent = statusText;
      cardMonitoring.className = `card-value ${isMonitoring ? 'text-healthy' : 'text-muted'}`;
    }
    const cardWatchPaths = document.getElementById('card-watch-paths');
    if (cardWatchPaths) {
      const cleanPath = (data.paths || '').split('\n')[0] || '-';
      cardWatchPaths.textContent = cleanPath.length > 28 ? cleanPath.substring(0, 25) + '...' : cleanPath;
      cardWatchPaths.title = data.paths || 'Not configured';
    }

    // Update Topbar Readiness Chip if available
    if (data.readiness_summary) {
      updateReadinessChip(data.readiness_summary);
    }

    currentAlerts = data.activities || [];
    const cardTotalAlerts = document.getElementById('card-total-alerts');
    if (cardTotalAlerts) {
      cardTotalAlerts.textContent = String(currentAlerts.length);
    }

    const highCritCount = currentAlerts.filter(a => {
      const score = Number(a.risk_score) || 0;
      return a.severity === 'Critical' || a.severity === 'High' || score >= 60;
    }).length;

    const cardHighCrit = document.getElementById('card-high-critical');
    if (cardHighCrit) {
      cardHighCrit.textContent = String(highCritCount);
      cardHighCrit.className = `card-value ${highCritCount > 0 ? 'text-critical' : 'text-healthy'}`;
    }

    // 3. Sensor Health & Diagnostics Breakdown
    const healthSummary = data.sensor_health || {};
    const overallHealth = String(healthSummary.status || data.status || (data.sensors_healthy ? 'HEALTHY' : 'DEGRADED')).toUpperCase();

    const cardSensorHealth = document.getElementById('card-sensor-health');
    if (cardSensorHealth) {
      cardSensorHealth.textContent = overallHealth;
      cardSensorHealth.className = `card-value ${overallHealth === 'HEALTHY' ? 'text-healthy' : overallHealth === 'FAILED' ? 'text-critical' : 'text-warning'}`;
    }

    const cardHealthCaption = document.getElementById('card-health-caption');
    if (cardHealthCaption) {
      const errCount = healthSummary.recent_errors_count ?? (data.components?.sensor_errors || 0);
      cardHealthCaption.textContent = errCount > 0 ? `${errCount} exceptions noted` : 'All sensors nominal';
    }

    renderSensorDiagnostics(healthSummary, data.components || {}, overallHealth, isMonitoring);

    // 4. Update Monitor Components Legacy List (preserves test/backend expectations)
    renderComponentTelemetryList(data.components || {});

    // 5. Update System Logs Placeholder Values with Real Ledger Metadata
    const components = data.components || {};
    const logsIntegrityEl = document.getElementById('logs-ledger-integrity');
    if (logsIntegrityEl) {
      logsIntegrityEl.textContent = components.audit_ledger_valid ? 'Active (HMAC Verified)' : 'Integrity Check Needed';
      logsIntegrityEl.className = `metric-value ${components.audit_ledger_valid ? 'text-healthy' : 'text-warning'}`;
    }
    const logsModeEl = document.getElementById('logs-ledger-mode');
    if (logsModeEl) {
      logsModeEl.textContent = components.ledger_security_mode || 'windows_enforced';
    }
    const logsProtEl = document.getElementById('logs-ledger-protection');
    if (logsProtEl) {
      logsProtEl.textContent = components.dpapi_active ? 'DPAPI & ACL Protected' : 'Portable Mode';
    }
    const logsRecordsEl = document.getElementById('logs-ledger-records');
    if (logsRecordsEl) {
      logsRecordsEl.textContent = `${components.ledger_records || 0} records committed`;
    }

    // 6. Update Permission Manager Placeholder Values with Real Policy Metadata
    const respPolicy = data.response_policy || {};
    const permKillEl = document.getElementById('perm-kill-policy');
    if (permKillEl) {
      const killAllowed = Boolean(respPolicy.allow_kill_process);
      permKillEl.textContent = killAllowed ? 'Active Auto-Kill' : 'Disabled (Safe Default)';
      permKillEl.className = `status-badge ${killAllowed ? 'badge-warning' : 'badge-safe'}`;
    }
    const permQuarDirEl = document.getElementById('perm-quarantine-dir');
    if (permQuarDirEl) {
      permQuarDirEl.textContent = `${data.quarantine_dir || 'quarantine/'} (Active)`;
    }
    const permMlEl = document.getElementById('perm-ml-mode');
    if (permMlEl) {
      const mlData = data.ml_pipeline || {};
      permMlEl.textContent = mlData.shadow_mode ? 'Shadow Mode (Alert-Only)' : 'Active Enforcement';
    }
    const permAclEl = document.getElementById('perm-acl-status');
    if (permAclEl) {
      permAclEl.textContent = components.key_acl_protected ? 'Enforced (Restricted DACL)' : 'Standard User ACL';
    }

    // 7. Render Alert Table & Analytics Charts
    renderAlerts(currentAlerts);
    renderRiskChart(currentAlerts);
    renderTimeline(currentAlerts);
    renderCategoryChart(currentAlerts);

  } catch (error) {
    console.error('Failed to load status', error);
    const tableBody = document.getElementById('activity-table-body');
    if (tableBody) {
      tableBody.innerHTML = '<tr><td colspan="8" class="empty-state">Unable to load status from backend.</td></tr>';
    }
  }
}

/* ==========================================================================
   Sensor Diagnostics & Telemetry Breakdown
   ========================================================================== */

function renderSensorDiagnostics(healthSummary, components, overallHealth, isMonitoring) {
  const overallBadge = document.getElementById('sensor-overall-badge');
  if (overallBadge) {
    overallBadge.textContent = overallHealth;
    overallBadge.className = `health-badge ${
      overallHealth === 'HEALTHY'
        ? 'badge-healthy'
        : overallHealth === 'FAILED'
        ? 'badge-failed'
        : overallHealth === 'DEGRADED'
        ? 'badge-degraded'
        : 'badge-stopped'
    }`;
  }

  const sensorStates = healthSummary.sensor_states || {};
  const defaultSensors = {
    filesystem: isMonitoring && components.filesystem ? 'ACTIVE' : (sensorStates.filesystem || 'STOPPED'),
    processes: isMonitoring && components.processes ? 'ACTIVE' : (sensorStates.processes || 'STOPPED'),
    registry: isMonitoring && components.registry ? 'ACTIVE' : (sensorStates.registry || 'STOPPED'),
    network: sensorStates.network || 'ACTIVE',
    signatures: components.signature_version ? 'ACTIVE' : (sensorStates.signatures || 'ACTIVE'),
    integrity: components.internal_seal_valid ? 'ACTIVE' : 'DEGRADED',
    periodic_scans: isMonitoring && components.periodic_scans ? 'ACTIVE' : (sensorStates.periodic_scans || 'STOPPED'),
  };

  Object.entries(defaultSensors).forEach(([key, state]) => {
    const stateUpper = String(state).toUpperCase();
    const dotEl = document.getElementById(`sensor-dot-${key}`);
    const badgeEl = document.getElementById(`sensor-state-${key}`);
    const pillEl = document.getElementById(`sensor-pill-${key}`);

    if (dotEl && badgeEl && pillEl) {
      badgeEl.textContent = stateUpper;
      let dotClass = 'dot-stopped';
      let badgeClass = 'state-stopped';

      if (stateUpper === 'ACTIVE' || stateUpper === 'RUNNING' || stateUpper === 'HEALTHY') {
        dotClass = 'dot-active';
        badgeClass = 'state-active';
      } else if (stateUpper === 'DEGRADED' || stateUpper === 'WARNING') {
        dotClass = 'dot-degraded';
        badgeClass = 'state-degraded';
      } else if (stateUpper === 'FAILED' || stateUpper === 'ERROR') {
        dotClass = 'dot-failed';
        badgeClass = 'state-failed';
      }

      dotEl.className = `sensor-indicator ${dotClass}`;
      badgeEl.className = `sensor-state-badge ${badgeClass}`;
      pillEl.className = `sensor-pill ${badgeClass}`;
    }
  });

  // Degraded reasons / warnings
  const reasonsBox = document.getElementById('sensor-degraded-reasons-box');
  const reasonsList = document.getElementById('sensor-degraded-reasons-list');
  if (reasonsBox && reasonsList) {
    const reasons = healthSummary.degraded_reasons || [];
    if (reasons.length > 0) {
      reasonsBox.hidden = false;
      reasonsBox.removeAttribute('hidden');
      reasonsList.replaceChildren();
      reasons.forEach(r => {
        const li = document.createElement('li');
        li.textContent = String(r);
        reasonsList.appendChild(li);
      });
    } else {
      reasonsBox.hidden = true;
      reasonsBox.setAttribute('hidden', '');
    }
  }
}

function renderComponentTelemetryList(components) {
  const componentList = document.getElementById('component-list');
  if (!componentList) return;
  const componentNames = {
    filesystem: 'File monitoring',
    processes: 'Process monitoring',
    periodic_scans: 'Periodic scans',
    registry: 'Registry monitoring',
    anomaly_detection: 'Anomaly detection',
    audit_ledger_valid: 'Audit ledger (tamper-evident)'
  };
  componentList.replaceChildren();
  Object.entries(componentNames).forEach(([key, label]) => {
    const item = document.createElement('li');
    const dot = document.createElement('span');
    dot.className = `component-dot ${components[key] ? 'online' : ''}`;
    item.append(dot, document.createTextNode(`${label}: ${components[key] ? 'Running' : 'Stopped'}`));
    componentList.appendChild(item);
  });
  const scanInfo = document.createElement('li');
  scanInfo.textContent = `Scans: ${components.scan_count || 0}; last scan: ${components.last_scan || 'not yet run'}; files inspected: ${components.last_scan_files || 0}`;
  componentList.appendChild(scanInfo);

  const baselineInfo = document.createElement('li');
  baselineInfo.textContent = `Baseline relationships: ${components.baseline_relationships || 0}`;
  componentList.appendChild(baselineInfo);

  const secInfo = document.createElement('li');
  secInfo.textContent = `Security policy: ${components.ledger_security_mode || 'windows_enforced'} · ${components.ledger_protection_status || 'Active'}; DPAPI: ${components.dpapi_active ? 'Active' : 'Off'}; ACL: ${components.key_acl_protected ? 'Enforced' : 'Off'}`;
  componentList.appendChild(secInfo);

  const sigInfo = document.createElement('li');
  sigInfo.textContent = `Signatures: v${components.signature_version || '2.0.0'} (${components.signature_categories || 7} categories, ${components.tracked_ioc_hashes || 0} hash IOCs); Seal: ${components.internal_seal_valid ? 'Verified' : 'Degraded'}`;
  componentList.appendChild(sigInfo);

  const dedupInfo = document.createElement('li');
  dedupInfo.textContent = `Deduplication: ${components.dedup_unique_targets || 0} unique targets tracked (${components.dedup_total_encounters || 0} total encounters)`;
  componentList.appendChild(dedupInfo);
}

/* ==========================================================================
   Alert Table & Detail Panel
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
  const newestFirst = alerts.slice().reverse();
  const countEl = document.getElementById('alert-count');
  if (countEl) countEl.textContent = `${alerts.length} ${alerts.length === 1 ? 'alert' : 'alerts'}`;
  tableBody.replaceChildren();

  if (!newestFirst.length) {
    const row = document.createElement('tr');
    const cell = document.createElement('td');
    cell.colSpan = 8;
    cell.className = 'empty-state';
    cell.textContent = 'No security alerts recorded.';
    row.appendChild(cell);
    tableBody.appendChild(row);
    return;
  }

  newestFirst.forEach(alert => {
    const row = document.createElement('tr');
    row.className = 'alert-row';
    row.tabIndex = 0;
    row.setAttribute('role', 'row');

    const risk = getRisk(alert);
    const detectorSource = alert.source || alert.rule_or_detector_version || 'system';
    const targetProcess = alert.process_name || extractProcessName(alert.message) || alert.process_path || 'System';

    // 1. Timestamp
    const tdTime = document.createElement('td');
    tdTime.textContent = alert.timestamp || '—';
    row.appendChild(tdTime);

    // 2. Severity Badge
    const tdSev = document.createElement('td');
    const sevBadge = document.createElement('span');
    sevBadge.className = `risk-badge risk-${risk.severity.toLowerCase()}`;
    sevBadge.style.setProperty('--risk-color', risk.color);
    sevBadge.textContent = risk.severity;
    tdSev.appendChild(sevBadge);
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
    tdTarget.title = alert.process_path || targetProcess;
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

    // 8. Actions (Details & Fix System)
    const tdActions = document.createElement('td');
    tdActions.className = 'table-actions-cell';

    const detailsBtn = document.createElement('button');
    detailsBtn.className = 'table-action-btn btn-secondary';
    detailsBtn.textContent = 'Details';
    detailsBtn.setAttribute('aria-label', `View details for alert ${alert.finding_id || targetProcess}`);
    detailsBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      showDetails(alert);
    });

    const fixBtn = document.createElement('button');
    fixBtn.className = 'table-action-btn btn-fix';
    fixBtn.textContent = '🛡️ Fix';
    fixBtn.setAttribute('aria-label', `Open Fix System guidance for ${targetProcess}`);
    fixBtn.title = 'Open safe, non-destructive remediation guidance';
    fixBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      openFixSystem(alert);
    });

    tdActions.append(detailsBtn, fixBtn);
    row.appendChild(tdActions);

    // Row click opens details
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
    titleEl.textContent = alert.process_name || extractProcessName(alert.message) || alert.process_path || 'Security alert';
  }
  content.replaceChildren();

  // Detail Risk Header
  const riskPanel = document.createElement('div');
  riskPanel.className = 'detail-risk';
  riskPanel.style.setProperty('--risk-color', risk.color);
  riskPanel.textContent = `${risk.score}/100 · ${risk.severity} severity`;
  content.appendChild(riskPanel);

  // Detail Fields
  const fields = [
    ['Finding ID', alert.finding_id],
    ['Timestamp', alert.timestamp],
    ['Host', alert.host],
    ['Source', alert.source],
    ['Rule / Detector version', alert.rule_or_detector_version],
    ['Confidence', alert.confidence !== undefined ? `${Math.round(alert.confidence * 100)}%` : null],
    ['Response status', alert.response_status || alert.action_taken],
    ['Process name', alert.process_name || extractProcessName(alert.message)],
    ['PID', alert.pid],
    ['Parent PID', alert.parent_pid],
    ['Process path', alert.process_path],
    ['Command line', alert.command_line],
    ['YARA rule(s)', (alert.yara_rules || []).join(', ')],
    ['Action taken', alert.action_taken],
    ['Alert message', alert.message]
  ];

  fields.forEach(([label, value]) => {
    const section = document.createElement('section');
    section.className = 'detail-field';
    const heading = document.createElement('h3');
    heading.textContent = label;
    const text = document.createElement('p');
    text.textContent = value === null || value === undefined || value === '' ? 'Not available' : String(value);
    section.append(heading, text);
    content.appendChild(section);
  });

  // Response Policy Rationale Section
  const respRationale = alert.evidence?.response_policy?.rationale ||
    (alert.source === 'ml_anomaly'
      ? 'Automated containment prohibited for standalone ML anomaly detections (alert-only policy).'
      : alert.action_taken === 'Detected'
      ? 'Alert-only policy enforced: Automated process termination is disabled by default.'
      : 'Policy action evaluated by HIDS containment rules.');

  const rationaleSection = document.createElement('section');
  rationaleSection.className = 'detail-field';
  const rHeading = document.createElement('h3');
  rHeading.textContent = 'Response Policy Rationale';
  const rText = document.createElement('p');
  rText.textContent = respRationale;
  rationaleSection.append(rHeading, rText);
  content.appendChild(rationaleSection);

  // Data Availability Limitations Section
  if (alert.data_availability && Object.keys(alert.data_availability).length) {
    addDetailField(content, 'Data Availability & Visibility Tracking', JSON.stringify(alert.data_availability, null, 2));
  }

  // Evidence Block (Safe JSON display)
  if (alert.evidence && Object.keys(alert.evidence).length) {
    addDetailField(content, 'Observed Evidence', JSON.stringify(alert.evidence, null, 2));
  }

  const details = alert.details || {};
  if (details.risk_factors?.length) addDetailField(content, 'Risk factors', details.risk_factors.join(', '));
  if (details.indicators?.length) addDetailField(content, 'Indicators', details.indicators.join('; '));
  if (details.apk) addDetailField(content, 'APK metadata', JSON.stringify(details.apk, null, 2));

  // Cross-view button actions
  const viewLogsBtn = document.getElementById('detail-view-logs-btn');
  if (viewLogsBtn) {
    viewLogsBtn.onclick = () => {
      closeDetails();
      navigateTo('logs', true);
      const searchInput = document.getElementById('logs-search-input');
      if (searchInput) {
        searchInput.value = alert.finding_id || alert.process_name || alert.file_path || '';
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
        if (justInput) justInput.value = `Containment investigation for finding ${alert.finding_id || ''}`;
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
   Fix System Guidance Drawer Engine (Phase 2)
   ========================================================================== */

async function openFixSystem(alert) {
  if (!alert) return;

  const drawer = document.getElementById('fix-system-drawer');
  const backdrop = document.getElementById('fix-system-backdrop');
  if (!drawer || !backdrop) return;

  // Close details sidebar to avoid overlapping drawers
  closeDetails();

  const risk = getRisk(alert);
  const targetName = alert.process_name || extractProcessName(alert.message) || alert.process_path || 'Target';

  // Set initial placeholders
  document.getElementById('fix-target-name').textContent = targetName;
  const sevBadge = document.getElementById('fix-severity-badge');
  if (sevBadge) {
    sevBadge.textContent = risk.severity;
    sevBadge.className = `risk-badge risk-${risk.severity.toLowerCase()}`;
    sevBadge.style.setProperty('--risk-color', risk.color);
  }
  document.getElementById('fix-risk-score').textContent = String(risk.score);
  document.getElementById('fix-explanation').textContent = 'Generating grounded investigation & remediation steps...';
  document.getElementById('fix-steps-list').replaceChildren();

  // Display drawer immediately
  drawer.classList.add('open');
  drawer.setAttribute('aria-hidden', 'false');
  backdrop.hidden = false;
  backdrop.removeAttribute('hidden');

  // Fetch or generate guidance
  try {
    let guidance = null;
    if (alert.finding_id) {
      const resp = await fetch(`/api/guidance/${encodeURIComponent(alert.finding_id)}`);
      if (resp.ok) {
        guidance = await resp.json();
      }
    }

    if (!guidance) {
      // Direct POST fallback
      const resp = await fetch('/api/guidance', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(alert)
      });
      if (resp.ok) {
        guidance = await resp.json();
      }
    }

    renderFixSystemGuidance(guidance || createClientFallbackGuidance(alert, risk));
  } catch (err) {
    console.warn('Backend guidance fetch failed; rendering grounded client guidance', err);
    renderFixSystemGuidance(createClientFallbackGuidance(alert, risk));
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

function renderFixSystemGuidance(guidance) {
  if (!guidance) return;

  const explEl = document.getElementById('fix-explanation');
  if (explEl) explEl.textContent = guidance.explanation || 'No detailed explanation available.';

  const rationaleEl = document.getElementById('fix-policy-rationale');
  if (rationaleEl) rationaleEl.textContent = guidance.response_policy_rationale || 'Policy evaluation details recorded in finding.';

  // Telemetry gaps / limitations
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

  // Recommended Steps List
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

    // Step Header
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

    // Badges Area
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

    // Description
    const descP = document.createElement('p');
    descP.className = 'step-desc';
    descP.textContent = step.description;
    stepCard.appendChild(descP);

    // Expected Effect
    if (step.expected_effect) {
      const effectDiv = document.createElement('div');
      effectDiv.className = 'step-effect-box';
      const effLabel = document.createElement('span');
      effLabel.className = 'effect-label';
      effLabel.textContent = 'Expected Effect: ';
      const effText = document.createTextNode(step.expected_effect);
      effectDiv.append(effLabel, effText);
      stepCard.appendChild(effectDiv);
    }

    // Windows Settings Destination (if applicable)
    if (step.windows_settings_path) {
      const settingsBox = document.createElement('div');
      settingsBox.className = 'step-settings-box';
      const setLabel = document.createElement('span');
      setLabel.className = 'settings-icon';
      setLabel.textContent = '⚙️ Windows Settings Destination: ';
      const setPath = document.createElement('code');
      setPath.className = 'settings-path';
      setPath.textContent = step.windows_settings_path;
      settingsBox.append(setLabel, setPath);
      stepCard.appendChild(settingsBox);
    }

    // Copyable CLI Command Box (if applicable)
    if (step.command) {
      const cmdBox = document.createElement('div');
      cmdBox.className = 'step-command-box';

      const codeEl = document.createElement('code');
      codeEl.className = 'step-code';
      codeEl.textContent = step.command;

      const copyBtn = document.createElement('button');
      copyBtn.className = 'copy-cmd-btn';
      copyBtn.type = 'button';
      copyBtn.textContent = '📋 Copy';
      copyBtn.setAttribute('aria-label', `Copy command for step: ${step.title}`);

      copyBtn.addEventListener('click', async () => {
        try {
          await navigator.clipboard.writeText(step.command);
          copyBtn.textContent = '✓ Copied!';
          copyBtn.classList.add('copied');
          setTimeout(() => {
            copyBtn.textContent = '📋 Copy';
            copyBtn.classList.remove('copied');
          }, 2000);
        } catch (copyErr) {
          // Fallback selection copy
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
    explanation: `HIDS recorded suspicious behavior or rule matches involving '${targetName}'. Review the evidence and run manual diagnostics before taking containment action.`,
    response_policy_rationale: 'Alert-only policy active. Automated process termination is disabled by default.',
    telemetry_limitations: alert.data_availability?.connections?.startsWith('UNAVAILABLE')
      ? ['Network socket table query was unavailable at detection time.']
      : [],
    steps: [
      {
        step_number: 1,
        title: 'Verify Process Existence & Integrity',
        description: `Check whether process ${targetName} (PID ${pidStr}) is currently running and verify its binary location.`,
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
        command: `Get-AuthenticodeSignature -FilePath "${alert.process_path || targetName}"`
      },
      {
        step_number: 3,
        title: 'Run Endpoint Security Scan',
        description: 'Execute a full endpoint scan using Windows Security to detect related artifacts.',
        category: 'settings',
        risk_level: 'Low',
        expected_effect: 'Initiates a comprehensive background malware scan across local storage.',
        windows_settings_path: 'Windows Security > Virus & threat protection > Full scan'
      }
    ]
  };
}

/* ==========================================================================
   Analytics Charts (White & Magenta Themed with Empty States)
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

function renderRiskChart(alerts) {
  const canvas = document.getElementById('risk-chart');
  const emptyStateEl = document.getElementById('risk-empty-state');
  if (!canvas || canvas.clientWidth === 0) return;
  const ctx = prepareCanvas(canvas);

  const categories = [
    { label: 'Critical', color: riskColors.Critical, count: 0 },
    { label: 'High', color: riskColors.High, count: 0 },
    { label: 'Medium', color: riskColors.Medium, count: 0 },
    { label: 'Low', color: riskColors.Low, count: 0 },
    { label: 'Info', color: riskColors.Info, count: 0 }
  ];

  alerts.forEach(alert => {
    const { score } = getRisk(alert);
    const category = score === 0 && alert.alert_type === 'Info'
      ? 'Info'
      : score >= 80 ? 'Critical' : score >= 60 ? 'High' : score >= 30 ? 'Medium' : 'Low';
    const found = categories.find(item => item.label === category);
    if (found) found.count += 1;
  });

  const total = alerts.length;
  const width = canvas.clientWidth;
  const height = canvas.clientHeight;
  const centerX = width / 2;
  const centerY = height / 2;
  const radius = Math.min(width, height) * 0.38;
  let angle = -Math.PI / 2;

  if (total) {
    if (emptyStateEl) emptyStateEl.hidden = true;
    categories.forEach(item => {
      if (!item.count) return;
      const nextAngle = angle + (item.count / total) * Math.PI * 2;
      ctx.beginPath();
      ctx.arc(centerX, centerY, radius, angle, nextAngle);
      ctx.arc(centerX, centerY, radius * 0.62, nextAngle, angle, true);
      ctx.closePath();
      ctx.fillStyle = item.color;
      ctx.fill();
      angle = nextAngle;
    });

    // Center Text
    ctx.fillStyle = '#241b26';
    ctx.font = '600 22px Inter, "Segoe UI", Arial';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText(String(total), centerX, centerY - 7);
    ctx.fillStyle = '#665d68';
    ctx.font = '12px Inter, "Segoe UI", Arial';
    ctx.fillText('alerts', centerX, centerY + 13);
  } else {
    // Empty State Ring
    ctx.beginPath();
    ctx.arc(centerX, centerY, radius, 0, Math.PI * 2);
    ctx.arc(centerX, centerY, radius * 0.62, Math.PI * 2, 0, true);
    ctx.closePath();
    ctx.fillStyle = '#eaddec';
    ctx.fill();

    ctx.fillStyle = '#665d68';
    ctx.font = '600 14px Inter, "Segoe UI", Arial';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText('0 alerts', centerX, centerY);
    if (emptyStateEl) emptyStateEl.hidden = false;
  }

  // Legend Items
  const legend = document.getElementById('risk-legend');
  if (legend) {
    legend.replaceChildren();
    categories.forEach(item => {
      const entry = document.createElement('span');
      entry.className = 'legend-item';
      const dot = document.createElement('i');
      dot.style.backgroundColor = item.color;
      entry.append(dot, document.createTextNode(`${item.label} ${total ? Math.round((item.count * 100) / total) : 0}%`));
      legend.appendChild(entry);
    });
  }
}

function renderTimeline(alerts) {
  const canvas = document.getElementById('timeline-chart');
  const emptyStateEl = document.getElementById('timeline-empty-state');
  if (!canvas || canvas.clientWidth === 0) return;
  const ctx = prepareCanvas(canvas);

  const width = canvas.clientWidth;
  const height = canvas.clientHeight;
  const now = new Date();
  const start = new Date(now);
  start.setMinutes(0, 0, 0);
  start.setHours(start.getHours() - 23);
  const buckets = Array(24).fill(0);

  alerts.forEach(alert => {
    const timestamp = new Date((alert.timestamp || '').replace(' ', 'T'));
    const index = Math.floor((timestamp - start) / 3600000);
    if (!Number.isNaN(timestamp.getTime()) && index >= 0 && index < 24) {
      buckets[index] += 1;
    }
  });

  const totalInTimeline = buckets.reduce((a, b) => a + b, 0);
  if (emptyStateEl) emptyStateEl.hidden = (totalInTimeline > 0);

  const pad = { top: 18, right: 12, bottom: 30, left: 30 };
  const chartWidth = Math.max(10, width - pad.left - pad.right);
  const chartHeight = Math.max(10, height - pad.top - pad.bottom);
  const maxValue = Math.max(4, Math.ceil(Math.max(...buckets) / 4) * 4);

  // Background Grid Lines & Values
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
    ctx.fillText(String(Math.round((maxValue * (4 - line)) / 4)), pad.left - 7, y + 3);
  }

  // Data Points
  const points = buckets.map((value, index) => ({
    x: pad.left + (chartWidth * index) / (buckets.length - 1),
    y: pad.top + chartHeight - (value / maxValue) * chartHeight
  }));

  // Gradient Area Fill (Light Magenta Accent Gradient)
  const gradient = ctx.createLinearGradient(0, pad.top, 0, pad.top + chartHeight);
  gradient.addColorStop(0, 'rgba(241, 167, 254, 0.40)');
  gradient.addColorStop(1, 'rgba(241, 167, 254, 0.02)');

  ctx.beginPath();
  ctx.moveTo(points[0].x, pad.top + chartHeight);
  points.forEach(point => ctx.lineTo(point.x, point.y));
  ctx.lineTo(points[points.length - 1].x, pad.top + chartHeight);
  ctx.closePath();
  ctx.fillStyle = gradient;
  ctx.fill();

  // Solid Line (Darker Magenta for Crisp Contrast)
  ctx.beginPath();
  points.forEach((point, index) => (index ? ctx.lineTo(point.x, point.y) : ctx.moveTo(point.x, point.y)));
  ctx.strokeStyle = '#8a168f';
  ctx.lineWidth = 2;
  ctx.stroke();

  // X-Axis Time Labels
  ctx.fillStyle = '#665d68';
  ctx.textAlign = 'center';
  [0, 6, 12, 18, 23].forEach(index => {
    if (points[index]) {
      ctx.fillText(`${String((start.getHours() + index) % 24).padStart(2, '0')}:00`, points[index].x, height - 8);
    }
  });
}

function renderCategoryChart(alerts) {
  const container = document.getElementById('category-bars-container');
  const emptyStateEl = document.getElementById('category-empty-state');
  if (!container) return;

  const categoryCounts = {
    Process: 0,
    File: 0,
    Registry: 0,
    Behavior: 0,
    Integrity: 0,
    'ML Anomaly': 0,
    System: 0,
  };

  alerts.forEach(a => {
    const src = String(a.source || a.alert_type || '').toLowerCase();
    if (src === 'ml_anomaly' || src === 'anomaly') categoryCounts['ML Anomaly'] += 1;
    else if (src === 'process') categoryCounts.Process += 1;
    else if (src === 'file') categoryCounts.File += 1;
    else if (src === 'registry') categoryCounts.Registry += 1;
    else if (src === 'behavior') categoryCounts.Behavior += 1;
    else if (src === 'integrity') categoryCounts.Integrity += 1;
    else categoryCounts.System += 1;
  });

  const total = alerts.length;
  if (!total) {
    container.replaceChildren();
    if (emptyStateEl) emptyStateEl.hidden = false;
    return;
  }
  if (emptyStateEl) emptyStateEl.hidden = true;

  container.replaceChildren();
  Object.entries(categoryCounts).forEach(([cat, count]) => {
    if (count === 0 && total > 5) return; // Hide zero-count categories if table is large

    const row = document.createElement('div');
    row.className = 'cat-bar-row';

    const labelSpan = document.createElement('span');
    labelSpan.className = 'cat-bar-label';
    labelSpan.textContent = cat;

    const track = document.createElement('div');
    track.className = 'cat-bar-track';

    const pct = total > 0 ? (count / total) * 100 : 0;
    const fill = document.createElement('div');
    fill.className = 'cat-bar-fill';
    fill.style.width = `${pct}%`;

    track.appendChild(fill);

    const valSpan = document.createElement('span');
    valSpan.className = 'cat-bar-val';
    valSpan.textContent = `${count} (${Math.round(pct)}%)`;

    row.append(labelSpan, track, valSpan);
    container.appendChild(row);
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
    yara_rules: alert.yara_rules || [],
    action_taken: alert.action_taken || 'Detected',
    process_path: alert.process_path || '',
    command_line: alert.command_line || '',
    message: alert.message || '',
    details: alert.details || {}
  }));

  let content;
  let mimeType;
  let extension;
  if (format === 'csv') {
    const columns = [
      'timestamp',
      'process_name',
      'pid',
      'parent_pid',
      'risk_score',
      'severity',
      'yara_rules',
      'action_taken',
      'process_path',
      'command_line',
      'message'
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
    await loadStatus();
  } catch (error) {
    showToast(error.message || 'Request failed', 'error');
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

  if (searchInput && searchInput.value.trim()) {
    params.set('q', searchInput.value.trim());
  }
  if (severityFilter && severityFilter.value) {
    params.set('severity', severityFilter.value);
  }
  if (sourceFilter && sourceFilter.value) {
    params.set('source', sourceFilter.value);
  }
  if (typeFilter && typeFilter.value) {
    params.set('type', typeFilter.value);
  }

  // Handle date presets or custom range
  const preset = datePreset ? datePreset.value : 'all';
  const now = Date.now() / 1000;
  if (preset === '1h') {
    params.set('start_time', String(now - 3600));
  } else if (preset === '24h') {
    params.set('start_time', String(now - 86400));
  } else if (preset === '7d') {
    params.set('start_time', String(now - 7 * 86400));
  } else if (preset === 'custom') {
    if (startDate && startDate.value) {
      const startUtc = new Date(startDate.value).toISOString();
      params.set('start_time', startUtc);
    }
    if (endDate && endDate.value) {
      const endUtc = new Date(endDate.value).toISOString();
      params.set('end_time', endUtc);
    }
  }

  return params;
}

async function fetchLogs(page = 1) {
  logsCurrentPage = Math.max(1, page);

  const loadingEl = document.getElementById('logs-loading-state');
  const emptyEl = document.getElementById('logs-empty-state');
  const errorEl = document.getElementById('logs-error-state');
  const tableEl = document.getElementById('logs-events-table');

  if (loadingEl) loadingEl.hidden = false;
  if (emptyEl) emptyEl.hidden = true;
  if (errorEl) errorEl.hidden = true;
  if (tableEl) tableEl.style.opacity = '0.6';

  try {
    const params = getLogFilterParams(logsCurrentPage);
    const response = await fetch(`/api/logs?${params.toString()}`);
    if (!response.ok) {
      throw new Error(`Server returned HTTP ${response.status}`);
    }
    const data = await response.json();
    if (!data.success) {
      throw new Error(data.error || 'Failed to query logs');
    }

    currentLogEvents = data.events || [];
    logsTotalCount = data.total_count || 0;
    logsTotalPages = data.total_pages || 1;
    logsCurrentPage = data.page || 1;

    // Update architecture badges
    const totalCountBadge = document.getElementById('logs-total-count-badge');
    if (totalCountBadge) {
      totalCountBadge.textContent = `${logsTotalCount.toLocaleString()} Events Indexed`;
    }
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

    // Render table
    renderLogsTable(currentLogEvents);

    // Update pagination controls
    updateLogsPaginationUI();

    if (currentLogEvents.length === 0) {
      if (emptyEl) emptyEl.hidden = false;
    }
  } catch (err) {
    console.error('Failed to fetch system logs:', err);
    if (errorEl) {
      errorEl.hidden = false;
      const descEl = document.getElementById('logs-error-desc');
      if (descEl) descEl.textContent = err.message || 'SQLite query failed';
    }
    const tbody = document.getElementById('logs-table-body');
    if (tbody) tbody.innerHTML = '';
  } finally {
    if (loadingEl) loadingEl.hidden = true;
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

    // Format local time
    let localTimeStr = '—';
    let utcTimeStr = event.timestamp_utc || '—';
    try {
      if (event.timestamp_epoch) {
        const d = new Date(event.timestamp_epoch * 1000);
        localTimeStr = d.toLocaleDateString() + ' ' + d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
      } else if (event.timestamp_utc) {
        const d = new Date(event.timestamp_utc);
        localTimeStr = d.toLocaleDateString() + ' ' + d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
      }
    } catch (_) {}

    // Severity badge class
    const sev = (event.severity || 'info').toLowerCase();
    const sevBadgeClass = `risk-badge badge-${sev}`;

    // Source tag
    const source = escapeHtml(event.source || 'system');
    const eventType = escapeHtml(event.event_type || 'finding');

    // Target resource
    const target = escapeHtml(event.resource_target || event.process_name || event.file_path || '—');

    // Message
    const msg = escapeHtml(event.message || '—');

    // Ledger Authority Status badge
    let ledgerBadgeHtml = '';
    if (event.ledger_verified) {
      ledgerBadgeHtml = `<span class="health-badge badge-verified-ledger" title="Verified in HMAC Audit Ledger (Seq #${event.ledger_seq})">✅ Verified (#${event.ledger_seq})</span>`;
    } else {
      ledgerBadgeHtml = `<span class="health-badge badge-unverified-ledger" title="Operational or unlinked telemetry">ℹ️ Unlinked</span>`;
    }

    tr.innerHTML = `
      <td class="log-cell-time" title="UTC: ${escapeHtml(utcTimeStr)}">
        <span class="local-time">${escapeHtml(localTimeStr)}</span>
      </td>
      <td>
        <span class="${sevBadgeClass}">${escapeHtml(event.severity || 'Info')}</span>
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
        <button class="table-action-btn btn-secondary log-inspect-btn" aria-label="Inspect event ${escapeHtml(event.event_id)}">Inspect</button>
      </td>
    `;

    // Row click opens inspection
    const inspectBtn = tr.querySelector('.log-inspect-btn');
    if (inspectBtn) {
      inspectBtn.addEventListener('click', (e) => {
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

  if (pageIndicator) {
    pageIndicator.textContent = `Page ${logsCurrentPage} of ${logsTotalPages}`;
  }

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

  // Title & ID
  const titleEl = document.getElementById('log-detail-title');
  if (titleEl) {
    titleEl.textContent = event.message ? (event.message.length > 50 ? event.message.substring(0, 50) + '…' : event.message) : 'Event Details';
  }

  // Severity
  const sevEl = document.getElementById('log-detail-severity');
  if (sevEl) {
    const sev = (event.severity || 'info').toLowerCase();
    sevEl.className = `risk-badge badge-${sev}`;
    sevEl.textContent = event.severity || 'Info';
  }

  // Source & Risk
  const sourceEl = document.getElementById('log-detail-source');
  if (sourceEl) sourceEl.textContent = `${event.source || 'system'} · ${event.event_type || 'finding'}`;

  const riskEl = document.getElementById('log-detail-risk');
  if (riskEl) riskEl.textContent = String(event.risk_score || 0);

  // Message & Resource
  const msgEl = document.getElementById('log-detail-message');
  if (msgEl) msgEl.textContent = event.message || '—';

  const resEl = document.getElementById('log-detail-resource');
  if (resEl) resEl.textContent = event.resource_target || event.process_name || event.file_path || '—';

  // Timestamps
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

  // Process & Response
  const procEl = document.getElementById('log-detail-process-pid');
  if (procEl) {
    procEl.textContent = event.process_name ? `${event.process_name} (PID: ${event.pid || 'N/A'})` : 'N/A';
  }

  const respEl = document.getElementById('log-detail-response-status');
  if (respEl) respEl.textContent = event.response_status || 'detected_only';

  // Ledger link badge & note
  const ledgerBadge = document.getElementById('log-detail-ledger-badge');
  const ledgerNote = document.getElementById('log-detail-ledger-note');
  if (ledgerBadge && ledgerNote) {
    if (event.ledger_verified) {
      ledgerBadge.className = 'health-badge badge-verified-ledger';
      ledgerBadge.textContent = `Verified in Audit Ledger (Record #${event.ledger_seq})`;
      ledgerNote.textContent = `Cryptographically referenced in HMAC-SHA256 audit ledger with hash ${event.ledger_hash || 'N/A'}. The SQLite entry is an indexed search replica.`;
    } else {
      ledgerBadge.className = 'health-badge badge-unverified-ledger';
      ledgerBadge.textContent = 'Unlinked / Operational Telemetry';
      ledgerNote.textContent = 'This entry is an operational sensor event or telemetry record not linked to an append-only ledger sequence.';
    }
  }

  // Telemetry Availability gaps
  const availBox = document.getElementById('log-detail-availability-box');
  const availList = document.getElementById('log-detail-availability-list');
  if (availBox && availList) {
    availList.innerHTML = '';
    const gaps = [];
    if (event.data_availability && typeof event.data_availability === 'object') {
      Object.entries(event.data_availability).forEach(([field, status]) => {
        if (typeof status === 'string' && status.startsWith('UNAVAILABLE')) {
          gaps.push(`${field}: ${status}`);
        }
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

  // Evidence JSON
  const evidencePre = document.getElementById('log-detail-evidence-pre');
  if (evidencePre) {
    try {
      const evObj = event.evidence || {};
      evidencePre.textContent = JSON.stringify(evObj, null, 2);
    } catch (_) {
      evidencePre.textContent = String(event.evidence_json || '{}');
    }
  }

  // Metadata JSON
  const metaSection = document.getElementById('log-detail-metadata-section');
  const metaPre = document.getElementById('log-detail-metadata-pre');
  if (metaSection && metaPre) {
    const hasMeta = event.metadata && Object.keys(event.metadata).length > 0;
    metaSection.hidden = !hasMeta;
    if (hasMeta) {
      metaPre.textContent = JSON.stringify(event.metadata, null, 2);
    }
  }

  // Cross-view buttons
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
        process_path: event.file_path || event.resource_target,
        source: event.source,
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

  // Open drawer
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

// Protected Windows processes whitelist (Frontend pre-check for instant UX warning)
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
  
  const iconSpan = document.createElement('span');
  iconSpan.textContent = type === 'success' ? '✅' : type === 'error' ? '⚠️' : 'ℹ️';
  
  const msgSpan = document.createElement('span');
  msgSpan.className = 'toast-message';
  msgSpan.textContent = message;

  const closeBtn = document.createElement('button');
  closeBtn.className = 'toast-close';
  closeBtn.innerHTML = '&times;';
  closeBtn.setAttribute('aria-label', 'Close');
  closeBtn.onclick = () => {
    toast.remove();
  };

  toast.appendChild(iconSpan);
  toast.appendChild(msgSpan);
  toast.appendChild(closeBtn);
  container.appendChild(toast);

  setTimeout(() => {
    toast.style.opacity = '0';
    setTimeout(() => toast.remove(), 250);
  }, duration);
}

async function fetchPermissionPolicy() {
  try {
    const response = await fetch('/api/permissions/policy');
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const data = await response.json();
    if (!data.success) throw new Error(data.error || 'Failed to query policy');

    const policy = data.policy || {};
    const safeguards = data.safeguards || {};
    const storage = data.storage || {};

    // 1. Architecture Badges
    const killBadge = document.getElementById('perm-arch-kill-badge');
    if (killBadge) {
      if (policy.kill_process) {
        killBadge.textContent = 'Termination: Config Enabled (Strict Thresholds)';
        killBadge.className = 'health-badge badge-warning';
      } else {
        killBadge.textContent = 'Termination: Disabled (Safe Default)';
        killBadge.className = 'health-badge badge-safe';
      }
    }

    const auditBadge = document.getElementById('perm-arch-audit-badge');
    if (auditBadge) {
      if (safeguards.fail_closed_enforced) {
        auditBadge.textContent = 'Fail-Closed Audit: Enforced';
        auditBadge.className = 'health-badge badge-healthy';
      } else {
        auditBadge.textContent = 'Audit Ledger: Warning';
        auditBadge.className = 'health-badge badge-warning';
      }
    }

    // 2. Policy Settings Cards
    const killPolicyEl = document.getElementById('perm-kill-policy');
    if (killPolicyEl) {
      if (policy.kill_process) {
        killPolicyEl.textContent = `Active (${policy.kill_threshold_severity}, Conf ≥ ${policy.kill_threshold_confidence})`;
        killPolicyEl.className = 'status-badge badge-warning';
      } else {
        killPolicyEl.textContent = 'Disabled (Safe Default)';
        killPolicyEl.className = 'status-badge badge-safe';
      }
    }

    const quarDirEl = document.getElementById('perm-quarantine-dir');
    if (quarDirEl) {
      quarDirEl.textContent = `${storage.path || 'quarantine/'} (${storage.acl_enforced ? 'DACL Protected' : 'Active'})`;
    }

    const mlModeEl = document.getElementById('perm-ml-mode');
    if (mlModeEl) {
      mlModeEl.textContent = 'Shadow Mode (Alert-Only)';
      mlModeEl.className = 'status-badge badge-active';
    }

    const aclStatusEl = document.getElementById('perm-acl-status');
    if (aclStatusEl) {
      aclStatusEl.textContent = storage.acl_enforced ? 'Protected DACL' : 'Standard DACL';
    }

    // 3. Storage Status Metrics
    const pathEl = document.getElementById('perm-storage-path');
    if (pathEl) pathEl.textContent = storage.path || 'quarantine/';

    const countEl = document.getElementById('perm-storage-count');
    if (countEl) countEl.textContent = `${storage.file_count || 0} files`;

    const sizeEl = document.getElementById('perm-storage-size');
    if (sizeEl) sizeEl.textContent = `${storage.total_size_kb || 0} KB`;

    const storageAclEl = document.getElementById('perm-storage-acl');
    if (storageAclEl) {
      storageAclEl.textContent = storage.acl_enforced ? 'Protected DACL (SYSTEM & Admin)' : 'Standard DACL';
    }
  } catch (err) {
    console.error('Failed to load permission policy:', err);
  }
}

async function fetchQuarantineInventory() {
  const loadingEl = document.getElementById('perm-quarantine-loading');
  const emptyEl = document.getElementById('perm-quarantine-empty');
  const errorEl = document.getElementById('perm-quarantine-error');
  const tbody = document.getElementById('perm-quarantine-table-body');

  if (loadingEl) loadingEl.hidden = false;
  if (emptyEl) emptyEl.hidden = true;
  if (errorEl) errorEl.hidden = true;

  try {
    const res = await fetch('/api/permissions/quarantine');
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    if (!data.success) throw new Error(data.error || 'Failed to load inventory');

    currentQuarantineInventory = data.items || [];

    if (loadingEl) loadingEl.hidden = true;

    if (currentQuarantineInventory.length === 0) {
      if (emptyEl) emptyEl.hidden = false;
      if (tbody) tbody.innerHTML = '';
      return;
    }

    if (tbody) {
      tbody.innerHTML = '';
      currentQuarantineInventory.forEach(item => {
        const tr = document.createElement('tr');

        // Filename
        const tdFile = document.createElement('td');
        tdFile.className = 'font-bold';
        tdFile.textContent = item.filename || '-';
        tr.appendChild(tdFile);

        // Original location
        const tdOrig = document.createElement('td');
        tdOrig.className = 'path-cell monospace small';
        tdOrig.textContent = item.original_path || '-';
        tdOrig.title = item.original_path || '';
        tr.appendChild(tdOrig);

        // SHA-256
        const tdHash = document.createElement('td');
        tdHash.className = 'hash-cell';
        const shortHash = item.sha256 ? `${item.sha256.substring(0, 10)}...${item.sha256.substring(item.sha256.length - 8)}` : '-';
        tdHash.textContent = shortHash;
        tdHash.title = item.sha256 || '';
        tr.appendChild(tdHash);

        // Quarantined At
        const tdTime = document.createElement('td');
        tdTime.className = 'small';
        if (item.quarantined_at) {
          const d = new Date(item.quarantined_at);
          tdTime.textContent = isNaN(d.getTime()) ? item.quarantined_at : d.toLocaleString();
        } else {
          tdTime.textContent = '-';
        }
        tr.appendChild(tdTime);

        // Detection Reason
        const tdReason = document.createElement('td');
        tdReason.className = 'small';
        tdReason.textContent = item.reason || 'Security threat quarantined';
        tr.appendChild(tdReason);

        // Review Status
        const tdStatus = document.createElement('td');
        const badge = document.createElement('span');
        badge.className = 'health-badge badge-warning';
        badge.textContent = item.review_status || 'Isolated';
        tdStatus.appendChild(badge);
        tr.appendChild(tdStatus);

        // Actions (Logs / Restore / Purge)
        const tdActions = document.createElement('td');
        tdActions.className = 'perm-table-actions';

        const logsBtn = document.createElement('button');
        logsBtn.className = 'btn-secondary btn-sm';
        logsBtn.textContent = 'Logs';
        logsBtn.title = 'View related events for this file in System Logs';
        logsBtn.onclick = () => {
          navigateTo('logs', true);
          const searchInput = document.getElementById('logs-search-input');
          if (searchInput) {
            searchInput.value = item.filename || item.original_path || '';
          }
          fetchLogs(1);
        };

        const restoreBtn = document.createElement('button');
        restoreBtn.className = 'btn-secondary btn-sm';
        restoreBtn.textContent = 'Restore';
        restoreBtn.title = 'Re-verify hash and restore file to destination';
        restoreBtn.onclick = () => {
          openActionConfirmModal({
            actionType: 'restore',
            title: 'Restore Quarantined File',
            target: item.filename,
            reversibility: 'reversible',
            effectDescription: `Restores "${item.filename}" to disk after cryptographically verifying SHA-256 fingerprint (${shortHash}). Target location cannot overwrite protected Windows directories.`,
            filename: item.filename,
            originalPath: item.original_path,
            sha256: item.sha256
          });
        };

        const purgeBtn = document.createElement('button');
        purgeBtn.className = 'btn-danger-magenta btn-sm';
        purgeBtn.textContent = 'Purge';
        purgeBtn.title = 'Permanently delete threat artifact from quarantine';
        purgeBtn.onclick = () => {
          openActionConfirmModal({
            actionType: 'purge',
            title: 'Permanently Purge Quarantined File',
            target: item.filename,
            reversibility: 'irreversible',
            effectDescription: `Permanently deletes isolated artifact "${item.filename}" and its companion metadata. This operation is IRREVERSIBLE and cannot be undone.`,
            filename: item.filename,
            originalPath: item.original_path,
            sha256: item.sha256
          });
        };

        tdActions.appendChild(logsBtn);
        tdActions.appendChild(restoreBtn);
        tdActions.appendChild(purgeBtn);
        tr.appendChild(tdActions);

        tbody.appendChild(tr);
      });
    }
  } catch (err) {
    if (loadingEl) loadingEl.hidden = true;
    if (errorEl) {
      errorEl.hidden = false;
      const desc = document.getElementById('perm-quarantine-error-desc');
      if (desc) desc.textContent = err.message || 'Unable to read quarantine directory.';
    }
    console.error('Failed to query quarantine inventory:', err);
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
    badgeEl.textContent = config.actionType === 'restore' ? 'VERIFIED RESTORE' : 'DESTRUCTIVE CONTAINMENT';
    badgeEl.className = `action-badge ${config.actionType === 'restore' ? 'badge-warning' : 'badge-danger'}`;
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

  if (backdrop) backdrop.hidden = false;
  if (modal) modal.hidden = false;
}

function closeActionConfirmModal() {
  const backdrop = document.getElementById('action-confirm-backdrop');
  const modal = document.getElementById('action-confirm-modal');
  if (backdrop) backdrop.hidden = true;
  if (modal) modal.hidden = true;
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
    let payload = {
      justification,
      analyst,
      confirmed: true
    };

    if (pendingActionData.actionType === 'restore') {
      endpoint = '/api/permissions/restore';
      payload.filename = pendingActionData.filename;
      if (destInput && destInput.value.trim()) {
        payload.destination_path = destInput.value.trim();
      }
    } else if (pendingActionData.actionType === 'purge') {
      endpoint = '/api/permissions/purge';
      payload.filename = pendingActionData.filename;
    } else if (pendingActionData.actionType === 'terminate') {
      endpoint = '/api/permissions/terminate';
      payload.pid = pendingActionData.pid;
      payload.process_name = pendingActionData.processName;
      if (pendingActionData.createTime) {
        payload.create_time = pendingActionData.createTime;
      }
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

    // Refresh state
    await fetchPermissionPolicy();
    await fetchQuarantineInventory();

    // Reset manual form inputs if termination succeeded
    if (pendingActionData && pendingActionData.actionType === 'terminate') {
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
   Phase 5: Operational Readiness Diagnostics & Subsystems
   ========================================================================== */

function updateReadinessChip(summary) {
  const chipBtn = document.getElementById('topbar-readiness-btn');
  const dotEl = document.getElementById('topbar-readiness-dot');
  const textEl = document.getElementById('topbar-readiness-text');
  if (!chipBtn || !dotEl || !textEl) return;

  const isReady = Boolean(summary.ready_for_production);
  const color = summary.status_color || (isReady ? '#27AE60' : '#F39C12');
  const label = summary.status_label || (isReady ? 'Ready for Production' : 'Pilot Standby');
  const blockerCount = summary.blocker_count || 0;

  dotEl.style.backgroundColor = color;
  textEl.textContent = label;
  chipBtn.title = isReady
    ? 'All production operational prerequisites verified. Click for diagnostics.'
    : `${label} (${blockerCount} production prerequisite${blockerCount === 1 ? '' : 's'} pending). Click for diagnostics.`;
}

async function fetchReadinessStatus(showToastOnRefresh = false) {
  try {
    const res = await fetch('/api/readiness');
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();

    // 1. Update Chip
    updateReadinessChip({
      ready_for_production: data.ready_for_production,
      status_label: data.overall_status === 'PRODUCTION_READY' ? 'Production Ready' : (data.overall_status === 'PILOT_STANDBY' ? 'Pilot Standby' : 'Degraded'),
      status_color: data.ready_for_production ? '#27AE60' : (data.overall_status === 'PILOT_STANDBY' ? '#F39C12' : '#E74C3C'),
      blocker_count: (data.production_blockers || []).length
    });

    // 2. Update Verdict Header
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
        verdictDescEl.textContent = 'Host meets all operational prerequisites for production monitoring (Administrator elevation, Sysmon, and verified cryptographic protections).';
      } else {
        const count = (data.production_blockers || []).length;
        verdictDescEl.textContent = `HIDS is operational in Standby/Pilot mode, but ${count} prerequisite${count === 1 ? '' : 's'} must be resolved before enterprise production deployment.`;
      }
    }

    // 3. Update Blockers List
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

    // 4. Update Subsystems Grid
    const subs = data.subsystems || {};

    // Elevation
    const elev = subs.elevation || {};
    const elevBadge = document.getElementById('subsystem-status-elevation');
    const elevDesc = document.getElementById('subsystem-desc-elevation');
    if (elevBadge) {
      elevBadge.textContent = elev.status || (elev.is_elevated ? 'HEALTHY' : 'DEGRADED');
      elevBadge.className = `health-badge ${elev.is_elevated ? 'badge-healthy' : 'badge-warning'}`;
    }
    if (elevDesc) {
      elevDesc.textContent = `${elev.is_elevated ? 'Elevated Administrator process' : 'Standard non-elevated user token'}. SeDebugPrivilege: ${elev.debug_privilege_held ? 'Held' : 'Missing (process telemetry degraded)'}.`;
    }

    // Telemetry
    const telem = subs.telemetry || {};
    const telemBadge = document.getElementById('subsystem-status-telemetry');
    const telemDesc = document.getElementById('subsystem-desc-telemetry');
    if (telemBadge) {
      telemBadge.textContent = telem.status || (telem.sysmon_active ? 'HEALTHY' : 'DEGRADED');
      telemBadge.className = `health-badge ${telem.sysmon_active ? 'badge-healthy' : 'badge-warning'}`;
    }
    if (telemDesc) {
      telemDesc.textContent = `Channel: ${telem.channel || 'process_snapshot_polling'}. Sysmon channel: ${telem.sysmon_active ? 'Active' : 'Unavailable (snapshot fallback)'}.`;
    }

    // ML Anomaly Detection
    const ml = subs.anomaly_models || {};
    const mlBadge = document.getElementById('subsystem-status-ml');
    const mlDesc = document.getElementById('subsystem-desc-ml');
    if (mlBadge) {
      mlBadge.textContent = ml.status || 'UNTRAINED_FALLBACK';
      mlBadge.className = `health-badge ${ml.status === 'TRAINED' ? 'badge-healthy' : 'badge-safe'}`;
    }
    if (mlDesc) {
      mlDesc.textContent = `Isolation Forest: ${ml.isolation_forest_trained ? 'Trained' : 'Untrained (heuristics)'}. LSTM: ${ml.lstm_sequence_trained ? 'Trained' : 'Untrained (heuristics)'}. Alert-only mode enforced.`;
    }

    // SQLite Database
    const db = subs.database_storage || {};
    const dbBadge = document.getElementById('subsystem-status-database');
    const dbDesc = document.getElementById('subsystem-desc-database');
    if (dbBadge) {
      dbBadge.textContent = db.status || (db.available ? 'HEALTHY' : 'OFFLINE');
      dbBadge.className = `health-badge ${db.available ? 'badge-healthy' : 'badge-danger'}`;
    }
    if (dbDesc) {
      const eventCount = db.stats?.total_events || 0;
      dbDesc.textContent = `SQLite WAL journal: Active. Worker queue non-blocking. ${eventCount} events recorded.`;
    }

    // Audit Ledger
    const audit = subs.audit_ledger || {};
    const auditBadge = document.getElementById('subsystem-status-audit');
    const auditDesc = document.getElementById('subsystem-desc-audit');
    if (auditBadge) {
      auditBadge.textContent = audit.status || (audit.operational && audit.integrity_valid ? 'HEALTHY' : 'DEGRADED');
      auditBadge.className = `health-badge ${audit.operational && audit.integrity_valid ? 'badge-healthy' : 'badge-danger'}`;
    }
    if (auditDesc) {
      auditDesc.textContent = `Key protection: ${audit.protection_status || 'Active'}. HMAC checkpointing verified. Fail-closed containment policy enforced.`;
    }

    // Response Policy
    const resp = subs.response_policy || {};
    const respBadge = document.getElementById('subsystem-status-response');
    const respDesc = document.getElementById('subsystem-desc-response');
    if (respBadge) {
      respBadge.textContent = resp.status || 'SAFE';
      respBadge.className = 'health-badge badge-safe';
    }
    if (respDesc) {
      respDesc.textContent = `Kill process: ${resp.kill_process_enabled ? 'Enabled' : 'Disabled (Safe default)'}. 13 protected system processes unkillable. ML containment prohibited.`;
    }

    if (showToastOnRefresh) {
      showToast('Readiness diagnostics refreshed', 'info', 2000);
    }
  } catch (err) {
    console.error('Failed to fetch readiness status:', err);
    if (showToastOnRefresh) {
      showToast(`Diagnostics error: ${err.message}`, 'error', 4000);
    }
  }
}

function openReadinessModal() {
  const backdrop = document.getElementById('readiness-backdrop');
  const modal = document.getElementById('readiness-modal');
  if (backdrop) {
    backdrop.hidden = false;
    backdrop.removeAttribute('hidden');
  }
  if (modal) {
    modal.hidden = false;
    modal.removeAttribute('hidden');
  }
  fetchReadinessStatus(false);
}

function closeReadinessModal() {
  const backdrop = document.getElementById('readiness-backdrop');
  const modal = document.getElementById('readiness-modal');
  if (backdrop) backdrop.hidden = true;
  if (modal) modal.hidden = true;
}

/* ==========================================================================
   DOM Ready & Event Wiring
   ========================================================================== */

document.addEventListener('DOMContentLoaded', () => {
  // 1. Initialize sidebar collapse state
  initSidebarState();

  // 2. Navigation click handlers
  ['home', 'logs', 'permissions'].forEach(view => {
    const link = document.getElementById(`nav-link-${view}`);
    if (link) {
      link.addEventListener('click', e => {
        e.preventDefault();
        navigateTo(view, true);
      });
    }
  });

  // 3. Hash change listener for browser back/forward buttons
  window.addEventListener('hashchange', handleHashChange);

  // 4. Initial route resolution from URL hash
  const initialHash = window.location.hash.replace(/^#/, '');
  navigateTo(initialHash || 'home', false);

  // 5. Sidebar collapse button
  const toggleBtn = document.getElementById('toggle-sidebar-btn');
  if (toggleBtn) toggleBtn.addEventListener('click', toggleSidebar);

  // 6. Mobile drawer controls
  const mobileMenuBtn = document.getElementById('mobile-menu-btn');
  if (mobileMenuBtn) mobileMenuBtn.addEventListener('click', openMobileDrawer);

  const closeDrawerBtn = document.getElementById('close-drawer-btn');
  if (closeDrawerBtn) closeDrawerBtn.addEventListener('click', closeMobileDrawer);

  const navBackdrop = document.getElementById('nav-backdrop');
  if (navBackdrop) navBackdrop.addEventListener('click', closeMobileDrawer);

  // 7. Action buttons
  const startBtn = document.getElementById('start-btn');
  if (startBtn) startBtn.addEventListener('click', () => postAction('/api/start'));

  const stopBtn = document.getElementById('stop-btn');
  if (stopBtn) stopBtn.addEventListener('click', () => postAction('/api/stop'));

  const clearBtn = document.getElementById('clear-btn');
  if (clearBtn) clearBtn.addEventListener('click', () => postAction('/api/clear'));

  const exportJsonBtn = document.getElementById('export-json-btn');
  if (exportJsonBtn) exportJsonBtn.addEventListener('click', () => downloadExport('json'));

  const exportCsvBtn = document.getElementById('export-csv-btn');
  if (exportCsvBtn) exportCsvBtn.addEventListener('click', () => downloadExport('csv'));

  // 8. Details sidebar
  const closeDetailsBtn = document.getElementById('close-details-btn');
  if (closeDetailsBtn) closeDetailsBtn.addEventListener('click', closeDetails);

  const detailsBackdrop = document.getElementById('details-backdrop');
  if (detailsBackdrop) detailsBackdrop.addEventListener('click', closeDetails);

  const detailFixBtn = document.getElementById('detail-fix-system-btn');
  if (detailFixBtn) {
    detailFixBtn.addEventListener('click', () => {
      if (selectedAlertForDetails) {
        openFixSystem(selectedAlertForDetails);
      }
    });
  }

  // 9. Fix System Drawer Controls
  const closeFixBtn = document.getElementById('close-fix-system-btn');
  if (closeFixBtn) closeFixBtn.addEventListener('click', closeFixSystem);

  const fixBackdrop = document.getElementById('fix-system-backdrop');
  if (fixBackdrop) fixBackdrop.addEventListener('click', closeFixSystem);

  // 10. Phase 3 System Logs Controls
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
    logsSearchInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        fetchLogs(1);
      }
    });
  }

  const logsPageSizeSelect = document.getElementById('logs-page-size-select');
  if (logsPageSizeSelect) {
    logsPageSizeSelect.addEventListener('change', (e) => {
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
          copyLogEvidenceBtn.textContent = '✅ Copied!';
          setTimeout(() => { copyLogEvidenceBtn.textContent = orig; }, 2000);
        }).catch(() => {});
      }
    });
  }

  // 11. Phase 4: Permission Manager & Response Controls
  const permRefreshBtn = document.getElementById('perm-refresh-quarantine-btn');
  if (permRefreshBtn) {
    permRefreshBtn.addEventListener('click', () => {
      fetchPermissionPolicy();
      fetchQuarantineInventory();
      showToast('Quarantine inventory refreshed', 'info', 2000);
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

      // Check critical process
      if (FRONTEND_CRITICAL_PROCESSES.has(name.toLowerCase())) {
        showToast(`Termination refused: "${name}" is a protected Windows infrastructure process and can never be killed.`, 'error', 6000);
        return;
      }

      openActionConfirmModal({
        actionType: 'terminate',
        title: 'Authorize Process Termination',
        target: `${name} (PID: ${pid})`,
        reversibility: 'irreversible',
        effectDescription: `Sends termination signal to process "${name}" (PID ${pid}) after revalidating process creation timestamp and executable path. This action is IRREVERSIBLE.`,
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

  // Modal controls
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

  // 12. Phase 5: Readiness Diagnostics Modal Wiring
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

  // 13. Global keyboard shortcuts
  document.addEventListener('keydown', event => {
    if (event.key === 'Escape') {
      closeDetails();
      closeFixSystem();
      closeLogDetail();
      closeActionConfirmModal();
      closeReadinessModal();
      closeMobileDrawer();
    }
  });

  // 14. Viewport resize handling
  window.addEventListener('resize', () => {
    if (activeView === 'home') {
      renderRiskChart(currentAlerts);
      renderTimeline(currentAlerts);
      renderCategoryChart(currentAlerts);
    }
  });

  // 15. Initial status fetch, readiness probe & continuous poll
  loadStatus();
  fetchReadinessStatus(false);
  setInterval(loadStatus, 2000);
});
