(function () {
  'use strict';

  var DEFAULT_API_BASE = 'http://127.0.0.1:8000';
  var ALLOWED_LOOPBACK_HOSTS = ['127.0.0.1', 'localhost', '[::1]', '::1'];
  var IOC_TYPES = [
    'ips',
    'domains',
    'urls',
    'telegram_tokens',
    'telegram_chats',
    'firebase_urls',
    'apk_packages',
    'hashes'
  ];
  var VERDICT_RANK = { RED: 3, YELLOW: 2, GREEN: 1 };

  var state = {
    health: null,
    triage: null,
    seal: null,
    rawVisible: false,
    timelineEvents: [],
    timelineSearch: '',
    timelineSeverity: 'ALL'
  };

  var els = {
    apiBase: document.getElementById('api-base'),
    pingHealth: document.getElementById('ping-health'),
    healthBadge: document.getElementById('health-badge'),
    healthDetail: document.getElementById('health-detail'),
    fileInput: document.getElementById('file-input'),
    localPath: document.getElementById('local-path'),
    sealToggle: document.getElementById('seal-toggle'),
    runTriage: document.getElementById('run-triage'),
    exportJson: document.getElementById('export-json'),
    exportCsv: document.getElementById('export-csv'),
    toggleRaw: document.getElementById('toggle-raw'),
    rawPanel: document.getElementById('raw-json-panel'),
    caseId: document.getElementById('case-id'),
    fetchSeal: document.getElementById('fetch-seal'),
    statusBar: document.getElementById('status-bar'),
    verdictPanel: document.getElementById('verdict-panel'),
    verdictBadge: document.getElementById('verdict-badge'),
    cachedBadge: document.getElementById('cached-badge'),
    caseIdDisplay: document.getElementById('case-id-display'),
    confidenceDisplay: document.getElementById('confidence-display'),
    verdictReason: document.getElementById('verdict-reason'),
    verdictMeta: document.getElementById('verdict-meta'),
    timelineList: document.getElementById('timeline-list'),
    timelineSearch: document.getElementById('timeline-search'),
    timelineSeverity: document.getElementById('timeline-severity'),
    timelineCount: document.getElementById('timeline-count'),
    timelineCustodyMeta: document.getElementById('timeline-custody-meta'),
    findingsBody: document.getElementById('findings-body'),
    iocsBody: document.getElementById('iocs-body'),
    iocCount: document.getElementById('ioc-count'),
    sealSource: document.getElementById('seal-source'),
    sealJson: document.getElementById('seal-json'),
    rawJson: document.getElementById('raw-json')
  };

  function setStatus(message, tone) {
    var safeTone = tone || 'info';
    els.statusBar.textContent = message;
    els.statusBar.className = 'status-bar status-' + safeTone;
  }

  function setHealthBadge(text, tone) {
    els.healthBadge.textContent = text;
    els.healthBadge.className = 'badge badge-' + tone;
  }

  function getApiBase() {
    var raw = (els.apiBase.value || '').trim() || DEFAULT_API_BASE;
    var url;
    try {
      url = new URL(raw);
    } catch (error) {
      throw new Error('API base URL is invalid. Use http://127.0.0.1:8000.');
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
      throw new Error('API base URL must use http or https.');
    }
    if (url.username || url.password) {
      throw new Error('API base URL must not include credentials.');
    }
    if (ALLOWED_LOOPBACK_HOSTS.indexOf(url.hostname.toLowerCase()) === -1) {
      throw new Error('Offline mode: API base must use a loopback host (127.0.0.1, localhost, or ::1).');
    }
    if (url.pathname !== '/' || url.search || url.hash) {
      throw new Error('API base URL must be an origin such as http://127.0.0.1:8000.');
    }
    return url.protocol + '//' + url.host;
  }

  async function readResponse(response) {
    var text = '';
    try {
      text = await response.text();
    } catch (error) {
      text = '';
    }
    var data = null;
    if (text) {
      try {
        data = JSON.parse(text);
      } catch (error) {
        data = null;
      }
    }
    return {
      ok: response.ok,
      status: response.status,
      statusText: response.statusText || '',
      data: data,
      text: text
    };
  }

  function describeDetail(detail) {
    if (detail === null || detail === undefined) {
      return '';
    }
    if (typeof detail === 'string') {
      return detail;
    }
    if (Array.isArray(detail)) {
      return detail.map(function (item) {
        if (item && typeof item === 'object') {
          var location = Array.isArray(item.loc) ? item.loc.join('.') : '';
          var message = item.msg || item.message || JSON.stringify(item);
          return location ? location + ': ' + message : message;
        }
        return String(item);
      }).join('; ');
    }
    if (typeof detail === 'object') {
      if (typeof detail.message === 'string') {
        return detail.message;
      }
      if (typeof detail.reason === 'string') {
        return detail.reason;
      }
      if (typeof detail.code === 'string') {
        var parts = [detail.code];
        if (detail.detected_type) {
          parts.push('detected_type=' + detail.detected_type);
        }
        if (Array.isArray(detail.warnings) && detail.warnings.length) {
          parts.push(detail.warnings.join('; '));
        }
        return parts.join(' - ');
      }
      try {
        return JSON.stringify(detail);
      } catch (error) {
        return String(detail);
      }
    }
    return String(detail);
  }

  function formatHttpError(result) {
    var detail = null;
    if (result.data && typeof result.data === 'object' && !Array.isArray(result.data) && 'detail' in result.data) {
      detail = result.data.detail;
    }
    var message = describeDetail(detail);
    if (!message) {
      message = describeDetail(result.data);
    }
    if (!message) {
      var trimmed = (result.text || '').trim();
      message = trimmed ? trimmed.slice(0, 600) : ('HTTP ' + result.status + (result.statusText ? ' ' + result.statusText : ''));
    }
    return 'API error (HTTP ' + result.status + '): ' + message;
  }

  async function apiRequest(path, options) {
    var base = getApiBase();
    var response;
    try {
      response = await fetch(base + path, options);
    } catch (error) {
      throw new Error('Cannot reach API at ' + base + '. Start Uvicorn on 127.0.0.1:8000. (' + error.message + ')');
    }
    var result = await readResponse(response);
    if (!result.ok) {
      throw new Error(formatHttpError(result));
    }
    if (result.data === null) {
      throw new Error('API returned a non-JSON response (HTTP ' + result.status + ').');
    }
    return result.data;
  }

  function formatConfidence(value) {
    var number = Number(value);
    if (!Number.isFinite(number)) {
      return '—';
    }
    return Math.round(number * 100) + '% (' + number.toFixed(2) + ')';
  }

  function verdictTone(level) {
    var upper = String(level || '').toUpperCase();
    if (upper === 'RED') {
      return 'red';
    }
    if (upper === 'YELLOW') {
      return 'yellow';
    }
    if (upper === 'GREEN') {
      return 'green';
    }
    return 'neutral';
  }

  function appendCell(row, value, className) {
    var cell = document.createElement('td');
    if (className) {
      cell.className = className;
    }
    cell.textContent = value === null || value === undefined || value === '' ? '—' : String(value);
    row.appendChild(cell);
    return cell;
  }

  function appendBadgeCell(row, text, badgeClass) {
    var cell = document.createElement('td');
    var badge = document.createElement('span');
    badge.className = 'badge ' + badgeClass;
    badge.textContent = text || '—';
    cell.appendChild(badge);
    row.appendChild(cell);
    return cell;
  }

  function appendEmptyRow(tbody, colspan, message) {
    var row = document.createElement('tr');
    var cell = document.createElement('td');
    cell.colSpan = colspan;
    cell.className = 'empty';
    cell.textContent = message;
    row.appendChild(cell);
    tbody.appendChild(row);
  }

  function pickPrimaryResult(results) {
    var primary = null;
    var bestRank = -1;
    results.forEach(function (item) {
      if (!item || !item.verdict || typeof item.verdict !== 'object') {
        return;
      }
      var level = String(item.verdict.verdict || '').toUpperCase();
      var rank = VERDICT_RANK[level] || 0;
      if (!primary || rank > bestRank) {
        primary = item;
        bestRank = rank;
      }
    });
    return primary;
  }

  function flattenIocs(triage) {
    var rows = [];
    var results = triage && Array.isArray(triage.results) ? triage.results : [];
    results.forEach(function (item) {
      var record = item && item.record && typeof item.record === 'object' ? item.record : {};
      var verdict = item && item.verdict && typeof item.verdict === 'object' ? item.verdict : {};
      var bundle = item && item.iocs && typeof item.iocs === 'object' ? item.iocs : {};
      IOC_TYPES.forEach(function (type) {
        var values = Array.isArray(bundle[type]) ? bundle[type] : [];
        values.forEach(function (value) {
          if (value === null || value === undefined || value === '') {
            return;
          }
          rows.push({
            case_id: triage.case_id || '',
            record_id: record.record_id || '',
            artifact_type: record.artifact_type || '',
            artifact_sha256: record.sha256 || '',
            verdict: verdict.verdict || '',
            verdict_cached: Boolean(verdict.cached),
            verdict_confidence: typeof verdict.confidence === 'number' ? verdict.confidence : '',
            verdict_reason: verdict.reason || '',
            ioc_type: type,
            ioc_value: String(value),
            ioc_confidence: typeof bundle.confidence === 'number' ? bundle.confidence : ''
          });
        });
      });
    });
    return rows;
  }

  function renderFindings(results) {
    els.findingsBody.textContent = '';
    if (!Array.isArray(results) || !results.length) {
      appendEmptyRow(els.findingsBody, 5, 'No findings yet.');
      return;
    }
    results.forEach(function (item) {
      var record = item && item.record && typeof item.record === 'object' ? item.record : {};
      var verdict = item && item.verdict && typeof item.verdict === 'object' ? item.verdict : {};
      var row = document.createElement('tr');
      appendCell(row, record.record_id || '—', 'mono');
      appendBadgeCell(row, verdict.verdict || '—', 'badge-' + verdictTone(verdict.verdict));
      appendBadgeCell(row, String(Boolean(verdict.cached)), Boolean(verdict.cached) ? 'badge-cached-true' : 'badge-cached-false');
      appendCell(row, formatConfidence(verdict.confidence), 'mono');
      appendCell(row, verdict.reason || '—');
      els.findingsBody.appendChild(row);
    });
  }

  function dominantVerdict(verdictCounts) {
    var best = '';
    var bestRank = -1;
    Object.keys(verdictCounts).forEach(function (level) {
      var rank = VERDICT_RANK[level] || 0;
      if (rank > bestRank) {
        best = level;
        bestRank = rank;
      }
    });
    return best || 'UNKNOWN';
  }

  function groupIocs(triage) {
    var groups = new Map();
    flattenIocs(triage).forEach(function (row) {
      var key = row.ioc_type + '\u0000' + row.ioc_value;
      var group = groups.get(key);
      if (!group) {
        group = {
          type: row.ioc_type,
          value: row.ioc_value,
          hits: 0,
          recordIds: [],
          recordIdSet: new Set(),
          verdicts: {},
          maxConfidence: null
        };
        groups.set(key, group);
      }
      group.hits += 1;
      if (row.record_id && !group.recordIdSet.has(row.record_id)) {
        group.recordIdSet.add(row.record_id);
        group.recordIds.push(row.record_id);
      }
      var level = String(row.verdict || 'UNKNOWN').toUpperCase();
      group.verdicts[level] = (group.verdicts[level] || 0) + 1;
      if (typeof row.ioc_confidence === 'number' && Number.isFinite(row.ioc_confidence)) {
        group.maxConfidence = group.maxConfidence === null
          ? row.ioc_confidence
          : Math.max(group.maxConfidence, row.ioc_confidence);
      }
    });
    return Array.from(groups.values()).sort(function (a, b) {
      if (b.hits !== a.hits) {
        return b.hits - a.hits;
      }
      if (a.type !== b.type) {
        return a.type.localeCompare(b.type);
      }
      return a.value.localeCompare(b.value);
    });
  }

  function renderIocs(triage) {
    var rawRows = flattenIocs(triage);
    var groups = groupIocs(triage);
    els.iocsBody.textContent = '';
    els.iocCount.textContent = groups.length + ' unique · ' + rawRows.length + ' raw hit' + (rawRows.length === 1 ? '' : 's');
    if (!groups.length) {
      appendEmptyRow(els.iocsBody, 6, 'No indicators extracted yet.');
      return;
    }
    groups.forEach(function (group) {
      var row = document.createElement('tr');
      appendCell(row, group.value, 'mono');
      appendCell(row, group.type, 'mono');
      appendCell(row, String(group.hits), 'mono');
      var sampleIds = group.recordIds.slice(0, 3);
      var sampleText = sampleIds.length ? sampleIds.join(', ') : '—';
      if (group.recordIds.length > sampleIds.length) {
        sampleText += ' +' + (group.recordIds.length - sampleIds.length) + ' more';
      }
      var sampleCell = appendCell(row, sampleText, 'mono');
      if (group.recordIds.length) {
        sampleCell.title = group.recordIds.join(', ');
      }
      var verdict = dominantVerdict(group.verdicts);
      var verdictDetail = Object.keys(group.verdicts).sort().map(function (level) {
        return level + '=' + group.verdicts[level];
      }).join(', ');
      var verdictCell = appendBadgeCell(row, verdict, 'badge-' + verdictTone(verdict));
      verdictCell.title = 'Verdicts across grouped hits: ' + verdictDetail;
      appendCell(row, formatConfidence(group.maxConfidence), 'mono');
      els.iocsBody.appendChild(row);
    });
  }

  function renderTriage(data) {
    var results = Array.isArray(data.results) ? data.results : [];
    var primary = pickPrimaryResult(results);
    var counts = data.verdict_counts && typeof data.verdict_counts === 'object' ? data.verdict_counts : null;
    var intake = data.intake && typeof data.intake === 'object' ? data.intake : null;

    renderFindings(results);
    renderIocs(data);
    updateTimeline(data);

    var metaParts = [];
    if (data.status) {
      metaParts.push('Status: ' + data.status);
    }
    if (intake) {
      metaParts.push('Detected: ' + (intake.detected_type || '—'));
      metaParts.push('Intake: ' + (intake.state || '—'));
      metaParts.push(
        'Parsed: ' + String(intake.parsed_count) +
        ' · Quarantined: ' + String(intake.quarantined_count) +
        ' · Recovered: ' + String(intake.recovered_count)
      );
      if (Array.isArray(intake.intake_warnings) && intake.intake_warnings.length) {
        metaParts.push('Warnings: ' + intake.intake_warnings.join('; '));
      }
    }
    if (counts) {
      metaParts.push(
        'Verdicts: RED ' + String(counts.RED || 0) +
        ' · YELLOW ' + String(counts.YELLOW || 0) +
        ' · GREEN ' + String(counts.GREEN || 0)
      );
    }
    els.verdictMeta.textContent = metaParts.length ? metaParts.join(' · ') : 'No intake data loaded.';
    els.caseIdDisplay.textContent = data.case_id || '—';

    if (!primary) {
      els.verdictPanel.className = 'panel verdict-banner verdict-neutral';
      els.verdictBadge.textContent = 'NO VERDICT';
      els.verdictBadge.className = 'badge badge-neutral';
      els.cachedBadge.textContent = 'Cached: —';
      els.cachedBadge.className = 'badge badge-neutral';
      els.confidenceDisplay.textContent = '—';
      if (results.length) {
        els.verdictReason.textContent = 'No verdict object was returned for the records.';
      } else if (intake && intake.state) {
        els.verdictReason.textContent = 'No parsed records were returned. Intake state: ' + intake.state + '.';
      } else {
        els.verdictReason.textContent = 'No parsed records were returned.';
      }
      return;
    }

    var verdict = primary.verdict;
    var level = String(verdict.verdict || '').toUpperCase();
    var tone = verdictTone(level);
    var cached = Boolean(verdict.cached);
    var record = primary.record && typeof primary.record === 'object' ? primary.record : {};
    var recordLabel = record.record_id ? ' Record: ' + record.record_id + '.' : '';

    els.verdictPanel.className = 'panel verdict-banner verdict-' + tone;
    els.verdictBadge.textContent = level || 'UNKNOWN';
    els.verdictBadge.className = 'badge badge-' + tone;
    els.cachedBadge.textContent = 'Cached: ' + (cached ? 'true' : 'false');
    els.cachedBadge.className = 'badge ' + (cached ? 'badge-cached-true' : 'badge-cached-false');
    els.confidenceDisplay.textContent = formatConfidence(verdict.confidence);
    els.verdictReason.textContent = (verdict.reason || 'No rationale returned.') + recordLabel;
  }

  function renderSeal(seal, sourceLabel) {
    if (!seal) {
      els.sealJson.textContent = 'No custody seal loaded. Run triage with "Seal case" enabled or fetch by case ID.';
      els.sealSource.textContent = 'No seal';
      return;
    }
    els.sealJson.textContent = JSON.stringify(seal, null, 2);
    els.sealSource.textContent = sourceLabel || 'CaseSeal';
  }

  function timelineStatusFor(timestampUtc, anomaly) {
    if (!timestampUtc) {
      return 'UNORDERED / NO_TS';
    }
    if (anomaly) {
      return 'UNORDERED / TIME_ANOMALY';
    }
    return 'ORDERED';
  }

  function deriveTimelineEvents(triage) {
    if (triage && Array.isArray(triage.timeline)) {
      return triage.timeline.slice();
    }
    var results = triage && Array.isArray(triage.results) ? triage.results : [];
    var events = results.map(function (item) {
      var record = item && item.record && typeof item.record === 'object' ? item.record : {};
      var metadata = record.metadata && typeof record.metadata === 'object' ? record.metadata : {};
      var verdict = item && item.verdict && typeof item.verdict === 'object' ? item.verdict : {};
      var timestampUtc = typeof metadata.timestamp_utc === 'string' && metadata.timestamp_utc.trim()
        ? metadata.timestamp_utc.trim()
        : null;
      var timestampIst = typeof metadata.timestamp_ist === 'string' && metadata.timestamp_ist.trim()
        ? metadata.timestamp_ist.trim()
        : null;
      var rawTimestamp = metadata.raw_timestamp === null || metadata.raw_timestamp === undefined
        ? null
        : String(metadata.raw_timestamp);
      var flags = Array.isArray(metadata.flags) ? metadata.flags.map(String) : [];
      var anomaly = Boolean(metadata.time_anomaly) || flags.some(function (flag) {
        return flag.toUpperCase() === 'TIME_ANOMALY';
      });
      return {
        event_id: record.record_id || '',
        record_id: record.record_id || '',
        timestamp_utc: timestampUtc,
        timestamp_ist: timestampIst,
        raw_timestamp: rawTimestamp,
        timestamp_source: 'device_log',
        sort_status: timelineStatusFor(timestampUtc, anomaly),
        time_anomaly: anomaly,
        missing_timestamp: !timestampUtc,
        verdict: verdict.verdict || 'UNKNOWN',
        cached: Boolean(verdict.cached),
        confidence: verdict.confidence,
        artifact_type: record.artifact_type || '',
        url: typeof metadata.url === 'string' ? metadata.url : null,
        title: typeof metadata.title === 'string' ? metadata.title : null,
        visit_type: typeof metadata.visit_type === 'string' ? metadata.visit_type : null,
        flags: flags,
        verdict_reason: verdict.reason || ''
      };
    });
    var ordered = events.filter(function (event) {
      return event.sort_status === 'ORDERED';
    }).sort(function (a, b) {
      return String(a.timestamp_utc || '').localeCompare(String(b.timestamp_utc || ''));
    });
    var unordered = events.filter(function (event) {
      return event.sort_status !== 'ORDERED';
    });
    return ordered.concat(unordered);
  }

  function renderTimelineCustody(data) {
    var intake = data && data.intake && typeof data.intake === 'object' ? data.intake : null;
    var seal = data && data.seal && typeof data.seal === 'object' ? data.seal : null;
    var parts = [];
    if (intake && intake.acquired_at_utc) {
      parts.push('Intake acquired (UTC): ' + intake.acquired_at_utc);
    }
    if (seal && seal.sealed_at_utc) {
      parts.push(
        'forensic_seal.py sealed (UTC): ' + seal.sealed_at_utc +
        (seal.sealed_at_ist ? ' · IST: ' + seal.sealed_at_ist : '')
      );
    } else {
      parts.push('No forensic_seal.py seal timestamp (sealing not requested).');
    }
    els.timelineCustodyMeta.textContent = 'Excluded from observed timeline — ' + parts.join(' · ');
  }

  function timelineSearchText(event) {
    return [
      event.record_id,
      event.timestamp_utc,
      event.timestamp_ist,
      event.raw_timestamp,
      event.verdict,
      event.sort_status,
      event.artifact_type,
      event.url,
      event.title,
      event.visit_type,
      event.verdict_reason,
      Array.isArray(event.flags) ? event.flags.join(' ') : ''
    ].filter(Boolean).join(' ').toLowerCase();
  }

  function renderTimeline() {
    var events = state.timelineEvents;
    var query = state.timelineSearch.trim().toLowerCase();
    var severity = state.timelineSeverity;
    var filtered = events.filter(function (event) {
      if (severity !== 'ALL' && String(event.verdict || '').toUpperCase() !== severity) {
        return false;
      }
      if (query && timelineSearchText(event).indexOf(query) === -1) {
        return false;
      }
      return true;
    });

    els.timelineCount.textContent = filtered.length + ' of ' + events.length + ' event' + (events.length === 1 ? '' : 's');
    els.timelineList.textContent = '';
    if (!filtered.length) {
      var empty = document.createElement('div');
      empty.className = 'timeline-empty';
      empty.textContent = events.length
        ? 'No timeline events match the current search or severity filter.'
        : 'No timeline events yet. Run triage to project observed artifacts in chronological order.';
      els.timelineList.appendChild(empty);
      return;
    }

    filtered.forEach(function (event, index) {
      var tone = verdictTone(event.verdict);
      var ordered = event.sort_status === 'ORDERED';
      var item = document.createElement('article');
      item.className = 'timeline-item timeline-' + tone + (ordered ? '' : ' timeline-unordered');

      var rail = document.createElement('div');
      rail.className = 'timeline-rail';
      rail.textContent = ordered ? String(index + 1) : '!';
      item.appendChild(rail);

      var body = document.createElement('div');
      body.className = 'timeline-body';

      var head = document.createElement('div');
      head.className = 'timeline-head';
      var time = document.createElement('div');
      time.className = 'timeline-time';

      var utc = document.createElement('span');
      utc.textContent = 'UTC: ' + (event.timestamp_utc || '—');
      time.appendChild(utc);
      var ist = document.createElement('span');
      ist.textContent = 'IST: ' + (event.timestamp_ist || '—');
      time.appendChild(ist);
      if (event.raw_timestamp) {
        var raw = document.createElement('span');
        raw.className = 'timeline-raw';
        raw.textContent = 'Raw: ' + event.raw_timestamp;
        time.appendChild(raw);
      }
      head.appendChild(time);

      var badges = document.createElement('div');
      badges.className = 'timeline-badges';
      var verdictBadge = document.createElement('span');
      verdictBadge.className = 'badge badge-' + tone;
      verdictBadge.textContent = event.verdict || 'UNKNOWN';
      badges.appendChild(verdictBadge);
      if (!ordered) {
        var statusBadge = document.createElement('span');
        statusBadge.className = 'badge badge-no-ts';
        statusBadge.textContent = event.sort_status || 'UNORDERED / NO_TS';
        badges.appendChild(statusBadge);
      }
      head.appendChild(badges);
      body.appendChild(head);

      var title = document.createElement('div');
      title.className = 'timeline-title';
      title.textContent = event.title || event.url || event.record_id || 'Observed artifact';
      body.appendChild(title);

      var meta = document.createElement('p');
      meta.className = 'timeline-meta';
      var metaParts = [];
      if (event.record_id) {
        metaParts.push('Record ' + event.record_id);
      }
      if (event.artifact_type) {
        metaParts.push(event.artifact_type);
      }
      if (event.visit_type) {
        metaParts.push(event.visit_type);
      }
      if (event.cached !== undefined) {
        metaParts.push('cached=' + (event.cached ? 'true' : 'false'));
      }
      if (event.confidence !== undefined && event.confidence !== null) {
        metaParts.push('confidence ' + formatConfidence(event.confidence));
      }
      if (Array.isArray(event.flags) && event.flags.length) {
        metaParts.push('flags: ' + event.flags.join(', '));
      }
      meta.textContent = metaParts.join(' · ');
      body.appendChild(meta);

      if (event.url && title.textContent !== event.url) {
        var urlLine = document.createElement('p');
        urlLine.className = 'timeline-meta';
        urlLine.textContent = event.url;
        body.appendChild(urlLine);
      }
      if (event.verdict_reason) {
        var reason = document.createElement('p');
        reason.className = 'timeline-reason';
        reason.textContent = event.verdict_reason;
        body.appendChild(reason);
      }

      item.appendChild(body);
      els.timelineList.appendChild(item);
    });
  }

  function updateTimeline(data) {
    state.timelineEvents = deriveTimelineEvents(data);
    renderTimelineCustody(data);
    renderTimeline();
  }

  function renderRaw() {
    var payload = {};
    if (state.health) {
      payload.health = state.health;
    }
    if (state.triage) {
      payload.triage = state.triage;
    }
    if (state.seal) {
      payload.seal = state.seal;
    }
    els.rawJson.textContent = Object.keys(payload).length ? JSON.stringify(payload, null, 2) : 'No API data yet.';
  }

  function updateActionButtons() {
    var anyData = Boolean(state.health || state.triage || state.seal);
    els.exportJson.disabled = !anyData;
    els.exportCsv.disabled = !state.triage;
    els.toggleRaw.disabled = !anyData;
  }

  function csvEscape(value) {
    if (value === null || value === undefined) {
      return '';
    }
    var text = String(value);
    if (/[",\r\n]/.test(text)) {
      return '"' + text.replace(/"/g, '""') + '"';
    }
    return text;
  }

  function safeFilePart(value) {
    var cleaned = String(value || 'export').replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^[._]+|[._]+$/g, '');
    return cleaned || 'export';
  }

  function downloadFile(content, filename, mimeType) {
    var blob = new Blob([content], { type: mimeType });
    var url = URL.createObjectURL(blob);
    var link = document.createElement('a');
    link.href = url;
    link.download = filename;
    link.rel = 'noopener';
    link.style.display = 'none';
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(function () {
      URL.revokeObjectURL(url);
    }, 1000);
  }

  function exportJson() {
    if (!state.health && !state.triage && !state.seal) {
      setStatus('Run a health check or triage before exporting JSON.', 'warn');
      return;
    }
    var caseId = state.triage && state.triage.case_id
      ? state.triage.case_id
      : (state.seal && state.seal.case_id ? state.seal.case_id : 'export');
    var payload = {
      exported_at_utc: new Date().toISOString(),
      offline_export: true,
      health: state.health,
      triage: state.triage,
      seal: state.seal
    };
    downloadFile(
      JSON.stringify(payload, null, 2),
      'nettrace-' + safeFilePart(caseId) + '.json',
      'application/json'
    );
    setStatus('Exported JSON for ' + (caseId === 'export' ? 'current session' : caseId) + '.', 'success');
  }

  function exportCsv() {
    if (!state.triage) {
      setStatus('Run triage before exporting flattened IOCs.', 'warn');
      return;
    }
    var rows = flattenIocs(state.triage);
    var headers = [
      'case_id',
      'record_id',
      'artifact_type',
      'artifact_sha256',
      'verdict',
      'verdict_cached',
      'verdict_confidence',
      'verdict_reason',
      'ioc_type',
      'ioc_value',
      'ioc_confidence'
    ];
    var lines = [headers.join(',')];
    rows.forEach(function (row) {
      lines.push(headers.map(function (key) {
        return csvEscape(row[key]);
      }).join(','));
    });
    downloadFile(
      lines.join('\r\n') + '\r\n',
      'nettrace-' + safeFilePart(state.triage.case_id || 'export') + '-iocs.csv',
      'text/csv;charset=utf-8'
    );
    setStatus(
      rows.length
        ? 'Exported ' + rows.length + ' flattened IOC row' + (rows.length === 1 ? '' : 's') + ' as CSV.'
        : 'No IOCs were found; exported a header-only CSV.',
      rows.length ? 'success' : 'warn'
    );
  }

  function toggleRaw() {
    if (!state.health && !state.triage && !state.seal) {
      setStatus('No API data to display yet.', 'warn');
      return;
    }
    state.rawVisible = !state.rawVisible;
    els.rawPanel.hidden = !state.rawVisible;
    els.toggleRaw.textContent = state.rawVisible ? 'Hide Raw JSON' : 'Show Raw JSON';
    els.toggleRaw.setAttribute('aria-expanded', String(state.rawVisible));
    renderRaw();
  }

  async function pingHealth() {
    els.pingHealth.disabled = true;
    els.pingHealth.textContent = 'Pinging...';
    setHealthBadge('CHECKING', 'pending');
    els.healthDetail.textContent = 'Contacting /health...';
    try {
      var data = await apiRequest('/health', {
        method: 'GET',
        headers: { 'Accept': 'application/json' }
      });
      if (!data || typeof data !== 'object' || Array.isArray(data)) {
        throw new Error('Health response was not a JSON object.');
      }
      state.health = data;
      var ready = data.ready === true;
      var statusText = String(data.status || (ready ? 'ok' : 'degraded')).toUpperCase();
      setHealthBadge(statusText, ready ? 'ok' : 'degraded');
      var modules = 'no module data';
      if (data.modules && typeof data.modules === 'object' && !Array.isArray(data.modules)) {
        modules = Object.keys(data.modules).sort().map(function (name) {
          return name + '=' + (data.modules[name] ? 'up' : 'down');
        }).join(' · ');
      }
      els.healthDetail.textContent = 'offline=' + String(data.offline) + ' · ready=' + String(data.ready) + ' · ' + modules;
      setStatus('Health ' + statusText.toLowerCase() + ' at ' + getApiBase() + '.', ready ? 'success' : 'warn');
    } catch (error) {
      state.health = null;
      setHealthBadge('UNREACHABLE', 'error');
      els.healthDetail.textContent = error.message;
      setStatus(error.message, 'error');
    } finally {
      els.pingHealth.disabled = false;
      els.pingHealth.textContent = 'Ping /health';
      renderRaw();
      updateActionButtons();
    }
  }

  async function runTriage() {
    var file = els.fileInput.files && els.fileInput.files[0] ? els.fileInput.files[0] : null;
    var localPath = els.localPath.value.trim();
    var caseId = els.caseId.value.trim();
    var seal = els.sealToggle.checked;

    if (!file && !localPath) {
      setStatus('Choose a file to upload or enter a local path before running triage.', 'error');
      els.fileInput.focus();
      return;
    }

    els.runTriage.disabled = true;
    els.runTriage.textContent = 'Running...';
    setStatus('Running offline intake and triage...', 'busy');

    try {
      var options;
      if (file) {
        var form = new FormData();
        form.append('file', file, file.name);
        form.append('seal', seal ? 'true' : 'false');
        if (caseId) {
          form.append('case_id', caseId);
        }
        options = {
          method: 'POST',
          headers: { 'Accept': 'application/json' },
          body: form
        };
      } else {
        var payload = { path: localPath, seal: seal };
        if (caseId) {
          payload.case_id = caseId;
        }
        options = {
          method: 'POST',
          headers: {
            'Accept': 'application/json',
            'Content-Type': 'application/json'
          },
          body: JSON.stringify(payload)
        };
      }

      var data = await apiRequest('/triage', options);
      if (!data || typeof data !== 'object' || Array.isArray(data)) {
        throw new Error('Triage response was not a JSON object.');
      }

      state.triage = data;
      state.seal = data.seal && typeof data.seal === 'object' ? data.seal : null;
      if (typeof data.case_id === 'string' && data.case_id) {
        els.caseId.value = data.case_id;
      }

      renderTriage(data);
      renderSeal(state.seal, state.seal ? 'Triage response seal' : null);
      renderRaw();
      updateActionButtons();

      var resultCount = Array.isArray(data.results) ? data.results.length : 0;
      setStatus(
        'Triage ' + String(data.status || 'completed').toLowerCase() + ' for ' + (data.case_id || 'generated case') +
        ' (' + resultCount + ' record' + (resultCount === 1 ? '' : 's') + ').' +
        (data.sealed ? ' Case sealed.' : ' Sealing not requested.'),
        'success'
      );
    } catch (error) {
      setStatus(error.message, 'error');
    } finally {
      els.runTriage.disabled = false;
      els.runTriage.textContent = 'Run Triage';
    }
  }

  async function fetchSeal() {
    var caseId = els.caseId.value.trim();
    if (!caseId) {
      setStatus('Enter a Case ID before fetching the custody seal.', 'error');
      els.caseId.focus();
      return;
    }

    els.fetchSeal.disabled = true;
    els.fetchSeal.textContent = 'Fetching...';
    setStatus('Fetching custody seal for ' + caseId + '...', 'busy');

    try {
      var data = await apiRequest('/seals/' + encodeURIComponent(caseId), {
        method: 'GET',
        headers: { 'Accept': 'application/json' }
      });
      if (!data || typeof data !== 'object' || Array.isArray(data)) {
        throw new Error('Seal response was not a JSON object.');
      }
      state.seal = data;
      if (typeof data.case_id === 'string' && data.case_id) {
        els.caseId.value = data.case_id;
      }
      renderSeal(data, 'GET /seals/' + encodeURIComponent(caseId));
      renderRaw();
      updateActionButtons();
      setStatus('Custody seal loaded for ' + (data.case_id || caseId) + '.', 'success');
    } catch (error) {
      setStatus(error.message, 'error');
    } finally {
      els.fetchSeal.disabled = false;
      els.fetchSeal.textContent = 'Fetch Seal';
    }
  }

  function init() {
    els.pingHealth.addEventListener('click', pingHealth);
    els.runTriage.addEventListener('click', runTriage);
    els.fetchSeal.addEventListener('click', fetchSeal);
    els.exportJson.addEventListener('click', exportJson);
    els.exportCsv.addEventListener('click', exportCsv);
    els.toggleRaw.addEventListener('click', toggleRaw);

    els.caseId.addEventListener('keydown', function (event) {
      if (event.key === 'Enter') {
        event.preventDefault();
        fetchSeal();
      }
    });

    els.localPath.addEventListener('keydown', function (event) {
      if (event.key === 'Enter') {
        event.preventDefault();
        runTriage();
      }
    });

    els.timelineSearch.addEventListener('input', function () {
      state.timelineSearch = els.timelineSearch.value;
      renderTimeline();
    });

    els.timelineSeverity.addEventListener('change', function () {
      state.timelineSeverity = els.timelineSeverity.value || 'ALL';
      renderTimeline();
    });

    els.apiBase.addEventListener('change', function () {
      try {
        els.apiBase.value = getApiBase();
      } catch (error) {
        setStatus(error.message, 'error');
      }
    });

    updateActionButtons();
    renderTimeline();
    renderRaw();
    pingHealth();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
