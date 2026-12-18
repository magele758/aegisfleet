const $ = (id) => document.getElementById(id);

const fsmStates = [
  'DETECTED',
  'CORRELATED',
  'INVESTIGATING',
  'PROPOSED',
  'AWAITING_APPROVAL',
  'EXECUTING',
  'VERIFYING',
  'RESOLVED',
  'ESCALATED',
  'ROLLED_BACK',
];

const terminalStates = new Set(['RESOLVED', 'ESCALATED', 'ROLLED_BACK']);

const state = {
  overview: null,
  incidents: [],
  outbox: [],
  selected: null,
  selectionSeq: 0,
  card: null,
  events: [],
  scope: 'all',
  pollAt: null,
  refreshTimer: null,
  token: sessionStorage.getItem('aegis.operator-token') || '',
};

const text = (value, fallback = '—') =>
  value === undefined || value === null || value === '' ? fallback : String(value);

const setText = (id, value, fallback) => {
  const el = $(id);
  if (el) el.textContent = text(value, fallback);
};

const node = (tag, className, value) => {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (value !== undefined) el.textContent = text(value);
  return el;
};

const dateLabel = (value) => {
  if (!value) return '—';
  const d = new Date(value);
  return Number.isNaN(d.valueOf()) ? String(value) : d.toLocaleString();
};

const stateClass = (value) =>
  `state-${String(value || 'unknown').toLowerCase().replaceAll('_', '-')}`;

const riskClass = (value) =>
  `risk-${String(value || 'unknown').toLowerCase()}`;

const safeError = (error) => (error instanceof Error ? error.message : 'Request failed');

function arrayOrEmpty(value) {
  return Array.isArray(value) ? value : [];
}

function feedback(message, bad = false) {
  const el = $('global-feedback');
  el.textContent = message;
  el.classList.toggle('error', bad);
  el.classList.add('visible');
  window.clearTimeout(feedback.timer);
  feedback.timer = window.setTimeout(() => el.classList.remove('visible'), 4200);
}

class APIError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

async function api(path, options = {}) {
  const headers = new Headers(options.headers || {});
  if (options.method && options.method !== 'GET') headers.set('X-Aegis-Console', '1');
  if (state.token) headers.set('X-Aegis-Token', state.token);
  if (options.body !== undefined) headers.set('Content-Type', 'application/json');
  const response = await fetch(path, { ...options, headers, credentials: 'same-origin' });
  if (!response.ok) {
    const raw = (await response.text()).trim();
    let msg = raw || `${response.status} ${response.statusText}`;
    try {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed.error === 'string' && parsed.error.trim()) {
        msg = parsed.error.trim();
      }
    } catch {
      // keep raw text
    }
    throw new APIError(response.status, msg);
  }
  return response.status === 204 ? null : response.json();
}

function updateTokenButton() {
  const button = $('token-button');
  if (!button) return;
  const label = button.querySelector('span');
  if (label) label.textContent = state.token ? 'Token set' : 'Operator token';
}

function renderOverview(data) {
  state.overview = data;
  setText('hub-id', data.hub_id, 'hub');
  $('hub-id').title = text(data.hub_id, 'Hub');
  setText('version-label', data.version);
  checkReady();

  const ceiling = text(data.autonomy_ceiling, 'L1');
  setText('ceiling-badge', `${ceiling} CEILING`);
  setText('runtime-ceiling', `${ceiling} · Human supervised`);

  const counts = data.incident_counts || {};
  setText('kpi-incidents', counts.open ?? 0);
  setText('kpi-incidents-foot', `${counts.total ?? 0} total incidents tracked`);
  setText('nav-incidents-count', counts.open ?? 0);

  const hosts = arrayOrEmpty(data.hosts);
  const clusters = arrayOrEmpty(data.clusters);
  setText('kpi-fleet', hosts.length + clusters.length);
  setText('kpi-fleet-foot', `${hosts.length} hosts · ${clusters.length} K8s clusters`);

  const out = data.outbox_counts || {};
  setText('kpi-outbox', `${out.delivered ?? 0}/${out.total ?? 0}`);
  setText('kpi-outbox-foot', `${out.failed ?? 0} failed · ${out.ambiguous_sent ?? 0} quarantined`);

  setText('kpi-guardrails', data.auth_required ? 'L1 · Token' : 'L1 · Local');
  setText(
    'kpi-guardrails-foot',
    `Cedar PEP active · snitch ${data.watchdog?.snitch_configured ? 'configured' : 'unconfigured'}`
  );
  setText('runtime-auth', data.auth_required ? 'Bearer / X-Aegis-Token required' : 'Loopback only (127.0.0.1 / ::1)');

  const advisor = data.advisor || {};
  setText('advisor-state', advisor.enabled ? 'Enabled · Read-only R0' : 'Disabled · Zero-token rules');
  setText('advisor-model', advisor.model || 'Deterministic rules only');
  setText(
    'advisor-description',
    advisor.enabled
      ? 'Bounded read-only Advisor loop; untrusted text never bypasses Cedar PEP or human approval.'
      : 'No LLM advisor active; triage runs purely on deterministic R0 rules.'
  );

  const watchdog = data.watchdog || {};
  setText('watchdog-state', watchdog.snitch_configured ? 'External Snitch active' : 'Snitch not configured');
  setText('watchdog-interval', `${watchdog.interval_sec ?? '—'} sec`);

  const channelList = $('dispatch-channels');
  channelList.replaceChildren();
  arrayOrEmpty(data.dispatch_channels).forEach((channel) =>
    channelList.append(node('span', 'channel-pill', channel))
  );
  if (!channelList.childElementCount) {
    channelList.append(node('span', 'muted', 'No channels configured'));
  }

  const poll = data.last_poll_at ? new Date(data.last_poll_at) : null;
  state.pollAt = poll && !Number.isNaN(poll.valueOf()) ? poll : null;
  updatePollAge();

  const endpoints = $('endpoint-list');
  endpoints.replaceChildren();
  [
    ['GET', '/healthz'],
    ['GET', '/readyz'],
    ['GET', '/api/v1/overview'],
    ['GET', '/api/v1/incidents'],
    ['GET', '/api/v1/outbox'],
    ['POST', '/api/v1/probe'],
  ].forEach(([method, path]) => {
    const row = node('div', 'endpoint-row');
    row.append(node('span', `method method-${method.toLowerCase()}`, method), node('code', '', path));
    endpoints.append(row);
  });

  renderResources(hosts, clusters);
}

async function checkReady() {
  try {
    const response = await fetch('/readyz', { cache: 'no-store', credentials: 'same-origin' });
    const ok = response.ok;
    const dot = $('ready-indicator');
    dot.classList.toggle('healthy', ok);
    dot.classList.toggle('unhealthy', !ok);
    dot.setAttribute('aria-label', ok ? 'Control plane ready' : 'Control plane not ready');
    setText('ready-label', ok ? 'Ready' : 'Not ready');
  } catch {
    const dot = $('ready-indicator');
    dot.classList.remove('healthy');
    dot.classList.add('unhealthy');
    dot.setAttribute('aria-label', 'Control plane unavailable');
    setText('ready-label', 'Unavailable');
  }
}

function updatePollAge() {
  setText(
    'poll-age',
    state.pollAt ? `${Math.max(0, Math.floor((Date.now() - state.pollAt.valueOf()) / 1000))}s ago` : 'Not yet'
  );
}

function renderResources(hosts, clusters) {
  setText('host-count', hosts.length);
  setText('cluster-count', clusters.length);

  const hostGrid = $('hosts-grid');
  hostGrid.replaceChildren();
  if (!hosts.length) hostGrid.append(node('div', 'empty-inline', 'No hosts registered.'));
  hosts.forEach((host) => {
    const card = node('article', 'resource-card');
    const head = node('div', 'resource-card-head');
    head.append(node('span', 'resource-icon', '⌘'), node('span', 'badge badge-neutral', text(host.os, 'linux').toUpperCase()));
    card.append(head, node('h3', 'resource-name', host.name), node('p', 'resource-role', host.role));
    const facts = node('div', 'resource-facts');
    facts.append(node('span', 'resource-tag mono', `Disk warn ${host.disk_warn_percent ?? 90}%`));
    const units = [
      ...arrayOrEmpty(host.systemd_units),
      ...arrayOrEmpty(host.docker_names),
      ...arrayOrEmpty(host.launchd_labels),
    ];
    facts.append(node('span', 'resource-tag', `${units.length} watched units`));
    if (host.has_gpu) facts.append(node('span', 'badge badge-blue', 'GPU'));
    card.append(facts);
    hostGrid.append(card);
  });

  const clusterGrid = $('clusters-grid');
  clusterGrid.replaceChildren();
  if (!clusters.length) clusterGrid.append(node('div', 'empty-inline', 'No Kubernetes clusters registered.'));
  clusters.forEach((cluster) => {
    const card = node('article', 'resource-card');
    const head = node('div', 'resource-card-head');
    head.append(node('span', 'resource-icon', '☸'), node('span', 'badge badge-green', 'READ-ONLY'));
    card.append(head, node('h3', 'resource-name', cluster.name), node('p', 'resource-role', `Context · ${text(cluster.context)}`));
    const facts = node('div', 'resource-facts');
    const nsList = arrayOrEmpty(cluster.namespaces);
    facts.append(node('span', 'resource-tag mono', `${nsList.length} namespaces`));
    if (nsList.length) facts.append(node('span', 'resource-tag', nsList.join(', ')));
    card.append(facts);
    clusterGrid.append(card);
  });
}

function renderIncidents() {
  const list = $('incident-list');
  list.replaceChildren();
  const search = $('incident-search').value.trim().toLowerCase();
  const plane = $('plane-filter').value;
  const currentState = $('state-filter').value;

  const rows = state.incidents.filter(
    (incident) =>
      (state.scope !== 'open' || !terminalStates.has(incident.state)) &&
      (!plane || incident.plane === plane) &&
      (!currentState || incident.state === currentState) &&
      (!search ||
        [
          incident.incident_id,
          incident.primary_target_ref,
          incident.plane,
          incident.state,
          incident.dispatch_target,
          incident.risk,
        ]
          .filter(Boolean)
          .join(' ')
          .toLowerCase()
          .includes(search))
  );

  setText('incident-list-caption', `${rows.length} of ${state.incidents.length} incidents`);
  if (!rows.length) {
    const empty = node('div', 'empty-state');
    empty.append(
      node('span', 'empty-symbol', '✓'),
      node('h3', '', state.incidents.length ? 'No matching incidents' : 'All clear'),
      node('p', '', state.incidents.length ? 'Adjust filters to broaden the queue.' : 'No incident signals are currently recorded.')
    );
    list.append(empty);
    return;
  }

  rows.forEach((incident) => {
    const button = node('button', 'incident-row');
    button.type = 'button';
    button.setAttribute('aria-pressed', String(state.selected === incident.incident_id));
    button.classList.toggle('selected', state.selected === incident.incident_id);

    const top = node('div', 'incident-row-top');
    top.append(
      node('span', `risk-badge ${riskClass(incident.risk)}`, text(incident.risk, 'R?')),
      node('span', `incident-state ${stateClass(incident.state)}`, text(incident.state)),
      node('span', 'badge badge-neutral', text(incident.plane, 'host').toUpperCase())
    );

    const title = node('strong', 'incident-title', incident.primary_target_ref || incident.incident_id);
    title.title = text(incident.primary_target_ref || incident.incident_id);
    const conf =
      typeof incident.confidence === 'number' && incident.confidence > 0
        ? ` · ${Math.round(incident.confidence * 100)}% conf`
        : '';
    const meta = node('span', 'incident-meta', `${text(incident.dispatch_target, 'HUMAN_TICKET')}${conf}`);
    const ts = node('span', 'incident-time mono', `${incident.incident_id} · ${dateLabel(incident.updated_at || incident.opened_at)}`);

    button.append(top, title, meta, ts);
    button.addEventListener('click', () => selectIncident(incident.incident_id));
    list.append(button);
  });
}

function showDetailEmpty(heading, body) {
  const detail = $('incident-detail');
  detail.className = 'detail-empty';
  detail.replaceChildren(
    node('div', 'empty-symbol', '◉'),
    node('h2', '', heading),
    node('p', '', body)
  );
}

async function selectIncident(id) {
  const seq = ++state.selectionSeq;
  state.selected = id;
  renderIncidents();
  const detail = $('incident-detail');
  detail.className = 'incident-detail-content';
  detail.replaceChildren(node('div', 'detail-loading', 'Loading incident context…'));
  try {
    const [incident, card, events] = await Promise.all([
      api(`/api/v1/incidents/${encodeURIComponent(id)}`),
      api(`/api/v1/incidents/${encodeURIComponent(id)}/card`),
      api(`/api/v1/incidents/${encodeURIComponent(id)}/events`),
    ]);
    if (seq !== state.selectionSeq) return;
    state.selected = id;
    state.card = card;
    state.events = arrayOrEmpty(events);
    renderDetail(incident, card, state.events);
  } catch (error) {
    if (seq !== state.selectionSeq) return;
    detail.className = 'detail-empty';
    detail.replaceChildren(node('div', 'empty-symbol', '!'), node('h2', '', 'Unable to load incident'), node('p', 'error-text', safeError(error)));
  }
}

function factBox(label, value) {
  const box = node('div', 'fact-box');
  box.append(node('span', '', label));
  const val = node('strong', 'mono', text(value));
  val.title = text(value);
  box.append(val);
  return box;
}

function renderDetail(incident, card, events) {
  const root = $('incident-detail');
  root.className = 'incident-detail-content';
  root.replaceChildren();

  const head = node('div', 'detail-header');
  const titleText = card?.target_ref || incident.primary_target_ref || incident.incident_id;
  head.append(
    node('div', 'eyebrow', `${text(incident.plane, 'host').toUpperCase()} · ${text(card?.trigger, 'SIGNAL')} · ${incident.incident_id}`),
    node('h2', 'detail-title', titleText)
  );
  const badges = node('div', 'detail-badges');
  badges.append(
    node('span', `incident-state ${stateClass(incident.state)}`, text(incident.state)),
    node('span', `risk-badge ${riskClass(incident.risk)}`, text(incident.risk, 'R?')),
    node('span', 'badge badge-blue', text(card?.autonomy || incident.autonomy_ceiling, 'L1')),
    node('span', 'badge badge-neutral', text(card?.dispatch_target || incident.dispatch_target, 'HUMAN_TICKET'))
  );
  head.append(badges);
  root.append(head);

  const summary = node('section', 'detail-section');
  summary.append(
    node('h3', '', 'Incident card summary'),
    node('p', 'detail-summary', card?.summary || 'No structured diagnosis summary recorded yet.')
  );
  const facts = node('div', 'detail-facts');
  const actionsText = arrayOrEmpty(card?.actions).join(' · ') || 'ack · takeover · dismiss';
  const planText = card?.dry_run_summary || card?.post_check_plan || card?.abstain_reason || 'Read-only observation (L1)';
  facts.append(
    factBox('Target', card?.target_ref || incident.primary_target_ref),
    factBox('Plan / Dry-run', planText),
    factBox('Available actions', actionsText)
  );
  summary.append(facts);

  const refs = arrayOrEmpty(card?.evidence_refs);
  if (refs.length) {
    const snapWrap = node('div', 'snapshot-list');
    snapWrap.append(node('span', 'eyebrow', 'EVIDENCE REFS'));
    refs.forEach((ref) => snapWrap.append(node('span', 'evidence-chip', ref)));
    summary.append(snapWrap);
  }
  root.append(summary);

  const hypotheses = arrayOrEmpty(card?.hypotheses || card?.competing_hypotheses);
  const evidence = node('section', 'detail-section');
  evidence.append(node('h3', '', 'Competing hypotheses'));
  if (!hypotheses.length) {
    evidence.append(node('p', 'muted', 'No competing hypotheses recorded.'));
  }
  hypotheses.forEach((hypothesis) => {
    const item = node('div', 'hypothesis');
    const row = node('div', 'hypothesis-heading');
    const pct = Math.round(Math.min(1, Math.max(0, Number(hypothesis.confidence || 0))) * 100);
    row.append(
      node('strong', '', hypothesis.statement || hypothesis.title || hypothesis.description || 'Hypothesis'),
      node('span', 'confidence', `${pct}%`)
    );
    item.append(row);
    const bar = node('div', 'confidence-track');
    const fill = document.createElement('progress');
    fill.className = 'confidence-fill';
    fill.max = 1;
    fill.value = Math.min(1, Math.max(0, Number(hypothesis.confidence || 0)));
    fill.setAttribute('aria-label', `Confidence ${pct} percent`);
    bar.append(fill);
    item.append(
      bar,
      node(
        'p',
        'hypothesis-quality',
        `Component: ${text(hypothesis.component)} · Quality: ${text(hypothesis.observation_quality)} · Status: ${text(hypothesis.status, 'open')}`
      )
    );
    const ids = arrayOrEmpty(hypothesis.evidence_ids);
    if (ids.length) {
      item.append(node('p', 'evidence-ids mono', `Evidence · ${ids.join(', ')}`));
    }
    evidence.append(item);
  });
  root.append(evidence);

  const actions = node('section', 'detail-section action-section');
  actions.append(node('h3', '', 'Operator actions'));
  const actorLabel = node('label', 'actor-label', 'Operator actor');
  const actor = document.createElement('input');
  actor.type = 'text';
  actor.id = 'action-actor';
  actor.autocomplete = 'username';
  actor.placeholder = 'operator';
  actor.value = sessionStorage.getItem('aegis.operator-actor') || 'operator';
  actorLabel.append(actor);
  actions.append(actorLabel);

  const buttons = node('div', 'action-buttons');
  const isTerminal = terminalStates.has(incident.state);
  [
    ['ack', 'Acknowledge', 'button-secondary'],
    ['takeover', 'Takeover', 'button-primary'],
    ['dismiss', 'Dismiss', 'button-danger'],
  ].forEach(([action, label, cls]) => {
    const button = node('button', `button ${cls}`, label);
    button.type = 'button';
    if (isTerminal) {
      button.disabled = true;
      button.title = `Incident is in terminal state ${incident.state}`;
    }
    button.addEventListener('click', () => mutateIncident(incident.incident_id, action, button));
    buttons.append(button);
  });
  actions.append(buttons, node('div', 'action-feedback'));
  root.append(actions);

  const timeline = node('section', 'detail-section timeline-section');
  timeline.append(node('h3', '', '10-state FSM progress'));
  const currentIndex = fsmStates.indexOf(incident.state);
  const rail = node('ol', 'fsm-rail');
  fsmStates.forEach((name, index) => {
    const step = node(
      'li',
      `fsm-step${name === incident.state ? ' current' : ''}${currentIndex >= 0 && index < currentIndex ? ' passed' : ''}`,
      name
    );
    step.title = name;
    rail.append(step);
  });
  timeline.append(rail, node('h3', '', 'Append-only audit events'));
  const list = node('ol', 'timeline');
  if (!events.length) {
    timeline.append(node('p', 'muted', 'No audit events recorded.'));
  }
  events.forEach((event) => {
    const item = node('li', 'timeline-item');
    item.append(node('span', 'timeline-marker'));
    const content = node('div', 'timeline-content');
    content.append(
      node('div', 'timeline-state', `${text(event.from_state, 'START')} → ${text(event.to_state)}`),
      node('div', 'timeline-meta mono', `#${text(event.seq)} · ${dateLabel(event.ts)}`),
      node('div', 'timeline-actor', `${text(event.event_type)} · ${text(event.actor)}`)
    );
    const reasons = arrayOrEmpty(event.reason_codes);
    if (reasons.length) {
      content.append(node('div', 'muted mono', reasons.join(' · ')));
    }
    if (event.snapshot_ref) {
      content.append(node('div', 'evidence-ids mono', `snapshot: ${event.snapshot_ref}`));
    }
    item.append(content);
    list.append(item);
  });
  timeline.append(list);
  root.append(timeline);
}

async function mutateIncident(id, action, button) {
  const actor = $('action-actor').value.trim();
  const feedbackEl = $('incident-detail').querySelector('.action-feedback');
  if (!actor) {
    feedbackEl.className = 'action-feedback error';
    feedbackEl.textContent = 'Enter an operator identity before acting.';
    return;
  }
  button.disabled = true;
  feedbackEl.className = 'action-feedback';
  feedbackEl.textContent = 'Submitting protected action…';
  try {
    await api(`/api/v1/incidents/${encodeURIComponent(id)}/${action}`, {
      method: 'POST',
      body: JSON.stringify({ actor }),
    });
    sessionStorage.setItem('aegis.operator-actor', actor);
    feedbackEl.className = 'action-feedback success';
    feedbackEl.textContent = `${action[0].toUpperCase() + action.slice(1)} recorded for ${actor}.`;
    feedback(`${action.toUpperCase()} recorded on ${id}`);
    await refresh();
    if (state.selected) await selectIncident(id);
  } catch (error) {
    feedbackEl.className = 'action-feedback error';
    if (error instanceof APIError && error.status === 409 && action === 'dismiss') {
      feedbackEl.textContent = 'Dismiss rejected: incident is not verified resolved and was escalated for human review.';
      feedback(`DISMISS escalated ${id} (verification required)`, true);
      await refresh();
      if (state.selected === id) await selectIncident(id);
    } else {
      feedbackEl.textContent = safeError(error);
      if (error instanceof APIError && error.status === 401) {
        drawer(true);
        setText('token-feedback', 'Operator token required to authorize protected actions.');
      }
    }
  } finally {
    button.disabled = false;
  }
}

function renderOutbox() {
  const body = $('outbox-body');
  const filter = $('outbox-filter').value;
  body.replaceChildren();
  const statesFound = new Set(state.outbox.map((item) => item.delivery_state));
  const select = $('outbox-filter');
  const existing = new Set([...select.options].map((o) => o.value));
  statesFound.forEach((value) => {
    if (value && !existing.has(value)) {
      const option = document.createElement('option');
      option.value = value;
      option.textContent = value;
      select.append(option);
    }
  });

  const rows = state.outbox.filter((item) => !filter || item.delivery_state === filter);
  setText('outbox-caption', `${rows.length} delivery records`);
  $('outbox-empty').classList.toggle('hidden', rows.length !== 0);

  rows.forEach((item) => {
    const tr = document.createElement('tr');
    if (item.delivery_state === 'ambiguous_sent') tr.classList.add('ambiguous-row');
    const cells = [
      item.outbox_key,
      item.incident_id,
      item.channel,
      item.delivery_state,
      item.attempts,
      dateLabel(item.updated_at),
      item.last_error,
    ];
    cells.forEach((value, index) => {
      const td = document.createElement('td');
      if (index === 1) {
        const link = node('button', 'table-link', value);
        link.type = 'button';
        link.addEventListener('click', () => {
          switchView('incidents');
          selectIncident(item.incident_id);
        });
        td.append(link);
      } else if (index === 3) {
        td.append(node('span', `state-pill ${stateClass(value)}`, value));
      } else {
        const span = node('span', index === 6 ? 'table-error' : index === 0 || index === 4 || index === 5 ? 'mono' : '', value);
        if (typeof value === 'string' && value) span.title = value;
        td.append(span);
      }
      tr.append(td);
    });
    body.append(tr);
  });
}

async function loadOverview() {
  try {
    renderOverview(await api('/api/v1/overview'));
  } catch (error) {
    checkReady();
    feedback(`Overview unavailable: ${safeError(error)}`, true);
  }
}

async function loadIncidents() {
  try {
    const result = await api('/api/v1/incidents?open-only=false');
    state.incidents = arrayOrEmpty(result);
    const filter = $('state-filter');
    const values = new Set(state.incidents.map((i) => i.state).filter(Boolean));
    values.forEach((value) => {
      if (![...filter.options].some((o) => o.value === value)) {
        const option = document.createElement('option');
        option.value = value;
        option.textContent = value;
        filter.append(option);
      }
    });
    renderIncidents();
    if (state.selected && !state.incidents.some((i) => i.incident_id === state.selected)) {
      state.selected = null;
      showDetailEmpty('Select an incident', 'Choose a signal from the queue to inspect its context and timeline.');
    } else if (!state.selected && state.incidents.length > 0) {
      const firstOpen = state.incidents.find((i) => !terminalStates.has(i.state)) || state.incidents[0];
      await selectIncident(firstOpen.incident_id);
    }
  } catch (error) {
    state.incidents = [];
    renderIncidents();
    $('incident-list').replaceChildren(node('div', 'empty-state', `Unable to load incidents: ${safeError(error)}`));
  }
}

async function loadOutbox() {
  try {
    state.outbox = arrayOrEmpty(await api('/api/v1/outbox?limit=100'));
    renderOutbox();
  } catch (error) {
    state.outbox = [];
    renderOutbox();
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 7;
    td.textContent = `Unable to load outbox: ${safeError(error)}`;
    tr.append(td);
    $('outbox-body').replaceChildren(tr);
  }
}

async function refresh() {
  await Promise.all([loadOverview(), loadIncidents(), loadOutbox()]);
}

async function runProbe() {
  const button = $('probe-button');
  const results = $('probe-results');
  const feedbackEl = $('probe-feedback');
  button.disabled = true;
  button.classList.add('loading');
  feedbackEl.className = 'inline-feedback';
  feedbackEl.textContent = 'Running bounded read-only checks…';
  try {
    const result = await api('/api/v1/probe', { method: 'POST', body: '{}' });
    results.replaceChildren();
    const targets = arrayOrEmpty(result.targets);
    if (!targets.length) {
      results.append(node('div', 'empty-inline', 'Probe completed with no registered targets.'));
    }
    targets.forEach((target) => {
      const row = node('article', 'probe-result');
      const healthy = target.health === 'healthy';
      row.append(
        node('span', `probe-health${healthy ? '' : ' unhealthy'}`, healthy ? '✓ healthy' : `! ${text(target.health, 'degraded')}`),
        node('strong', 'mono', target.target_ref),
        node('span', 'badge badge-neutral', text(target.plane, 'host').toUpperCase()),
        node('span', 'mono', `${target.facts_count ?? 0} facts`),
        node('span', 'probe-error', target.error || '')
      );
      results.append(row);
    });
    feedbackEl.className = 'inline-feedback success';
    feedbackEl.textContent = `Probe completed · ${dateLabel(result.checked_at)}`;
  } catch (error) {
    feedbackEl.className = 'inline-feedback error';
    feedbackEl.textContent = `Probe failed: ${safeError(error)}`;
    if (error instanceof APIError && error.status === 401) {
      drawer(true);
      setText('token-feedback', 'Operator token required to trigger read-only fleet probe.');
    }
  } finally {
    button.disabled = false;
    button.classList.remove('loading');
  }
}

function switchView(view) {
  if (!['incidents', 'fleet', 'outbox', 'guardrails'].includes(view)) view = 'incidents';
  document.querySelectorAll('[data-view]').forEach((link) => {
    const active = link.dataset.view === view;
    link.classList.toggle('active', active);
    if (active) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  });
  document.querySelectorAll('.view-panel').forEach((panel) => panel.classList.toggle('hidden', panel.id !== `view-${view}`));
  if (location.hash !== `#${view}`) history.replaceState(null, '', `#${view}`);
}

function setTheme(theme) {
  document.documentElement.dataset.theme = theme;
  localStorage.setItem('aegis.theme', theme);
  const label = theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme';
  $('theme-button').setAttribute('aria-label', label);
  $('theme-button').title = label;
}

function drawer(open) {
  const panel = $('token-drawer');
  const wasOpen = panel.classList.contains('open');
  panel.classList.toggle('open', open);
  panel.setAttribute('aria-hidden', String(!open));
  panel.inert = !open;
  $('drawer-scrim').classList.toggle('hidden', !open);
  if (open) {
    $('token-input').value = state.token;
    $('token-input').focus();
  } else if (wasOpen) {
    $('token-button').focus();
  }
}

function setup() {
  $('token-drawer').inert = true;
  updateTokenButton();
  setTheme(localStorage.getItem('aegis.theme') === 'dark' ? 'dark' : 'light');
  document.querySelectorAll('[data-view]').forEach((link) =>
    link.addEventListener('click', (event) => {
      event.preventDefault();
      switchView(link.dataset.view);
    })
  );
  window.addEventListener('hashchange', () => switchView(location.hash.slice(1)));
  switchView(location.hash.slice(1));

  $('theme-button').addEventListener('click', () =>
    setTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark')
  );
  $('refresh-button').addEventListener('click', refresh);
  document.querySelectorAll('[data-action="refresh"]').forEach((button) => button.addEventListener('click', refresh));
  $('incident-search').addEventListener('input', renderIncidents);
  $('plane-filter').addEventListener('change', renderIncidents);
  $('state-filter').addEventListener('change', renderIncidents);
  document.querySelectorAll('[data-scope]').forEach((button) =>
    button.addEventListener('click', () => {
      state.scope = button.dataset.scope;
      document.querySelectorAll('[data-scope]').forEach((b) => b.classList.toggle('selected', b === button));
      renderIncidents();
    })
  );
  $('outbox-filter').addEventListener('change', renderOutbox);
  $('probe-button').addEventListener('click', runProbe);
  $('token-button').addEventListener('click', () => drawer(true));
  $('drawer-close').addEventListener('click', () => drawer(false));
  $('drawer-scrim').addEventListener('click', () => drawer(false));
  $('token-save').addEventListener('click', () => {
    state.token = $('token-input').value.trim();
    if (state.token) sessionStorage.setItem('aegis.operator-token', state.token);
    else sessionStorage.removeItem('aegis.operator-token');
    updateTokenButton();
    setText('token-feedback', '');
    drawer(false);
    feedback(state.token ? 'Operator token saved for this tab.' : 'Operator token cleared.');
  });
  $('token-clear').addEventListener('click', () => {
    $('token-input').value = '';
    state.token = '';
    sessionStorage.removeItem('aegis.operator-token');
    updateTokenButton();
    setText('token-feedback', '');
    feedback('Operator token cleared.');
  });
  $('auto-refresh').addEventListener('change', (event) => {
    window.clearInterval(state.refreshTimer);
    state.refreshTimer = event.target.checked ? window.setInterval(refresh, 10000) : null;
  });
  window.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') {
      drawer(false);
      return;
    }
    if (event.metaKey || event.ctrlKey || event.altKey || event.target.matches('input,textarea,select,[contenteditable="true"]')) {
      return;
    }
    if (event.key.toLowerCase() === 'r') {
      event.preventDefault();
      refresh();
    }
    if (event.key === '/') {
      event.preventDefault();
      switchView('incidents');
      $('incident-search').focus();
    }
  });
  state.refreshTimer = window.setInterval(refresh, 10000);
  window.setInterval(updatePollAge, 1000);
  refresh();
}

setup();
