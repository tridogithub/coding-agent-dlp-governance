(() => {
  'use strict';

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  const lockIcon = '<svg viewBox="0 0 12 12" fill="none" xmlns="http://www.w3.org/2000/svg"><rect x="2" y="5.5" width="8" height="5.5" rx="1" stroke="currentColor" stroke-width="1.1"/><path d="M3.5 5.5V4a2.5 2.5 0 0 1 5 0v1.5" stroke="currentColor" stroke-width="1.1"/></svg>';

  async function api(path, opts = {}) {
    const res = await fetch(path, {
      ...opts,
      headers: { 'content-type': 'application/json', ...(opts.headers || {}) },
      credentials: 'same-origin',
    });
    if (res.status === 401) {
      showLogin();
      throw new Error('unauthorized');
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `request failed (${res.status})`);
    return data;
  }

  function showLogin() {
    $('#login-screen').style.display = 'flex';
    $('#shell').classList.remove('visible');
  }
  function showShell() {
    $('#login-screen').style.display = 'none';
    $('#shell').classList.add('visible');
  }

  // --- Auth ---
  $('#login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const password = $('#login-password').value;
    $('#login-error').textContent = '';
    try {
      await api('/api/login', { method: 'POST', body: JSON.stringify({ password }) });
      showShell();
      initApp();
    } catch (err) {
      $('#login-error').textContent = 'Incorrect password.';
    }
  });

  $('#logout-btn').addEventListener('click', async () => {
    await api('/api/logout', { method: 'POST' }).catch(() => {});
    showLogin();
  });

  // --- Tabs ---
  function setupTabs() {
    $$('nav.tabs button').forEach((btn) => {
      btn.addEventListener('click', () => {
        $$('nav.tabs button').forEach((b) => b.removeAttribute('aria-current'));
        btn.setAttribute('aria-current', 'page');
        $$('.view').forEach((v) => v.classList.remove('active'));
        $(`#view-${btn.dataset.tab}`).classList.add('active');
        if (btn.dataset.tab === 'findings') loadFindings();
        if (btn.dataset.tab === 'rules') loadRules();
        if (btn.dataset.tab === 'audit') loadAudit();
      });
    });
  }

  function escapeHTML(s) {
    return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  function formatTS(ts) {
    try {
      return new Date(ts).toLocaleString();
    } catch {
      return ts;
    }
  }

  // --- Findings ---
  async function loadFindings() {
    const tool = $('#findings-tool-filter').value;
    const decision = $('#findings-decision-filter').value;
    const params = new URLSearchParams();
    if (tool) params.set('tool', tool);
    if (decision) params.set('decision', decision);
    const data = await api(`/api/findings?${params}`);
    $('#findings-count').textContent = `${data.total} total`;
    const wrap = $('#findings-table-wrap');
    if (!data.items || data.items.length === 0) {
      wrap.innerHTML = '<div class="empty-state">No findings yet. This fills in as hooks fire during agent sessions.</div>';
      return;
    }
    wrap.innerHTML = `<table><thead><tr>
        <th>Time</th><th>Tool</th><th>Hook event</th><th>Agent tool</th><th>Rule</th><th>Decision</th><th>Count</th><th>Match preview</th>
      </tr></thead><tbody>${data.items
        .map(
          (f) => `<tr>
            <td class="mono">${formatTS(f.ts)}</td>
            <td>${escapeHTML(f.tool)}</td>
            <td>${escapeHTML(f.hookEvent)}</td>
            <td>${escapeHTML(f.toolName || '—')}</td>
            <td class="mono">${escapeHTML(f.ruleName)}</td>
            <td><span class="pill ${f.decision}">${f.decision}</span></td>
            <td>${f.matchCount}</td>
            <td class="mono">${escapeHTML(f.maskedPreview)}</td>
          </tr>`
        )
        .join('')}</tbody></table>`;
  }
  $('#findings-tool-filter').addEventListener('change', loadFindings);
  $('#findings-decision-filter').addEventListener('change', loadFindings);

  // --- Groups ---
  let groupsCache = [];

  async function loadGroups() {
    groupsCache = await api('/api/groups');
    const chipsWrap = $('#groups-chips');
    chipsWrap.innerHTML = groupsCache.length
      ? groupsCache
          .map((g) => `<span class="group-chip" data-id="${g.id}">${escapeHTML(g.name)}<button class="delete-group-btn" title="Delete group — rules stay, just leave the group">&times;</button></span>`)
          .join('')
      : '<span style="color: var(--ink-soft); font-size: 0.82rem;">No groups yet — every hook runs every enabled rule until you create one.</span>';

    $$('.delete-group-btn', chipsWrap).forEach((btn) => {
      btn.addEventListener('click', async (e) => {
        const id = e.target.closest('.group-chip').dataset.id;
        if (!confirm('Delete this group? Rules in it are unaffected — they just stop being in the group.')) return;
        await api(`/api/groups/${id}`, { method: 'DELETE' }).catch((err) => alert(err.message));
        await loadGroups();
        loadRules();
      });
    });
  }

function renderRuleChecklist(container) {
    container.innerHTML = rulesCache.length
      ? rulesCache
          .map((r) => `<label><input type="checkbox" value="${r.id}" /> ${escapeHTML(r.name)}</label>`)
          .join('')
      : '<span class="empty">No rules yet.</span>';
  }

  $('#new-group-toggle-btn').addEventListener('click', () => {
    const panel = $('#new-group-panel');
    const opening = panel.hidden;
    panel.hidden = !opening;
    if (opening) {
      renderRuleChecklist($('#new-group-rule-checklist'));
      $('#new-group-name').focus();
    }
  });
  $('#new-group-cancel-btn').addEventListener('click', () => {
    $('#new-group-panel').hidden = true;
    $('#new-group-panel').reset();
  });

  $('#new-group-panel').addEventListener('submit', async (e) => {
    e.preventDefault();
    const name = $('#new-group-name').value.trim();
    if (!name) return;
    const description = $('#new-group-desc').value.trim();
    const selectedRuleIds = $$('#new-group-rule-checklist input:checked').map((cb) => cb.value);
    try {
      const group = await api('/api/groups', { method: 'POST', body: JSON.stringify({ name, description }) });
      // Additive per-rule assignment — must not clobber any group a
      // selected rule is already in (see AddRuleToGroup vs SetRuleGroups).
      for (const ruleId of selectedRuleIds) {
        await api(`/api/rules/${ruleId}/groups/${group.id}`, { method: 'PUT' });
      }
      $('#new-group-panel').reset();
      $('#new-group-panel').hidden = true;
      await loadGroups();
      loadRules();
    } catch (err) {
      alert(err.message);
    }
  });

  // --- Rules ---
  let rulesCache = [];

  function renderGroupChecklist(container) {
    container.innerHTML = groupsCache.length
      ? groupsCache
          .map((g) => `<label><input type="checkbox" value="${g.id}" /> ${escapeHTML(g.name)}</label>`)
          .join('')
      : '<span class="empty">No groups yet — create one above to assign this rule at save time.</span>';
  }

  async function loadRules() {
    if (groupsCache.length === 0) await loadGroups();
    renderGroupChecklist($('#sandbox-group-checklist'));
    rulesCache = await api('/api/rules');
    const wrap = $('#rules-list');
    if (rulesCache.length === 0) {
      wrap.innerHTML = '<div class="empty-state">No rules loaded yet.</div>';
      return;
    }
    wrap.innerHTML = rulesCache
      .map((r) => {
        const locked = r.enforced;
        const memberNames = new Set(r.groups || []);
        const groupChips = groupsCache
          .map((g) => `<button class="rule-group-toggle ${memberNames.has(g.name) ? 'active' : ''}" data-group-id="${g.id}">${escapeHTML(g.name)}</button>`)
          .join('');
        return `<div class="rule-card" data-id="${r.id}">
          <div class="rule-card-head">
            <div class="rule-name">
              ${escapeHTML(r.name)}
              ${locked ? `<span class="badge-lock" title="Enforced by the team; can be downgraded but not disabled">${lockIcon} managed</span>` : ''}
            </div>
            <span class="pill ${r.action}">${r.action}</span>
          </div>
          <p class="rule-desc">${escapeHTML(r.description || '')}</p>
          ${r.type === 'entropy'
            ? `<div class="rule-pattern">entropy ≥ ${r.minEntropy}, length ≥ ${r.minLength}</div>`
            : `<div class="rule-pattern">/${escapeHTML(r.pattern)}/${escapeHTML(r.flags || '')}</div>`}
          <div class="rule-meta">
            <span>scope: ${r.scope}</span>
            <span>&middot;</span>
            <label><input type="checkbox" class="rule-enabled-toggle" ${r.enabled ? 'checked' : ''} /> enabled</label>
          </div>
          ${groupsCache.length ? `<div class="rule-groups-row">${groupChips}</div>` : ''}
          <div class="rule-actions">
            ${locked
              ? `<button class="ghost downgrade-btn">Downgrade to warn</button>`
              : `<button class="ghost delete-rule-btn">Delete</button>`}
          </div>
        </div>`;
      })
      .join('');

    $$('.rule-enabled-toggle', wrap).forEach((cb) => {
      cb.addEventListener('change', async (e) => {
        const id = e.target.closest('.rule-card').dataset.id;
        try {
          await api(`/api/rules/${id}`, { method: 'PUT', body: JSON.stringify({ enabled: e.target.checked }) });
        } catch (err) {
          alert(err.message);
          e.target.checked = !e.target.checked;
        }
        loadRules();
      });
    });
    $$('.rule-group-toggle', wrap).forEach((btn) => {
      btn.addEventListener('click', async (e) => {
        const card = e.target.closest('.rule-card');
        const ruleId = card.dataset.id;
        const rule = rulesCache.find((r) => String(r.id) === ruleId);
        const currentNames = new Set(rule.groups || []);
        const clickedGroup = groupsCache.find((g) => String(g.id) === e.target.dataset.groupId);
        if (currentNames.has(clickedGroup.name)) {
          currentNames.delete(clickedGroup.name);
        } else {
          currentNames.add(clickedGroup.name);
        }
        const groupIds = groupsCache.filter((g) => currentNames.has(g.name)).map((g) => g.id);
        try {
          await api(`/api/rules/${ruleId}/groups`, { method: 'PUT', body: JSON.stringify({ groupIds }) });
        } catch (err) {
          alert(err.message);
        }
        loadRules();
      });
    });
    $$('.delete-rule-btn', wrap).forEach((btn) => {
      btn.addEventListener('click', async (e) => {
        const id = e.target.closest('.rule-card').dataset.id;
        if (!confirm('Delete this rule?')) return;
        await api(`/api/rules/${id}`, { method: 'DELETE' }).catch((err) => alert(err.message));
        loadRules();
      });
    });
    $$('.downgrade-btn', wrap).forEach((btn) => {
      btn.addEventListener('click', async (e) => {
        const id = e.target.closest('.rule-card').dataset.id;
        await api(`/api/rules/${id}`, { method: 'PUT', body: JSON.stringify({ action: 'warn' }) }).catch((err) => alert(err.message));
        loadRules();
      });
    });
  }

  $('#sandbox-type').addEventListener('change', (e) => {
    $('#sandbox-pattern-fields').style.display = e.target.value === 'pattern' ? '' : 'none';
  });

  function sandboxPayload() {
    return {
      name: $('#sandbox-name').value || 'sandbox-rule',
      type: $('#sandbox-type').value,
      pattern: $('#sandbox-pattern').value,
      flags: $('#sandbox-flags').value,
      action: $('#sandbox-action').value,
      replacement: $('#sandbox-replacement').value,
      sampleText: $('#sandbox-sample').value,
    };
  }

  $('#sandbox-run-btn').addEventListener('click', async () => {
    const resultEl = $('#sandbox-result');
    try {
      const res = await api('/api/rules/test', { method: 'POST', body: JSON.stringify(sandboxPayload()) });
      if (res.error) {
        resultEl.className = 'sandbox-result block';
        resultEl.textContent = res.error;
      } else if (res.wouldBlock) {
        resultEl.className = 'sandbox-result block';
        resultEl.textContent = `Would BLOCK — ${res.matchCount} match(es).`;
      } else if (res.matched) {
        resultEl.className = 'sandbox-result match';
        resultEl.textContent = `Matched ${res.matchCount} time(s). Result: ${res.resultText || '(unchanged — warn only)'}`;
      } else {
        resultEl.className = 'sandbox-result nomatch';
        resultEl.textContent = 'No match.';
      }
    } catch (err) {
      resultEl.className = 'sandbox-result block';
      resultEl.textContent = err.message;
    }
  });

  $('#sandbox-save-btn').addEventListener('click', async () => {
    try {
      const created = await api('/api/rules', { method: 'POST', body: JSON.stringify(sandboxPayload()) });
      const groupIds = $$('#sandbox-group-checklist input:checked').map((cb) => Number(cb.value));
      // Bulk-set is safe here (unlike the rule-card toggle or the
      // new-group panel): this rule was just created, so it has no prior
      // membership to accidentally clobber.
      if (groupIds.length > 0) {
        await api(`/api/rules/${created.id}/groups`, { method: 'PUT', body: JSON.stringify({ groupIds }) });
      }
      loadRules();
      alert('Saved as a local rule.');
    } catch (err) {
      alert(err.message);
    }
  });

  $('#new-rule-btn').addEventListener('click', () => {
    $$('.tabs button').forEach((b) => b.removeAttribute('aria-current'));
    $('#sandbox-name').focus();
  });

  // --- Audit ---
  async function loadAudit() {
    const rows = await api('/api/rules/audit');
    const wrap = $('#audit-table-wrap');
    if (!rows || rows.length === 0) {
      wrap.innerHTML = '<div class="empty-state">No rule changes recorded yet.</div>';
      return;
    }
    wrap.innerHTML = `<table><thead><tr><th>Time</th><th>Change</th><th>Rule</th></tr></thead><tbody>${rows
      .map((a) => {
        let name = '';
        try {
          name = (JSON.parse(a.after || a.before || '{}') || {}).name || '';
        } catch {}
        return `<tr><td class="mono">${formatTS(a.ts)}</td><td><span class="pill warn">${a.changeType}</span></td><td class="mono">${escapeHTML(name)}</td></tr>`;
      })
      .join('')}</tbody></table>`;
  }

  function initApp() {
    setupTabs();
    loadFindings();
  }

  // On load, check whether we already have a valid session (page refresh).
  api('/api/whoami')
    .then((res) => {
      if (res.authenticated) {
        showShell();
        initApp();
      } else {
        showLogin();
      }
    })
    .catch(() => showLogin());
})();
