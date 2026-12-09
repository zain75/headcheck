'use strict';

// Headcheck interface. Everything from the scanned site (headers, cookie names,
// values) is untrusted, so it is only ever inserted with textContent, never as HTML.

(function () {
  const form = document.getElementById('scan-form');
  const input = document.getElementById('url');
  const button = document.getElementById('scan-button');
  const status = document.getElementById('status');
  const report = document.getElementById('report');

  const STATUS_WORDS = { pass: 'Passed', warn: 'Needs attention', fail: 'Failed', info: 'Not checked' };
  let busy = false;

  // ---------- Small DOM helper ----------
  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [key, value] of Object.entries(attrs)) {
        if (value === null || value === undefined || value === false) continue;
        if (key === 'class') node.className = value;
        else if (key === 'text') node.textContent = value;
        else if (key === 'hidden') node.hidden = Boolean(value);
        else node.setAttribute(key, value === true ? '' : String(value));
      }
    }
    for (const child of [].concat(children || [])) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return node;
  }

  function marker(state) {
    return el('span', { class: `marker marker-${state}`, 'aria-hidden': 'true' });
  }

  function cleanInput(value) {
    return value.trim().replace(/^https?:\/\//i, '').replace(/\/+$/, '');
  }

  function formatDate(value) {
    const d = new Date(value);
    if (Number.isNaN(d.getTime())) return value;
    return d.toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' });
  }

  function formatTime(value) {
    const d = new Date(value);
    return d.toLocaleString(undefined, { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' });
  }

  // ---------- Status line ----------
  function showLoading(host) {
    status.replaceChildren(
      el('div', { class: 'status-loading' }, [
        el('span', { class: 'pulse', 'aria-hidden': 'true' }),
        el('span', { text: `Checking ${host}. This usually takes a few seconds.` }),
      ])
    );
  }

  function showError(message) {
    status.replaceChildren(
      el('div', { class: 'status-error' }, [el('strong', { text: 'The check didn\'t finish.' }), el('span', { text: message })])
    );
  }

  // ---------- Report ----------
  function facts(data) {
    const items = [
      ['Final address', data.finalUrl],
      ['IP address', data.ip || 'Unknown'],
      ['Server', data.server || 'Not disclosed'],
      ['Connection', data.tls && data.tls.protocol ? data.tls.protocol.replace('TLSv', 'TLS ') : 'Not encrypted'],
    ];
    if (data.tls && data.tls.issuer) {
      items.push(['Certificate', `${data.tls.issuer}${data.tls.validTo ? `, until ${formatDate(data.tls.validTo)}` : ''}`]);
    }
    items.push(['Platform', data.platform || 'Not detected']);
    if (data.redirects && data.redirects.length > 1) items.push(['Redirects', `${data.redirects.length - 1} before the final page`]);
    return el('dl', { class: 'facts' }, items.map(([k, v]) => el('div', null, [el('dt', { text: k }), el('dd', { text: v })])));
  }

  function stamp(data) {
    return el('div', { class: 'stamp is-landing', 'data-grade': data.grade, role: 'img', 'aria-label': `Grade ${data.grade}, ${data.score} out of 100` }, [
      el('span', { class: 'stamp-label', text: 'Grade' }),
      el('span', { class: 'stamp-grade', text: data.grade }),
      el('span', { class: 'stamp-score', text: `${data.score} / 100` }),
    ]);
  }

  function tally(counts) {
    const total = counts.pass + counts.warn + counts.fail + counts.info;
    const parts = [el('span', { text: `${total} checks:` })];
    if (counts.pass) parts.push(el('span', null, [marker('pass'), `${counts.pass} passed`]));
    if (counts.warn) parts.push(el('span', null, [marker('warn'), `${counts.warn} need attention`]));
    if (counts.fail) parts.push(el('span', null, [marker('fail'), `${counts.fail} failed`]));
    return el('p', { class: 'tally' }, parts);
  }

  function fixBlock(finding, host, idBase) {
    const options = finding.fixes;
    const wrap = el('div', { class: 'fix' });
    wrap.append(el('h4', { text: 'How to fix it' }));

    const tablist = el('div', { class: 'tabs', role: 'tablist', 'aria-label': `Fix for ${finding.title}` });
    const panels = [];
    options.forEach((opt, i) => {
      const tabId = `${idBase}-tab-${i}`;
      const panelId = `${idBase}-fix-${i}`;
      const tab = el('button', {
        class: 'tab',
        type: 'button',
        role: 'tab',
        id: tabId,
        'aria-selected': i === 0 ? 'true' : 'false',
        'aria-controls': panelId,
        tabindex: i === 0 ? '0' : '-1',
        text: opt.label,
      });
      tablist.append(tab);

      const content = el('div', { class: 'fix-option', role: 'tabpanel', id: panelId, 'aria-labelledby': tabId, hidden: i !== 0 });
      content.append(el('span', { class: 'fix-print-label', text: opt.label }));
      if (opt.code) {
        const code = opt.code.split('{host}').join(host);
        const copy = el('button', { class: 'copy', type: 'button', text: 'Copy' });
        copy.addEventListener('click', () => copyText(code, copy));
        content.append(el('div', { class: 'code-wrap' }, [el('pre', { class: 'code' }, el('code', { text: code })), copy]));
      } else if (opt.note) {
        content.append(el('p', { class: 'fix-note', text: opt.note }));
      }
      panels.push(content);
    });

    const tabs = Array.from(tablist.children);
    function select(index) {
      tabs.forEach((t, i) => {
        t.setAttribute('aria-selected', i === index ? 'true' : 'false');
        t.tabIndex = i === index ? 0 : -1;
        panels[i].hidden = i !== index;
      });
      tabs[index].focus();
    }
    tabs.forEach((tab, i) => {
      tab.addEventListener('click', () => select(i));
      tab.addEventListener('keydown', (e) => {
        if (e.key === 'ArrowRight') { e.preventDefault(); select((i + 1) % tabs.length); }
        if (e.key === 'ArrowLeft') { e.preventDefault(); select((i - 1 + tabs.length) % tabs.length); }
      });
    });

    wrap.append(tablist, ...panels);
    return wrap;
  }

  function cookieTable(cookies) {
    const yesNo = (v) => el('td', { class: v ? 'yes' : 'no', text: v ? 'Yes' : 'No' });
    return el('table', { class: 'cookie-table' }, [
      el('thead', null, el('tr', null, ['Cookie', 'Secure', 'HttpOnly', 'SameSite'].map((h) => el('th', { scope: 'col', text: h })))),
      el('tbody', null, cookies.map((c) =>
        el('tr', null, [el('td', { text: c.name || '(no name)' }), yesNo(c.secure), yesNo(c.httpOnly), el('td', { class: c.sameSite ? 'yes' : 'no', text: c.sameSite || 'Not set' })])
      )),
    ]);
  }

  function findingItem(finding, host, idBase) {
    const panelId = `${idBase}-panel`;
    const toggle = el('button', { class: 'finding-toggle', type: 'button', 'aria-expanded': 'false', 'aria-controls': panelId }, [
      marker(finding.status),
      el('span', null, [
        el('span', { class: 'finding-title' }, [el('span', { class: 'visually-hidden', text: `${STATUS_WORDS[finding.status]}: ` }), finding.title]),
        el('span', { class: 'finding-summary', text: finding.summary }),
      ]),
      el('span', { class: 'finding-points', text: `${finding.points} / ${finding.max}` }),
      el('span', { class: 'chevron', 'aria-hidden': 'true' }),
    ]);

    const panel = el('div', { class: 'finding-panel', id: panelId, hidden: true }, [
      el('h4', { text: 'Why it matters' }),
      el('p', { text: finding.why }),
    ]);
    if (Array.isArray(finding.details) && finding.details.length) {
      panel.append(el('h4', { text: 'Cookies on this page' }), cookieTable(finding.details));
    } else if (typeof finding.details === 'string') {
      panel.append(el('h4', { text: 'Current value' }), el('p', { class: 'current-value', text: finding.details }));
    }
    if (finding.fixes) panel.append(fixBlock(finding, host, idBase));

    toggle.addEventListener('click', () => {
      const open = toggle.getAttribute('aria-expanded') === 'true';
      toggle.setAttribute('aria-expanded', open ? 'false' : 'true');
      panel.hidden = open;
    });

    return el('li', { class: `finding finding-${finding.status}` }, [toggle, panel]);
  }

  // Width is set through the CSSOM: inline style attributes would be blocked
  // by Headcheck's own Content-Security-Policy.
  function meter(pct) {
    const fill = el('span');
    fill.style.width = `${pct}%`;
    return el('div', { class: 'meter', 'aria-hidden': 'true' }, fill);
  }

  function categorySection(category, host) {
    const pct = category.max ? Math.round((category.points / category.max) * 100) : 0;
    const headingId = `cat-${category.id}`;
    return el('section', { class: 'category', 'aria-labelledby': headingId }, [
      el('div', { class: 'category-head' }, [
        el('h3', { id: headingId, text: category.title }),
        el('span', { class: 'category-score', text: `${category.points} of ${category.max} points` }),
      ]),
      el('p', { class: 'category-desc', text: category.description }),
      meter(pct),
      el('ul', { class: 'findings' }, category.findings.map((f) => findingItem(f, host, `${category.id}-${f.id}`))),
    ]);
  }

  function rawHeaders(headers) {
    const details = el('details', { class: 'raw' }, [
      el('summary', { text: `Response headers (${headers.length})` }),
      el('p', { class: 'raw-intro', text: 'Exactly what the server sent back. Security headers are marked in blue, headers that give away technology details in amber.' }),
    ]);
    const list = el('dl', { class: 'raw-list' });
    for (const h of headers) {
      list.append(el('div', { class: `raw-row is-${h.kind}` }, [el('dt', { text: h.name }), el('dd', { text: h.value })]));
    }
    details.append(list);
    return details;
  }

  function renderReport(data) {
    const host = data.finalHost || data.target;

    const copyLink = el('button', { class: 'button-quiet', type: 'button', text: 'Copy link to report' });
    copyLink.addEventListener('click', () => copyText(shareUrl(data.target), copyLink, 'Link copied'));
    const pdf = el('button', { class: 'button-quiet', type: 'button', text: 'Save as PDF' });
    pdf.addEventListener('click', () => window.print());
    const again = el('button', { class: 'button-quiet', type: 'button', text: 'Check another site' });
    again.addEventListener('click', () => {
      input.value = '';
      window.scrollTo({ top: 0, behavior: 'smooth' });
      input.focus({ preventScroll: true });
    });

    report.replaceChildren(
      el('div', { class: 'report-head' }, [
        el('div', null, [
          el('p', { class: 'report-kicker', text: `Security report, ${formatTime(data.scannedAt)}` }),
          el('h2', { class: 'report-host', id: 'report-host', text: data.target }),
          facts(data),
        ]),
        stamp(data),
      ]),
      el('div', { class: 'report-bar' }, [tally(data.counts), el('div', { class: 'actions' }, [copyLink, pdf, again])]),
      ...data.categories.map((c) => categorySection(c, host)),
      rawHeaders(data.headers || []),
      el('div', { class: 'report-foot' }, el('p', { text: 'Headcheck only reads what any visitor\'s browser receives. A good grade means the basics are in place; it isn\'t a full penetration test.' }))
    );
    report.hidden = false;
  }

  // ---------- Actions ----------
  function shareUrl(target) {
    const url = new URL(window.location.href);
    url.search = '';
    url.hash = '';
    url.searchParams.set('url', target);
    return url.toString();
  }

  async function copyText(text, buttonEl, doneLabel) {
    const original = buttonEl.textContent;
    try {
      await navigator.clipboard.writeText(text);
      buttonEl.textContent = doneLabel || 'Copied';
    } catch {
      buttonEl.textContent = 'Copy failed';
    }
    setTimeout(() => { buttonEl.textContent = original; }, 1600);
  }

  async function runScan(raw) {
    const target = cleanInput(raw);
    if (!target) {
      showError('Enter a website address, for example yourwebsite.com.');
      input.focus();
      return;
    }
    if (busy) return;
    busy = true;
    button.disabled = true;
    button.textContent = 'Checking…';
    showLoading(target);

    try {
      const response = await fetch(`/api/scan?url=${encodeURIComponent(target)}`, { headers: { Accept: 'application/json' } });
      let data = null;
      try { data = await response.json(); } catch { data = null; }
      if (!response.ok || !data || data.error) {
        showError((data && data.error && data.error.message) || 'The check couldn\'t be completed. Try again in a moment.');
        return;
      }
      status.replaceChildren();
      renderReport(data);
      history.replaceState(null, '', shareUrl(data.target));
      report.scrollIntoView({ behavior: window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' });
      document.getElementById('report-host').setAttribute('tabindex', '-1');
      document.getElementById('report-host').focus({ preventScroll: true });
    } catch {
      showError('Headcheck couldn\'t reach its own server. Check your connection and try again.');
    } finally {
      busy = false;
      button.disabled = false;
      button.textContent = 'Check website';
    }
  }

  form.addEventListener('submit', (e) => {
    e.preventDefault();
    runScan(input.value);
  });

  // Paste a full address and the https:// prefix is removed automatically.
  input.addEventListener('blur', () => { input.value = cleanInput(input.value); });

  // A shared link (?url=example.com) runs the check straight away.
  const shared = new URLSearchParams(window.location.search).get('url');
  if (shared) {
    input.value = cleanInput(shared);
    runScan(shared);
  }

})();
