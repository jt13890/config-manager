'use strict';
// All server data is inserted as text nodes, never as HTML.
const main = document.getElementById('main'), nav = document.getElementById('nav'), msg = document.getElementById('msg');
let token = sessionStorage.getItem('token');

function el(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) k.startsWith('on') ? e.addEventListener(k.slice(2), v) : e.setAttribute(k, v);
  for (const k of kids) e.append(k instanceof Node ? k : String(k ?? ''));
  return e;
}
async function api(method, path, body) {
  const headers = {};
  if (token) headers.Authorization = 'Bearer ' + token;
  if (body) headers['Content-Type'] = 'application/json';
  const r = await fetch(path, {method, headers, body: body && JSON.stringify(body)});
  const data = await r.json().catch(() => ({}));
  if (r.status === 401 && path !== '/api/login') { token = null; sessionStorage.clear(); login(); }
  if (!r.ok) throw new Error(data.error || r.statusText);
  return data;
}
const run = fn => async ev => { ev && ev.preventDefault(); msg.textContent = ''; try { await fn(ev); } catch (e) { msg.textContent = e.message; } };
const table = (head, rows) => el('table', null, el('tr', null, ...head.map(h => el('th', null, h))), ...rows.map(r => el('tr', null, ...r.map(c => el('td', null, c)))));
const button = (text, fn) => el('button', {type: 'button', onclick: run(fn)}, text);
const when = t => t ? new Date(t * 1000).toLocaleString() : 'never';
const field = (name, attrs) => el('input', {name, placeholder: name, 'aria-label': name, ...attrs});
const select = (name, values) => el('select', {name, 'aria-label': name}, ...values.map(v => el('option', null, v)));
function form(submit, fn, ...inputs) { return el('form', {onsubmit: run(async ev => fn(Object.fromEntries(new FormData(ev.target))))}, ...inputs, el('button', null, submit)); }
function show(...kids) { main.replaceChildren(...kids); }

function login() {
  nav.hidden = true;
  show(form('Sign in', async d => { token = (await api('POST', '/api/login', d)).token; sessionStorage.setItem('token', token); start(); },
    field('username', {autocomplete: 'username'}), field('password', {type: 'password', autocomplete: 'current-password'}), field('totp', {inputmode: 'numeric', placeholder: 'TOTP code, if enabled'})));
  run(async () => {
    const sso = await api('GET', '/api/oidc');
    if (sso.enabled && !token) main.append(el('p', null, el('a', {href: '/api/oidc/login'}, 'Sign in with ' + sso.name)));
  })();
}

const pages = {
  async Hosts() {
    const hosts = await api('GET', '/api/hosts');
    show(el('h2', null, 'Hosts'), table(['Host', 'Group', 'Last check-in', 'Agent', 'Last results', ''], hosts.map(h => [
      h.hostname + (h.revoked ? ' (revoked)' : ''), h.group, when(h.last_seen), h.report?.agent_version,
      Object.values(h.last_results || {}).map(r => r.service + ': ' + r.status).join(', '), button('Details', () => host(h.id))])));
  },
  async Configs() {
    const configs = await api('GET', '/api/configs');
    show(el('h2', null, 'Configs'), table(['Service', 'Path', 'Assigned to', 'Version', ''], configs.filter(c => !c.deleted).map(c => [
      c.service, c.path, c.scope + ' ' + c.target, c.latest, button('History', () => configHistory(c))])),
      el('h3', null, 'New version'), editor({}, ''));
  },
  async Deployments() {
    const d = await api('GET', '/api/deployments');
    show(el('h2', null, 'Deployments'), table(['Time', 'Host', 'Service', 'Status', 'Message'], d.map(x => [x.time, x.hostname, x.service, x.status, x.message])));
  },
  async Enroll() {
    const out = el('pre'), command = el('div');
    show(el('h2', null, 'Enrollment token'), form('Create token', async d => {
      const t = await api('POST', '/api/tokens', {group: d.group, ttl_seconds: Number(d.ttl) || 3600});
      out.textContent = `Token (shown once): ${t.token}\nCA fingerprint:     ${t.ca_fingerprint}\nServer:             ${t.server}\nExpires:            ${when(t.expires)}`;
      if (!t.install_command) {
        command.replaceChildren(el('p', null, 'No install command: ' + t.install_unavailable + '.'));
        return;
      }
      const text = el('textarea', {rows: 4, readonly: '', 'aria-label': 'install command'});
      text.value = t.install_command;
      command.replaceChildren(el('h3', null, 'Install the agent'), el('p', null, 'Paste into a root shell on the new host. It needs curl and openssl 3.'),
        text, button('Copy', async () => { text.select(); await navigator.clipboard.writeText(text.value); }));
    }, field('group'), field('ttl', {type: 'number', placeholder: 'lifetime in seconds (3600)'})), out, command);
  },
  async Secrets() {
    const s = await api('GET', '/api/secrets');
    show(el('h2', null, 'Secrets'), table(['Scope', 'Target', 'Name'], s.map(x => [x.scope, x.target, x.name])),
      form('Save (empty value deletes)', async d => { await api('PUT', '/api/secrets', d); pages.Secrets(); },
        select('scope', ['group', 'host']), field('target'), field('name'), field('value', {type: 'password', autocomplete: 'off'})));
  },
  async Audit() {
    const a = await api('GET', '/api/audit');
    show(el('h2', null, 'Audit log'), table(['Time', 'Who', 'Action', 'Target', 'Detail'], a.map(x => [x.time, x.actor, x.action, x.target, x.detail])));
  },
};

function editor(c, content) {
  const area = el('textarea', {name: 'content', rows: 18, 'aria-label': 'content'});
  area.value = content;
  const tpl = el('input', {type: 'checkbox', name: 'template'});
  tpl.checked = !!c.template;
  const service = select('service', ['haproxy', 'sssd']), scope = select('scope', ['group', 'host']);
  if (c.service) { service.value = c.service; scope.value = c.scope; }
  return form('Save new version', async d => {
    await api('POST', '/api/configs', {service: d.service, path: d.path, scope: d.scope, target: d.target, content: area.value.replace(/\n?$/, '\n'), template: tpl.checked, comment: d.comment});
    pages.Configs();
  }, service, field('path', {value: c.path || '/etc/haproxy/haproxy.cfg'}), scope, field('target', {value: c.target || ''}), el('label', null, tpl, ' template'), area, field('comment'));
}
async function configHistory(c) {
  const v = await api('GET', `/api/configs/${c.id}/versions`), out = el('pre');
  show(el('h2', null, `${c.path} (${c.scope} ${c.target})`), table(['Version', 'When', 'Who', 'Comment', ''], v.map(x => [x.number, x.time, x.author, x.comment, el('span', null,
    button('Diff with previous', async () => { out.textContent = x.number > 1 ? (await api('GET', `/api/configs/${c.id}/diff?from=${x.number - 1}&to=${x.number}`)).diff : x.content; }),
    button('Roll back to this', async () => { await api('POST', `/api/configs/${c.id}/rollback`, {version: x.number}); configHistory(c); }))])),
    out, el('h3', null, 'Edit'), editor({...c, template: v[0]?.template}, v[0]?.content || ''));
}
async function host(id) {
  const d = await api('GET', '/api/hosts/' + id), h = d.host;
  const body = el('textarea', {rows: 12, 'aria-label': 'host settings'});
  body.value = JSON.stringify({group: h.group, vars: h.vars || {}, drift_policy: h.drift_policy || '', dry_run: h.dry_run ?? null, health_tcp: h.health_tcp || {}, agent_version: h.agent_version || '', allow_downgrade: !!h.allow_downgrade, hold: !!h.hold}, null, 2);
  show(el('h2', null, h.hostname), el('p', null, `ID ${h.id}. Last check-in: ${when(h.last_seen)}.`),
    el('pre', null, JSON.stringify({report: h.report, last_results: h.last_results, desired: d.desired, render_errors: d.render_errors}, null, 2)),
    el('h3', null, 'Settings'), body,
    button('Save settings', async () => { await api('PUT', '/api/hosts/' + id, JSON.parse(body.value)); host(id); }),
    button('Revoke host', async () => { if (confirm('Revoke ' + h.hostname + '?')) { await api('POST', `/api/hosts/${id}/revoke`); host(id); } }));
}
function start() {
  if (!token) return login();
  nav.hidden = false;
  nav.replaceChildren(...Object.keys(pages).map(n => button(n, pages[n])), button('Sign out', async () => { await api('POST', '/api/logout'); token = null; sessionStorage.clear(); login(); }));
  run(pages.Hosts)();
}
const ssoErrors = {
  unavailable: 'The identity provider cannot be reached. Local sign-in still works.',
  expired: 'That sign-in expired or was not started in this browser. Try again.',
  provider: 'The identity provider did not sign you in.',
  failed: 'Single sign-on failed. The server log says why.',
  username: 'Your account has no usable username.',
  denied: 'This account may not sign in. Ask an administrator.',
  norole: 'None of your groups grants access.',
};
// Single sign-on comes back here with a note in the URL fragment.
async function boot() {
  const note = location.hash.slice(1);
  if (note) history.replaceState(null, '', location.pathname);
  if (note === 'oidc') {
    await run(async () => { token = (await api('POST', '/api/oidc/session', {})).token; sessionStorage.setItem('token', token); })();
  }
  start();
  if (note.startsWith('oidc-error=')) msg.textContent = ssoErrors[note.slice('oidc-error='.length)] || ssoErrors.failed;
}
boot();
