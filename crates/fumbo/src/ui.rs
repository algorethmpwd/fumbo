pub const INDEX_HTML: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Fumbo</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='14' fill='%23101418'/%3E%3Ctext x='14' y='46' font-family='monospace' font-size='40' font-weight='bold' fill='%237fd4ff'%3EF%3C/text%3E%3Ccircle cx='44' cy='42' r='9' fill='none' stroke='%23ff8c42' stroke-width='5'/%3E%3Cline x1='51' y1='49' x2='58' y2='56' stroke='%23ff8c42' stroke-width='5' stroke-linecap='round'/%3E%3C/svg%3E">
<style>
  body { background:#101418; color:#d7dee8; font-family:ui-monospace,Menlo,Consolas,monospace; margin:0; }
  header { background:#161c24; padding:10px 16px; display:flex; gap:12px; align-items:center; flex-wrap:wrap; }
  header h1 { font-size:18px; margin:0; color:#7fd4ff; }
  button { background:#1f6feb; color:#fff; border:0; padding:6px 12px; border-radius:6px; cursor:pointer; font-family:inherit; }
  button.off { background:#39424f; }
  button.tab { background:#232b36; }
  button.tab.active { background:#1f6feb; }
  input, select { background:#0d1117; color:#d7dee8; border:1px solid #39424f; padding:6px; border-radius:6px; font-family:inherit; }
  main { display:grid; grid-template-columns:1fr 1fr; gap:0; height:calc(100vh - 104px); }
  #list { overflow:auto; border-right:1px solid #2a333f; }
  table { width:100%; border-collapse:collapse; font-size:12px; }
  td, th { padding:5px 8px; text-align:left; border-bottom:1px solid #1e262f; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; max-width:220px; }
  tr.row { cursor:pointer; }
  tr.row:hover { background:#1a222d; }
  #detail { overflow:auto; padding:12px; }
  pre { background:#0d1117; padding:10px; border-radius:8px; overflow:auto; white-space:pre-wrap; word-break:break-all; font-size:12px; }
  .tag { color:#7fd4ff; }
  #interceptbar { background:#3a2b12; padding:8px 16px; display:none; }
  #tabs { background:#12181f; padding:8px 16px; display:flex; gap:8px; flex-wrap:wrap; align-items:center; }
  .sev-critical { color:#ff5c5c; font-weight:bold; }
  .sev-high { color:#ff8c42; font-weight:bold; }
  .sev-medium { color:#ffd166; }
  .sev-low { color:#8ecae6; }
  .sev-info { color:#9aa7b4; }
  .tree { font-size:12px; line-height:1.7; padding:10px; }
  .tree .host { color:#7fd4ff; font-weight:bold; }
  .tree .oos { color:#ff8c42; }
  .tree ul { list-style:none; margin:0; padding-left:18px; border-left:1px solid #2a333f; }
  .params { color:#9aa7b4; }
  .empty { padding:18px; color:#9aa7b4; line-height:1.6; }
  .loading { padding:18px; color:#7fd4ff; }
  button:disabled { opacity:.55; cursor:wait; }
  button:focus-visible, input:focus-visible, select:focus-visible, a:focus-visible { outline:2px solid #7fd4ff; outline-offset:2px; }
  header img.logo { width:26px; height:26px; border-radius:6px; }
  .kbd { background:#232b36; border:1px solid #39424f; border-radius:4px; padding:0 5px; }
</style>
</head>
<body>
<header>
  <img class="logo" alt="" src="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='14' fill='%23101418'/%3E%3Ctext x='14' y='46' font-family='monospace' font-size='40' font-weight='bold' fill='%237fd4ff'%3EF%3C/text%3E%3Ccircle cx='44' cy='42' r='9' fill='none' stroke='%23ff8c42' stroke-width='5'/%3E%3Cline x1='51' y1='49' x2='58' y2='56' stroke='%23ff8c42' stroke-width='5' stroke-linecap='round'/%3E%3C/svg%3E"><h1>Fumbo</h1>
  <span id="scope"></span>
  <input id="seed" placeholder="crawl seed URL https://target/" size="34">
  <button id="crawl">Crawl + passive</button>
  <button id="scanactive">Active scan (budget 100)</button>
  <button id="intercept" class="off">Intercept: off</button>
  <a href="/ca.pem" style="color:#7fd4ff">CA cert</a>
  <span id="statusline" role="status" aria-live="polite"></span>
</header>
<div id="tabs">
  <button class="tab active" data-tab="history">History</button>
  <button class="tab" data-tab="sitemap">Site map</button>
  <button class="tab" data-tab="issues">Issues <span id="issuecount"></span></button>
  <button class="tab" data-tab="organizer">Organizer</button>
  <button class="tab" data-tab="intercept">Intercept <span id="pendingcount"></span></button>
  <button class="tab" data-tab="oast">OAST <span id="oastcount"></span></button>
  <button class="tab" data-tab="api">API import</button>
  <button class="tab" data-tab="report">Report</button>
  <button class="tab" data-tab="hunt">Hunt <span id="huntcount"></span></button>
  <button class="tab" data-tab="logger">Logger</button>
  <button class="tab" data-tab="search">Search</button>
  <button class="tab" data-tab="labs">Labs</button>
  <button class="tab" data-tab="graph">Graph</button>
  <button class="tab" data-tab="phone">Phone</button>
  <button class="tab" data-tab="more">More</button>
  <input id="search" placeholder="search history">
  <select id="severity">
    <option value="">all severities</option>
    <option>critical</option><option>high</option><option>medium</option>
    <option>low</option><option>info</option>
  </select>
  <button id="refresh">Refresh</button>
</div>
<div id="interceptbar"></div>
<main>
  <div id="list"></div>
  <div id="detail"><p>Select an item. Fumbo solves web app mysteries: intercept, crawl, scan, replay, fuzz, and let your own AI help find bugs.</p></div>
</main>
<script>
const list = document.getElementById('list');
const detail = document.getElementById('detail');
let tab = ['history','sitemap','issues','organizer','intercept','oast','api','report','hunt','logger','search','labs','graph','phone','more'].includes(location.hash.slice(1)) ? location.hash.slice(1) : 'history';
document.querySelectorAll('button.tab').forEach(x => x.className = 'tab' + (x.dataset.tab === tab ? ' active' : ''));
let interceptOn = false;
function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));}
async function load(){
  if (!list.innerHTML) list.innerHTML = '<div class="loading">Loading...</div>';
  const st = await (await fetch('/api/status')).json();
  document.getElementById('scope').textContent = 'Scope: ' + (st.scope.length ? st.scope.join(', ') : '(empty - proxy intercepts all, active tools refuse)');
  interceptOn = st.intercept;
  const btn = document.getElementById('intercept');
  btn.textContent = 'Intercept: ' + (interceptOn ? 'on' : 'off');
  btn.className = interceptOn ? '' : 'off';
  const pending = await (await fetch('/api/intercept/pending')).json();
  document.getElementById('pendingcount').textContent = pending.length ? '(' + pending.length + ' held)' : '';
  const bar = document.getElementById('interceptbar');
  if (pending.length && tab !== 'intercept') {
    bar.style.display = 'block';
    bar.textContent = pending.length + ' request(s) held by intercept. Open the Intercept tab.';
  } else { bar.style.display = 'none'; }
  const oast = await (await fetch('/api/oast')).json();
  document.getElementById('oastcount').textContent = oast.interactions.length ? '(' + oast.interactions.length + ')' : '';
  const issues = await (await fetch('/api/issues?limit=500')).json();
  document.getElementById('issuecount').textContent = issues.length ? '(' + issues.length + ')' : '';
  if (tab === 'history') return loadHistory();
  if (tab === 'sitemap') return loadSitemap();
  if (tab === 'issues') return loadIssues(issues);
  if (tab === 'organizer') return loadOrganizer();
  if (tab === 'intercept') return loadIntercept(pending);
  if (tab === 'oast') return loadOast();
  if (tab === 'api') return loadApi();
  if (tab === 'report') return loadReport();
  if (tab === 'hunt') return loadHunt();
  if (tab === 'logger') return loadLogger();
  if (tab === 'search') return loadSearch();
  if (tab === 'labs') return loadLabs();
  if (tab === 'graph') return loadGraph();
  if (tab === 'phone') return loadPhone();
  if (tab === 'more') return loadMore();
}
async function loadHistory(){
  const q = document.getElementById('search').value;
  const data = await (await fetch('/api/history?limit=200' + (q ? '&text=' + encodeURIComponent(q) : ''))).json();
  if (!data.length) { list.innerHTML = '<div class="empty">No history yet. Point your browser proxy at 127.0.0.1:8080, trust the CA cert, and browse an in-scope target, or crawl a seed above.</div>'; return; }
  list.innerHTML = '<table><thead><tr><th>#</th><th>Method</th><th>Host</th><th>Path</th><th>Status</th><th>Source</th></tr></thead><tbody>' +
    data.map(e => `<tr class="row" data-id="${e.id}"><td>${e.id}</td><td>${esc(e.method)}</td><td>${esc(e.host)}</td><td>${esc(e.path)}</td><td>${esc(e.status)}</td><td>${esc(e.source)}</td></tr>`).join('') +
    '</tbody></table>';
  list.querySelectorAll('tr.row').forEach(tr => tr.onclick = () => showHistory(tr.dataset.id));
}
async function showHistory(id){
  const e = await (await fetch('/api/history/' + id)).json();
  detail.innerHTML = `<h3>#${e.id} ${esc(e.method)} ${esc(e.scheme)}://${esc(e.host)}:${e.port}${esc(e.path)}</h3>
    <p>Status <span class="tag">${esc(e.status)}</span> - ${e.duration_ms} ms - source ${esc(e.source)}</p>
    <h4>Request</h4><pre>${esc(e.req_head)}\n${esc(e.req_body)}</pre>
    <h4>Response</h4><pre>${esc(e.resp_head)}\n${esc(e.resp_body)}</pre>
    <button onclick="organize(${e.id})">Save to Organizer</button>
    <button onclick="inspectEntry(${e.id})">Inspector</button>
    <button onclick="ai(${e.id},'explain')">AI explain (BYOK)</button>
    <button onclick="ai(${e.id},'suggest')">AI suggest tests (BYOK)</button>
    <pre id="aiout"></pre>`;
}
function treeHtml(node){
  const eps = (node.endpoints || []).map(e =>
    ` <span class="tag">${esc(e.method)}</span> ${esc(e.status)}${e.params && e.params.length ? ' <span class="params">?'+e.params.map(esc).join('&amp;')+'</span>' : ''}${e.in_scope ? '' : ' <span class="oos">out of scope</span>'}`).join('');
  const kids = (node.children || []).map(c => `<li>/${esc(c.name)}${treeHtml(c)}</li>`).join('');
  return eps + (kids ? `<ul>${kids}</ul>` : '');
}
async function loadSitemap(){
  const data = await (await fetch('/api/sitemap')).json();
  if (!data.hosts.length) { list.innerHTML = '<div class="empty">No site map yet. Crawl a seed or proxy some traffic.</div>'; return; }
  list.innerHTML = '<div class="tree">' + data.hosts.map(h =>
    `<div><span class="host">${esc(h.host)}</span> ${h.endpoint_count} endpoints ${h.in_scope ? '' : '<span class="oos">out of scope</span>'}${treeHtml(h.tree)}</div>`
  ).join('') + '</div>';
  detail.innerHTML = '<h3>Site map</h3><p>Hosts, paths, methods, parameters and statuses from crawl plus history.</p><button onclick="aiSitemap()">AI suggest tests from site map (BYOK)</button><pre id="aiout"></pre>';
}
async function loadIssues(all){
  const sev = document.getElementById('severity').value;
  const data = sev ? all.filter(f => f.severity === sev) : all;
  if (!data.length) { list.innerHTML = '<div class="empty">No issues yet. Crawl, then passive and active checks fill this in.</div>'; return; }
  list.innerHTML = '<table><thead><tr><th>#</th><th>Severity</th><th>Issue</th><th>Host</th><th>Path</th><th>Param</th></tr></thead><tbody>' +
    data.map(f => `<tr class="row" data-id="${f.id}"><td>${f.id}</td><td class="sev-${esc(f.severity)}">${esc(f.severity)}</td><td>${esc(f.title)}</td><td>${esc(f.host)}</td><td>${esc(f.path)}</td><td>${esc(f.param)}</td></tr>`).join('') +
    '</tbody></table>';
  list.querySelectorAll('tr.row').forEach(tr => tr.onclick = () => showIssue(tr.dataset.id));
}
async function showIssue(id){
  const f = await (await fetch('/api/issues/' + id)).json();
  detail.innerHTML = `<h3 class="sev-${esc(f.severity)}">#${f.id} ${esc(f.title)}</h3>
    <p>${esc(f.severity)} severity, ${esc(f.confidence)} confidence, ${esc(f.cwe)}, source ${esc(f.source)}, seen ${f.count}x</p>
    <p>${esc(f.host)}${esc(f.path)} param <span class="tag">${esc(f.param)}</span> - history #${f.history_id}</p>
    <h4>Evidence</h4><pre>${esc(f.evidence)}</pre>
    <h4>Fix</h4><p>${esc(f.remediation)}</p>
    ${f.history_id ? `<button onclick="showHistory(${f.history_id})">Open evidence history #${f.history_id}</button>` : ''}
    <button onclick="aiTriage(${f.id})">AI triage (BYOK)</button>
    <a style="color:#7fd4ff" href="/api/report/bounty?issue=${f.id}&platform=hackerone" target="_blank">HackerOne report</a>
    <a style="color:#7fd4ff" href="/api/report/bounty?issue=${f.id}&platform=bugcrowd" target="_blank">Bugcrowd report</a>
    <button class="off" onclick="markFp(${f.id})">Mark false positive</button>
    <h4>Team comments</h4><div id="comments">loading...</div>
    <input id="commentbody" placeholder="comment" size="34">
    <input id="commentassignee" placeholder="assignee" size="14">
    <button onclick="addComment(${f.id})">Add comment</button>
    <pre id="aiout"></pre>`;
  loadComments(f.id);
}
async function loadOrganizer(){
  const data = await (await fetch('/api/organizer')).json();
  list.innerHTML = '<div class="tree">' +
    (data.collections.length ? data.collections.map(c => `<div><span class="host">${esc(c.name)}</span> ${c.item_count} items</div>`).join('') : 'No collections yet. Save a history item.') +
    '</div><table><thead><tr><th>Collection</th><th>History</th><th>Request</th><th>Status</th><th>Note</th><th>Tags</th></tr></thead><tbody>' +
    data.items.map(i => `<tr class="row" data-id="${i.history_id}"><td>${esc(i.collection)}</td><td>#${i.history_id}</td><td>${esc(i.method)} ${esc(i.host)}${esc(i.path)}</td><td>${esc(i.status)}</td><td>${esc(i.note)}</td><td>${esc(i.tags)}</td></tr>`).join('') +
    '</tbody></table>';
  list.querySelectorAll('tr.row').forEach(tr => tr.onclick = () => showHistory(tr.dataset.id));
}
async function loadIntercept(pending){
  if (!pending.length) { list.innerHTML = '<div class="empty">Intercept is ' + (interceptOn ? 'on, nothing held right now. Browse an in-scope target and requests will pause here. Keys: <span class="kbd">f</span> forward, <span class="kbd">d</span> drop.' : 'off. Turn it on in the header to hold requests.') + '</div>'; return; }
  list.innerHTML = pending.map(p =>
    `<div class="tree">Held #${p.id}: ${esc(p.method)} ${esc(p.scheme)}://${esc(p.host)}${esc(p.path)}
     <button onclick="decide(${p.id},'forward')">Forward (f)</button>
     <button class="off" onclick="decide(${p.id},'drop')">Drop (d)</button>
     <pre>${esc(p.raw)}</pre></div>`).join('');
}

async function loadOast(){
  const data = await (await fetch('/api/oast')).json();
  document.getElementById('oastcount').textContent = data.interactions.length ? '(' + data.interactions.length + ')' : '';
  list.innerHTML = '<div class="tree"><button onclick="mintToken()">Mint callback token</button> <span id="tokenout"></span>' +
    '<p>Run listeners with: fumbo serve --oast-http 127.0.0.1:18080 --oast-dns 127.0.0.1:15353, or fumbo oast serve on a VPS with your domain.</p></div>' +
    '<table><thead><tr><th>#</th><th>Protocol</th><th>Token</th><th>From</th><th>Detail</th></tr></thead><tbody>' +
    data.interactions.map(i => `<tr><td>${i.id}</td><td>${esc(i.protocol)}</td><td>${esc(i.token)}</td><td>${esc(i.source_ip)}</td><td>${esc(String(i.detail).split('\n')[0])}</td></tr>`).join('') +
    '</tbody></table>';
  detail.innerHTML = '<h3>OAST interactions</h3><p>Out-of-band callbacks from SSRF, XXE and blind checks. A callback proves the target fetched your URL.</p>';
}
async function mintToken(){
  const data = await (await fetch('/api/oast/token', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({note:'ui'})})).json();
  document.getElementById('tokenout').textContent = data.token || data.error;
}
function loadApi(){
  list.innerHTML = `<div class="tree">
    <p>Paste an OpenAPI 3 JSON/YAML, Postman collection, or WSDL. Import builds site map entries; sending is scope-gated and budget-capped.</p>
    <textarea id="apispec" rows="16" style="width:96%;background:#0d1117;color:#d7dee8;border:1px solid #39424f;border-radius:6px" placeholder="{\"openapi\":\"3.0.0\", ...}"></textarea><br>
    <input id="apibase" placeholder="base URL override (optional)" size="34">
    <label><input type="checkbox" id="apisend"> send requests</label>
    <button onclick="importApi()">Import API</button>
    <pre id="apiout"></pre></div>`;
  detail.innerHTML = '<h3>API import</h3><p>GraphQL: fumbo graphql &lt;url&gt; --budget 10. Param mining: fumbo param-mine &lt;url&gt; --budget 80.</p>';
}
async function importApi(){
  const out = document.getElementById('apiout');
  out.textContent = 'importing...';
  const res = await fetch('/api/import-api', {method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({text: document.getElementById('apispec').value,
      base: document.getElementById('apibase').value || null,
      send: document.getElementById('apisend').checked, budget: 100})});
  const data = await res.json();
  out.textContent = data.error || ('imported ' + data.imported + ', sent ' + data.sent + ', skipped ' + data.skipped_out_of_scope + '\n' +
    data.requests.map(r => r.method + ' ' + r.url).join('\n'));
}
async function loadReport(){
  const oast = await (await fetch('/api/oast')).json();
  document.getElementById('oastcount').textContent = oast.interactions.length ? '(' + oast.interactions.length + ')' : '';
  const issues = await (await fetch('/api/issues?limit=500')).json();
  const counts = {};
  issues.forEach(f => counts[f.severity] = (counts[f.severity] || 0) + 1);
  list.innerHTML = '<div class="tree"><h3>Report</h3><p>' + issues.length + ' findings: ' +
    ['critical','high','medium','low','info'].map(s => s + ' ' + (counts[s] || 0)).join(', ') + '</p>' +
    '<p><a style="color:#7fd4ff" href="/api/report?format=html" target="_blank">HTML report</a> - ' +
    '<a style="color:#7fd4ff" href="/api/report?format=markdown" target="_blank">Markdown</a> - ' +
    '<a style="color:#7fd4ff" href="/api/report?format=json" target="_blank">JSON</a></p>' +
    '<button onclick="aiHunt()">AI hunt suggestions (BYOK, suggestions only)</button><pre id="aiout"></pre></div>';
  detail.innerHTML = '<h3>Reporting</h3><p>Reports include severity summary, evidence and history ids. CLI: fumbo report --format html --out report.html</p>';
}
async function aiHunt(){
  const out = document.getElementById('aiout');
  out.textContent = 'Asking your AI provider with redacted issues and site map...';
  const res = await fetch('/api/ai/hunt-suggest', {method:'POST', headers:{'Content-Type':'application/json'}, body: '{}'});
  const data = await res.json();
  out.textContent = data.result || data.error || JSON.stringify(data);
}

async function inspectEntry(id){
  const data = await (await fetch('/api/inspect/' + id)).json();
  const params = (data.query_params || []).concat(data.body_params || []);
  detail.innerHTML = '<h3>Inspector #' + id + '</h3>' +
    params.map(p => `<div>${esc(p.name)} <input id="insp-${esc(p.name)}" value="${esc(p.value)}" size="30"></div>`).join('') +
    (params.length ? `<button onclick="inspectEdit(${id}, false)">Preview modified request</button> <button onclick="inspectEdit(${id}, true)">Send modified (scope-gated)</button>` : '<p>No editable params.</p>') +
    '<pre>' + esc(JSON.stringify(data, null, 2)) + '</pre><pre id="inspout"></pre>';
  window.__inspParams = params.map(p => p.name);
}
async function inspectEdit(id, send){
  const params = {};
  (window.__inspParams || []).forEach(name => { params[name] = document.getElementById('insp-' + name).value; });
  const res = await fetch('/api/inspect/edit', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({history_id:id, params:params, send:send})});
  const data = await res.json();
  document.getElementById('inspout').textContent = data.error || (data.raw + (data.sent ? '\n--- response ' + data.status + ' history #' + data.history_id + ' ---\n' + data.response_head + data.response_body : ''));
}
async function loadLogger(){
  const data = await (await fetch('/api/logger?limit=200')).json();
  if (!data.length) { list.innerHTML = '<div class="empty">No tool traffic yet. Proxy, crawl, scan or replay something first.</div>'; return; }
  list.innerHTML = '<table><thead><tr><th>#</th><th>Source</th><th>Method</th><th>Host</th><th>Path</th><th>Status</th><th>ms</th></tr></thead><tbody>' +
    data.map(e => `<tr class="row" data-id="${e.id}"><td>${e.id}</td><td>${esc(e.source)}</td><td>${esc(e.method)}</td><td>${esc(e.host)}</td><td>${esc(e.path)}</td><td>${esc(e.status)}</td><td>${e.duration_ms}</td></tr>`).join('') +
    '</tbody></table>';
  list.querySelectorAll('tr.row').forEach(tr => tr.onclick = () => showHistory(tr.dataset.id));
  detail.innerHTML = '<h3>Logger</h3><p>All tool traffic with source tags: proxy, crawler, scanner-active, repeater, intruder, session, browser-crawl and imports.</p>';
}
async function loadSearch(){
  const saved = await (await fetch('/api/searches')).json();
  list.innerHTML = `<div class="tree"><h3>Locator search</h3>
    <input id="locatorq" placeholder="search history, issues, site map" size="40">
    <button onclick="runSearch()">Search</button>
    <button onclick="saveSearch()">Save search</button>
    <p>Saved: ${saved.map(x => esc(x.name) + ' (' + esc(x.query) + ')').join(', ') || 'none'}</p>
    <div id="searchout"></div></div>`;
  detail.innerHTML = '<h3>Search</h3><p>One query across captured traffic, findings and the site map, with match context.</p>';
}
async function runSearch(){
  const q = document.getElementById('locatorq').value;
  const data = await (await fetch('/api/search?q=' + encodeURIComponent(q))).json();
  const out = document.getElementById('searchout');
  out.innerHTML = '<h4>History (' + data.history.length + ')</h4>' +
    data.history.map(h => `<div>#${h.id} ${esc(h.method)} ${esc(h.host)}${esc(h.path)} ${esc(h.status)} in ${esc(h.matched_in)}: ${esc(h.snippet)}</div>`).join('') +
    '<h4>Issues (' + data.issues.length + ')</h4>' +
    data.issues.map(f => `<div class="sev-${esc(f.severity)}">#${f.id} ${esc(f.title)} ${esc(f.host)}${esc(f.path)}</div>`).join('') +
    '<h4>Site map (' + data.sitemap.length + ')</h4>' +
    data.sitemap.map(e => `<div>${esc(e.method)} ${esc(e.host)}${esc(e.path)} ?${(e.params || []).map(esc).join('&')}</div>`).join('');
}
async function saveSearch(){
  const q = document.getElementById('locatorq').value;
  const name = prompt('Name for this search', q);
  if (!name) return;
  await fetch('/api/searches', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({name:name, query:q})});
  loadSearch();
}
async function loadHunt(){
  const hunts = await (await fetch('/api/hunt')).json();
  let html = `<div class="tree"><h3>Agent hunt mode</h3>
    <p>Deterministic planner ranks attacks from site map, params, tech and brain history. AI or any agent can add proposals. Nothing active is sent without your approval. Budget and audit log enforced.</p>
    <input id="huntgoal" placeholder="goal, for example find auth bugs on target" size="44">
    <input id="huntbudget" type="number" value="200" style="width:80px">
    <button onclick="startHunt()">Start hunt</button></div>`;
  for (const h of hunts) {
    const status = await (await fetch('/api/hunt/' + h.id)).json();
    html += `<div class="tree"><span class="host">Hunt #${h.id}</span> [${esc(h.status)}] spent ${h.spent}/${h.budget} - ${esc(h.goal)}
      <button onclick="planHunt(${h.id})">Plan ranked attacks</button>
      <button onclick="runHunt(${h.id})">Run top 1 approved</button>
      <button onclick="proposeAi(${h.id})">AI propose (BYOK)</button>
      <button class="off" onclick="killHunt(${h.id})">Kill switch</button>`;
    for (const p of status.proposals) {
      html += `<div>#${p.id} [${esc(p.status)}] ${esc(p.title)} - ${esc(p.url)} checks=${esc(p.checks.join(','))} budget=${p.budget}` +
        (p.status === 'pending'
          ? ` <button onclick="approveProposal(${p.id})">Approve and run</button> <button class="off" onclick="rejectProposal(${p.id})">Reject</button>`
          : '') +
        (p.result ? `<div>${esc(p.result)}</div>` : '') + '</div>';
    }
    html += '</div>';
  }
  html += await loadBrain();
  list.innerHTML = html;
  const pending = hunts.length;
  document.getElementById('huntcount').textContent = pending ? '(' + pending + ')' : '';
  detail.innerHTML = '<h3>Hunt approval queue</h3><p>Every proposal, approval, rejection and run is in the audit log: fumbo hunt audit. MCP tools: hunt_start, hunt_propose, hunt_status, hunt_approve, hunt_kill.</p><pre id="huntout"></pre>';
}
async function startHunt(){
  const goal = document.getElementById('huntgoal').value;
  const budget = parseInt(document.getElementById('huntbudget').value || '200', 10);
  await fetch('/api/hunt', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({goal:goal, budget:budget})});
  loadHunt();
}
async function proposeAi(id){
  const res = await fetch('/api/hunt/propose-ai', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({hunt_id:id})});
  const data = await res.json();
  document.getElementById('huntout').textContent = data.error || ('queued proposals ' + data.proposal_ids.join(', '));
  loadHunt();
}
async function approveProposal(id){
  document.getElementById('huntout').textContent = 'running approved proposal...';
  const res = await fetch('/api/hunt/approve', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({proposal_id:id})});
  const data = await res.json();
  document.getElementById('huntout').textContent = data.error || ('sent ' + data.requests_sent + ', findings ' + data.findings.length);
  loadHunt();
}
async function rejectProposal(id){
  await fetch('/api/hunt/reject', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({proposal_id:id})});
  loadHunt();
}
async function killHunt(id){
  await fetch('/api/hunt/kill', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({hunt_id:id})});
  loadHunt();
}
async function organize(id){
  const note = prompt('Note for Organizer (collection: interesting)', '');
  if (note === null) return;
  await fetch('/api/organizer', {method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({collection:'interesting', history_id:id, note:note})});
  document.getElementById('statusline').textContent = 'saved to Organizer';
}
async function ai(id, kind){
  const out = document.getElementById('aiout');
  out.textContent = 'Asking your AI provider with redacted traffic...';
  const res = await fetch('/api/ai/' + kind, {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({history_id:id})});
  const data = await res.json();
  out.textContent = data.result || data.error || JSON.stringify(data);
}
async function aiTriage(id){
  const out = document.getElementById('aiout');
  out.textContent = 'Asking your AI provider with redacted evidence...';
  const res = await fetch('/api/ai/triage', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({issue_id:id})});
  const data = await res.json();
  out.textContent = data.result || data.error || JSON.stringify(data);
}
async function aiSitemap(){
  const out = document.getElementById('aiout');
  out.textContent = 'Asking your AI provider with the redacted site map...';
  const res = await fetch('/api/ai/suggest-sitemap', {method:'POST', headers:{'Content-Type':'application/json'}, body: '{}'});
  const data = await res.json();
  out.textContent = data.result || data.error || JSON.stringify(data);
}
async function decide(id, action){
  await fetch('/api/intercept/' + id + '/' + action, {method:'POST'});
  load();
}
document.querySelectorAll('button.tab').forEach(b => b.onclick = () => {
  tab = b.dataset.tab;
  document.querySelectorAll('button.tab').forEach(x => x.className = 'tab' + (x === b ? ' active' : ''));
  load();
});
document.getElementById('refresh').onclick = load;
document.getElementById('search').oninput = () => { if (tab === 'history') loadHistory(); };
document.getElementById('severity').onchange = load;
document.getElementById('intercept').onclick = async () => {
  await fetch('/api/intercept', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({on: !interceptOn})});
  load();
};
document.getElementById('crawl').onclick = async (ev) => { await busy(ev.currentTarget, 'Crawling...', async () => {
  const seed = document.getElementById('seed').value.trim();
  if (!seed) { alert('Enter a seed URL first. Scope must include its host.'); return; }
  document.getElementById('statusline').textContent = 'crawling...';
  const res = await fetch('/api/crawl', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({seeds:[seed]})});
  const data = await res.json();
  document.getElementById('statusline').textContent = data.error || ('crawled ' + data.crawl.fetched + ' pages, ' + (data.passive ? data.passive.total_findings : '?') + ' issues');
  tab = 'issues';
  document.querySelectorAll('button.tab').forEach(x => x.className = 'tab' + (x.dataset.tab === 'issues' ? ' active' : ''));
  load();
  }); };
document.getElementById('scanactive').onclick = async (ev) => { await busy(ev.currentTarget, 'Scanning...', async () => {
  document.getElementById('statusline').textContent = 'active scanning (budget 100)...';
  const res = await fetch('/api/scan-active', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({budget:100})});
  const data = await res.json();
  document.getElementById('statusline').textContent = data.error || ('sent ' + data.requests_sent + ' requests, ' + data.findings.length + ' verified findings');
  tab = 'issues';
  document.querySelectorAll('button.tab').forEach(x => x.className = 'tab' + (x.dataset.tab === 'issues' ? ' active' : ''));
  load();
  }); };
document.addEventListener('keydown', async (e) => {
  if (e.target.matches('input, textarea, select') || e.metaKey || e.ctrlKey || e.altKey) return;
  if (tab !== 'intercept') return;
  if (e.key !== 'f' && e.key !== 'd') return;
  const pending = await (await fetch('/api/intercept/pending')).json();
  if (!pending.length) return;
  document.getElementById('statusline').textContent = (e.key === 'f' ? 'forwarding' : 'dropping') + ' held #' + pending[0].id;
  decide(pending[0].id, e.key === 'f' ? 'forward' : 'drop');
});

async function loadLabs(){
  const data = await (await fetch('/api/labs')).json();
  let html = '<div class="tree"><h3>Built-in labs (localhost only)</h3><p>Intentionally vulnerable practice targets served by Fumbo itself. Start one, crawl it, active scan, then check the score.</p></div>';
  for (const lab of data.labs) {
    const score = await (await fetch('/api/labs/score?id=' + lab.id)).json();
    html += `<div class="tree"><span class="host">${esc(lab.name)}</span> ${esc(lab.description)}<br>` +
      `expected: ${lab.expected.map(esc).join(', ')}<br>` +
      (lab.running_url ? `running: <a style="color:#7fd4ff" href="${esc(lab.running_url)}" target="_blank">${esc(lab.running_url)}</a> ` : '') +
      `<button onclick="startLab('${lab.id}')">Start lab</button> ` +
      (lab.running_url ? `<button onclick="crawlLab('${esc(lab.running_url)}')">Crawl + passive</button> <button class="off" onclick="resetLab('${lab.id}')">Reset</button>` : '') +
      `<br>score: <b>${score.score_percent}%</b> found ${score.found.map(esc).join(', ') || 'none'}; missing ${score.missing.map(esc).join(', ') || 'none'}</div>`;
  }
  list.innerHTML = html;
  detail.innerHTML = '<h3>Labs</h3><p>CLI: fumbo lab list, fumbo lab serve shop, fumbo lab score shop. Labs bind 127.0.0.1 only and refuse networks.</p><pre id="labout"></pre>';
}
async function startLab(id){
  const res = await fetch('/api/labs/start', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({id:id})});
  const data = await res.json();
  document.getElementById('statusline').textContent = data.error || ('lab ' + id + ' at ' + data.url);
  loadLabs();
}
async function resetLab(id){
  await fetch('/api/labs/reset', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({id:id})});
  document.getElementById('statusline').textContent = 'lab ' + id + ' reset';
  loadLabs();
}
async function crawlLab(url){
  document.getElementById('statusline').textContent = 'crawling lab...';
  const res = await fetch('/api/crawl', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({seeds:[url]})});
  const data = await res.json();
  document.getElementById('statusline').textContent = data.error || ('crawled ' + data.crawl.fetched + ' pages, now Active scan');
  loadLabs();
}
async function loadGraph(){
  const data = await (await fetch('/api/graph')).json();
  if (!data.nodes.length) { list.innerHTML = '<div class="empty">No graph yet. Crawl a target or start a lab first.</div>'; return; }
  const cols = {host:64, page:196, param:330, finding:486};
  const colors = {host:'#7fd4ff', page:'#8ecae6', param:'#ffd166', finding:'#ff8c42'};
  const sevColors = {critical:'#ff5c5c', high:'#ff8c42', medium:'#ffd166', low:'#8ecae6', info:'#9aa7b4'};
  const byKind = {host:[], page:[], param:[], finding:[]};
  data.nodes.forEach(n => (byKind[n.kind] || byKind.page).push(n));
  const pos = {};
  const rowH = 34;
  const height = Math.max(320, Math.max(...Object.values(byKind).map(a => a.length)) * rowH + 60);
  for (const kind of Object.keys(byKind)) {
    byKind[kind].forEach((n, i) => { pos[n.id] = {x: cols[kind], y: 50 + i * rowH}; });
  }
  let svg = `<svg width="640" height="${height}" style="background:#0d1117;border-radius:8px">`;
  for (const kind of Object.keys(cols)) {
    svg += `<text x="${cols[kind]}" y="24" fill="#9aa7b4" font-size="12" text-anchor="middle">${kind}s</text>`;
  }
  for (const e of data.edges) {
    const a = pos[e.from], b = pos[e.to];
    if (!a || !b) continue;
    const dash = e.kind === 'links-to' ? ' stroke-dasharray="4 3"' : '';
    svg += `<line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="#39424f" stroke-width="1"${dash}><title>${esc(e.kind)}</title></line>`;
  }
  for (const n of data.nodes) {
    const p = pos[n.id];
    const fill = n.kind === 'finding' ? (sevColors[n.severity] || colors.finding) : colors[n.kind];
    const label = n.label.length > 17 ? n.label.slice(0, 17) + '..' : n.label;
    svg += `<g class="gnode" data-id="${esc(n.id)}" style="cursor:pointer"><circle cx="${p.x}" cy="${p.y}" r="7" fill="${fill}"><title>${esc(n.detail)}</title></circle>` +
      `<text x="${p.x + 11}" y="${p.y + 4}" fill="#d7dee8" font-size="11">${esc(label)}</text></g>`;
  }
  svg += '</svg>';
  list.innerHTML = '<div class="tree"><h3>Attack graph</h3><p>' + data.nodes.length + ' nodes, ' + data.edges.length + ' edges. Dashed lines are page links. Click a node for detail.</p>' + svg + '</div>';
  const byId = {};
  data.nodes.forEach(n => byId[n.id] = n);
  list.querySelectorAll('.gnode').forEach(g => g.onclick = () => {
    const n = byId[g.dataset.id];
    detail.innerHTML = `<h3>${esc(n.kind)}: ${esc(n.label)}</h3><p>${esc(n.detail)}</p>` +
      (n.severity ? `<p class="sev-${esc(n.severity)}">${esc(n.severity)}</p>` : '');
  });
  detail.innerHTML = '<h3>Attack graph</h3><p>Hosts to pages to params to findings, severity colored. Export: fumbo graph --out graph.json</p>';
}
async function loadPhone(){
  const data = await (await fetch('/api/phone')).json();
  if (data.error) {
    list.innerHTML = '<div class="empty">' + esc(data.error) + '<br>CLI: fumbo phone --host YOUR-LAN-IP</div>';
    return;
  }
  list.innerHTML = `<div class="tree"><h3>Phone proxy setup</h3>
    <p>Scan with your phone camera (same Wi-Fi):</p>
    <div style="background:#fff;display:inline-block;padding:10px;border-radius:8px">${data.qr_svg}</div>
    <p>Setup page: <a style="color:#7fd4ff" href="${esc(data.setup_url)}">${esc(data.setup_url)}</a></p>
    <p>Phone proxy: <b>${esc(data.proxy_host)}:${data.proxy_port}</b></p>
    ${data.warnings.map(w => '<p>' + esc(w) + '</p>').join('')}
    </div>`;
  detail.innerHTML = '<h3>Phone</h3><p>The setup page serves the CA download plus Android and iOS steps. Fumbo never binds 0.0.0.0 by itself; use the explicit serve flags in the warnings.</p>';
}
async function planHunt(id){
  document.getElementById('huntout').textContent = 'planning ranked proposals...';
  const res = await fetch('/api/hunt/plan', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({hunt_id:id, max_proposals:10})});
  const data = await res.json();
  document.getElementById('huntout').textContent = data.error || ('queued ' + data.proposals.length + ' ranked proposals, zero active traffic sent');
  loadHunt();
}
async function runHunt(id){
  document.getElementById('huntout').textContent = 'running top approved proposal...';
  const res = await fetch('/api/hunt/run', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({hunt_id:id, max_proposals:10, approve_top:1})});
  const data = await res.json();
  document.getElementById('huntout').textContent = data.error || ('sent ' + data.requests_sent + ', findings ' + data.findings.length + ', next round queued ' + data.next_round_proposals);
  loadHunt();
}
async function loadBrain(){
  const data = await (await fetch('/api/brain')).json();
  if (!data.stats.length) return '<div class="tree"><h3>Scanner brain</h3><p>No outcomes yet. Active scans record confirmed and clean checks; mark false positives on issues to demote noisy checks.</p></div>';
  return '<div class="tree"><h3>Scanner brain calibration</h3>' +
    data.stats.map(s => `<div>${esc(s.check_id)} on ${esc(s.host)} [${esc(s.fingerprint)}]: confirmed ${s.confirmed}, false positives ${s.false_positives}, clean ${s.no_finding}, precision ${s.precision.toFixed(2)}, score ${s.score.toFixed(2)}</div>`).join('') +
    '<p>Learning reorders plans and annotates confidence. It never hides a finding.</p></div>';
}
async function loadComments(id){
  const data = await (await fetch('/api/comments?finding_id=' + id)).json();
  const el = document.getElementById('comments');
  if (el) el.innerHTML = data.comments.length
    ? data.comments.map(c => `<div>${esc(c.author)}${c.assignee ? ' -> ' + esc(c.assignee) : ''}: ${esc(c.body)}</div>`).join('')
    : 'No comments yet.';
}
async function addComment(id){
  const body = document.getElementById('commentbody').value;
  const assignee = document.getElementById('commentassignee').value;
  await fetch('/api/comments', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({finding_id:id, author:'sam', body:body, assignee:assignee})});
  loadComments(id);
}
async function markFp(id){
  await fetch('/api/brain/mark', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({issue_id:id, false_positive:true})});
  document.getElementById('statusline').textContent = 'issue ' + id + ' marked false positive (still visible)';
  load();
}

async function loadMore(){
  const [plugins, profiles, schedules, tls, ws, academy, analysis] = await Promise.all([
    fetch('/api/plugins').then(r => r.json()),
    fetch('/api/profiles').then(r => r.json()),
    fetch('/api/schedules').then(r => r.json()),
    fetch('/api/tls').then(r => r.json()),
    fetch('/api/ws/pending').then(r => r.json()),
    fetch('/api/academy').then(r => r.json()),
    fetch('/api/analysis').then(r => r.json()),
  ]);
  const reg = (plugins.registry && plugins.registry.plugins) || [];
  let html = '<div class="tree"><h3>Plugin store (static registry, checksum pinned)</h3>' +
    '<p>' + esc(plugins.warning || '') + '</p>' +
    reg.map(p => `<div>${esc(p.name)} ${esc(p.version)} hooks=${esc((p.hooks || []).join(','))} sha256=${esc((p.sha256 || 'unpinned').slice(0, 16))}... ${esc(p.description)} <button onclick="pluginInstall('${esc(p.name)}')">Install / update</button> <button class="off" onclick="pluginRemove('${esc(p.name)}')">Remove</button></div>`).join('') +
    '<p>Installed: ' + (plugins.installed.map(p => esc(p.name)).join(', ') || 'none') + '</p></div>';
  html += '<div class="tree"><h3>Scan profiles and schedules</h3>' +
    profiles.profiles.map(p => `<div>${esc(p.name)} budget=${p.budget} checks=${esc(p.checks.join(','))} - ${esc(p.description)}</div>`).join('') +
    '<input id="profileseed" placeholder="seed URL for profile run" size="36"> <button onclick="runProfile()">Run quick profile</button>' +
    '<p>Schedules: ' + (schedules.schedules.map(s => '#' + s.id + ' ' + esc(s.name) + ' ' + esc(s.cron) + ' ' + esc(s.profile)).join('; ') || 'none') + '</p>' +
    '<p>CI export: <a style="color:#7fd4ff" href="/api/ci?platform=github&profile=standard" target="_blank">GitHub YAML</a> - <a style="color:#7fd4ff" href="/api/ci?platform=gitlab&profile=standard" target="_blank">GitLab YAML</a></p></div>';
  html += '<div class="tree"><h3>Browser, TLS, upstream</h3>' +
    '<button onclick="launchBrowser()">Launch isolated browser via Fumbo proxy</button> ' +
    '<button onclick="updateCheck()">Check for updates (opt-in)</button>' +
    '<p>TLS versions ' + esc(tls.versions || 'both') + ', ALPN ' + esc((tls.alpn || []).join(',')) +
    ', upstream ' + esc(tls.upstream_proxy || '(none)') + ', client cert ' + esc(tls.client_cert_pem ? 'set' : 'none') + '</p>' +
    '<input id="upstream" placeholder="upstream http://host:port or socks5://host:port" size="44" value="' + esc(tls.upstream_proxy || '') + '"> <button onclick="saveUpstream()">Save upstream</button></div>';
  html += '<div class="tree"><h3>WebSocket hold-and-edit</h3><p>Hold is ' + (ws.hold ? 'ON' : 'off') +
    ', ' + ws.pending.length + ' frame(s) held.</p>' +
    '<button onclick="wsHold(' + (!ws.hold) + ')">' + (ws.hold ? 'Turn hold off' : 'Turn hold on') + '</button>' +
    ws.pending.map(f => `<div>#${f.id} ${esc(f.direction)} opcode=${f.opcode} <pre>${esc(f.payload)}</pre><button onclick="wsDecide(${f.id},'forward')">Forward</button> <button class="off" onclick="wsDecide(${f.id},'drop')">Drop</button></div>`).join('') +
    '</div>';
  html += '<div class="tree"><h3>Target analysis</h3><p>Hosts ' + esc((analysis.hosts || []).join(', ') || 'none') +
    ', endpoints ' + analysis.endpoint_count + ', params ' + analysis.param_count +
    ', tech ' + esc((analysis.technologies || []).join(', ') || 'unknown') + '</p>' +
    '<p>Top risks: ' + esc((analysis.top_risks || []).join('; ') || 'none yet') + '</p>' +
    '<p><a style="color:#7fd4ff" href="/api/analysis?format=markdown" target="_blank">Full analysis markdown</a> - ' +
    '<a style="color:#7fd4ff" href="/api/project/export" target="_blank">Export project (team merge)</a></p></div>';
  html += '<div class="tree"><h3>Academy lessons (labs)</h3>' +
    academy.lessons.map(l => `<div>${l.done ? '[done]' : '[ ]'} ${esc(l.title)} - lab ${esc(l.lab)}, expected ${esc(l.expected_check)}<br>${esc(l.goal)}</div>`).join('') +
    '</div>';
  html += '<div class="tree"><h3>More tools</h3><p>Clickjacking recorder: fumbo poc clickjack-recorder URL. HTTP/2 frames: fumbo h2 frames/build. OAST self-host: fumbo oast deploy. Inspector editor: open a history item, or fumbo inspect-edit ID --param q=value --send.</p><pre id="moreout"></pre></div>';
  list.innerHTML = html;
  detail.innerHTML = '<h3>More</h3><p>Plugin store, profiles, schedules, browser launcher, TLS/upstream, WebSocket hold, target analysis, Academy. Honest partials are named in the README parity matrix.</p>';
}
async function pluginInstall(name){
  const res = await fetch('/api/plugins/install', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({name:name})});
  const data = await res.json();
  document.getElementById('statusline').textContent = data.error || ('installed ' + name + ' checksum_verified=' + data.checksum_verified);
  loadMore();
}
async function pluginRemove(name){
  const res = await fetch('/api/plugins/remove', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({name:name})});
  const data = await res.json();
  document.getElementById('statusline').textContent = data.error || ('removed ' + name);
  loadMore();
}
async function runProfile(){
  const seed = document.getElementById('profileseed').value.trim();
  if (!seed) { alert('Enter a seed URL. Scope must include its host.'); return; }
  document.getElementById('statusline').textContent = 'running quick profile...';
  const res = await fetch('/api/profiles/run', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({name:'quick', seed:seed})});
  const data = await res.json();
  document.getElementById('statusline').textContent = data.error || ('crawled ' + data.crawled + ', active sent ' + data.active_sent + ', findings ' + data.active_findings);
  loadMore();
}
async function launchBrowser(){
  const res = await fetch('/api/browser/launch', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({url:'about:blank', proxy_addr:'127.0.0.1:8080'})});
  const data = await res.json();
  document.getElementById('moreout').textContent = data.error || ('launched ' + data.browser + '\n' + data.note);
}
async function updateCheck(){
  document.getElementById('moreout').textContent = 'checking GitHub releases (opt-in)...';
  const res = await fetch('/api/update/check', {method:'POST', headers:{'Content-Type':'application/json'}, body: '{}'});
  const data = await res.json();
  document.getElementById('moreout').textContent = data.error || ('current ' + data.current + ' latest ' + data.latest + ' update_available=' + data.update_available + ' ' + data.download_url);
}
async function saveUpstream(){
  const value = document.getElementById('upstream').value.trim();
  const res = await fetch('/api/tls', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({upstream_proxy:value})});
  const data = await res.json();
  document.getElementById('statusline').textContent = data.error || 'upstream proxy saved';
  loadMore();
}
async function wsHold(on){
  await fetch('/api/ws/hold', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({on:on})});
  loadMore();
}
async function wsDecide(id, action){
  await fetch('/api/ws/pending/' + id + '/' + action, {method:'POST', headers:{'Content-Type':'application/json'}, body: '{}'});
  loadMore();
}

async function busy(btn, label, fn){
  const old = btn.textContent; btn.disabled = true; btn.textContent = label;
  try { await fn(); } finally { btn.disabled = false; btn.textContent = old; }
}
load();
setInterval(() => { if (tab === 'history' || tab === 'intercept') load(); }, 4000);
</script>
</body>
</html>
"##;
