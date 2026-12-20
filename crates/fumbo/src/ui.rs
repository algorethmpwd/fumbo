pub const INDEX_HTML: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="theme-color" content="#222022">
<title>Fumbo</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='14' fill='%23222022'/%3E%3Ctext x='14' y='46' font-family='monospace' font-size='40' font-weight='bold' fill='%23c3d809'%3EF%3C/text%3E%3Ccircle cx='44' cy='42' r='9' fill='none' stroke='%23c3d809' stroke-width='5'/%3E%3Cline x1='51' y1='49' x2='58' y2='56' stroke='%23c3d809' stroke-width='5' stroke-linecap='round'/%3E%3C/svg%3E">
<style>
  :root{
    --bg:#222022; --panel:#282528; --panel2:#2e2b2e; --panel3:#383438;
    --border:#454045; --border2:#353135; --text:#e6e6e6; --muted:#b0aab0; --faint:#948e94;
    --accent:#c3d809; --accent-dim:#7d8c06; --on-accent:#222022; --sel:#33331f; --hover:#2e2b2e; --zebra:#262326;
    --code:#1a181a; --ok:#7fae6e; --warn:#d8a13a; --bad:#d66a5e; --info:#8aa3b8;
    --rowpad:3px; --fs:12.5px;
  }
  html[data-theme="light"]{
    --bg:#e8e8e6; --panel:#f2f2f0; --panel2:#e9e9e7; --panel3:#dededb;
    --border:#c4c4c0; --border2:#d2d2ce; --text:#262626; --muted:#5c5c5c; --faint:#8a8a8a;
    --accent:#5a6603; --accent-dim:#a8b83a; --on-accent:#ffffff; --sel:#eef0d2; --hover:#e2e2de; --zebra:#ececea;
    --code:#fbfbfa; --ok:#4a7a3c; --warn:#9a6d14; --bad:#b03a2e; --info:#47657e;
  }
  body[data-density="comfortable"]{ --rowpad:6px; --fs:13.5px; }
  *{box-sizing:border-box}
  html,body{height:100%}
  body{background:var(--bg);color:var(--text);margin:0;font:var(--fs)/1.45 -apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif}
  a{color:var(--accent);text-decoration:none} a:hover{text-decoration:underline}
  button{background:var(--panel3);color:var(--text);border:1px solid var(--border);padding:3px 10px;border-radius:4px;cursor:pointer;font:inherit;font-size:12px;min-height:24px}
  button:hover{background:var(--hover);border-color:var(--faint)}
  button.primary{background:var(--accent);border-color:var(--accent);color:var(--on-accent);font-weight:600}
  button.primary:hover{filter:brightness(1.08)}
  button.off{color:var(--muted)}
  button:disabled{opacity:.5;cursor:wait}
  button:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible,a:focus-visible{outline:1px solid var(--accent);outline-offset:1px}
  input,select,textarea{background:var(--code);color:var(--text);border:1px solid var(--border);border-radius:4px;padding:3px 7px;font:inherit;font-size:12px;min-height:24px}
  input:focus,select:focus,textarea:focus{border-color:var(--accent);outline:none}
  textarea{font-family:ui-monospace,"Cascadia Code",Menlo,Consolas,monospace;font-size:12px;line-height:1.5;width:100%}
  ::-webkit-scrollbar{width:11px;height:11px}
  ::-webkit-scrollbar-thumb{background:var(--panel3);border:3px solid var(--bg);border-radius:6px}
  ::-webkit-scrollbar-track{background:transparent}

  #app{display:flex;flex-direction:column;height:100vh;overflow:hidden}
  /* menu bar */
  #menubar{display:flex;align-items:center;gap:2px;background:#222022;color:#ececec;border-bottom:2px solid #c3d809;padding:0 0 0 10px;height:40px;flex:none;position:relative;z-index:40;-webkit-app-region:drag}
  #menubar button{-webkit-app-region:no-drag}
  #menubar .menu>button{color:#ececec}
  #wincontrols{display:none;margin-left:10px;align-self:stretch}
  #wincontrols button{background:none;border:0;border-radius:0;color:#ececec;width:46px;min-height:0;font-size:13px}
  #wincontrols button:hover{background:#383438}
  #wincontrols button.close:hover{background:#c42b1c;color:#fff}
  body.frameless #wincontrols{display:flex}
  .rz{position:fixed;z-index:90;display:none} body.frameless .rz{display:block}
  .rz.e{right:0;top:0;width:6px;height:100%;cursor:ew-resize} .rz.s{left:0;bottom:0;height:6px;width:100%;cursor:ns-resize} .rz.se{right:0;bottom:0;width:14px;height:14px;cursor:nwse-resize} .rz.w{left:0;top:0;width:6px;height:100%;cursor:ew-resize}
  #menubar .brand{display:flex;align-items:center;gap:9px;font-weight:800;font-size:15px;margin-right:14px;color:#fff;letter-spacing:.2px}
  #menubar .brand em{font-style:normal;color:#c3d809}
  #menubar .brand svg{display:block}
  .menu{position:relative}
  .menu>button{background:none;border:0;min-height:24px;padding:2px 9px;color:var(--text);border-radius:3px}
  .menu>button:hover,.menu.open>button{background:var(--panel3)}
  .dropdown{display:none;position:absolute;top:26px;left:0;min-width:210px;background:var(--panel2);border:1px solid var(--border);border-radius:4px;padding:4px;box-shadow:0 6px 18px rgba(0,0,0,.35)}
  .menu.open .dropdown{display:block}
  .dropdown button{display:flex;width:100%;background:none;border:0;text-align:left;padding:4px 8px;border-radius:3px;align-items:center;gap:8px}
  .dropdown button:hover{background:var(--hover)}
  .dropdown .hint{margin-left:auto;color:var(--faint);font-size:11px}
  .dropdown hr{border:0;border-top:1px solid var(--border2);margin:4px 2px}
  #menubar .right{margin-left:auto;color:var(--faint);font-size:11.5px;display:flex;gap:14px;align-items:center}
  /* toolbar */
  #toolbar{display:flex;align-items:center;gap:6px;background:var(--panel);border-bottom:1px solid var(--border);padding:5px 10px;flex:none;flex-wrap:wrap}
  #toolbar .sep{width:1px;height:20px;background:var(--border);margin:0 3px}
  #toolbar label{color:var(--muted);font-size:11.5px}
  #scope{color:var(--muted);font-size:12px;white-space:nowrap}
  #scope b{color:var(--text);font-weight:600}
  #statusline{color:var(--muted);font-size:12px;margin-left:auto}
  .tbtn{display:inline-flex;align-items:center;gap:6px}
  .tbtn svg{flex:none}
  #intercept.on{border-color:var(--accent);color:var(--accent);background:var(--accent-dim)}
  .interceptwrap{padding:12px;display:flex;flex-direction:column;gap:10px}
  .intercepthead{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
  .intercepthead h2{margin:0;font-size:16px}
  .queuecount{background:var(--accent);color:var(--on-accent);font-weight:700;border-radius:999px;padding:1px 10px}
  .diagbox{border:1px solid var(--border);border-left:3px solid var(--accent);background:var(--panel);padding:10px 12px;line-height:1.6}
  .heldcard{border:1px solid var(--border);background:var(--panel);padding:10px 12px}
  .heldcard textarea{width:100%;min-height:170px;box-sizing:border-box;font:12px/1.5 ui-monospace,monospace;background:var(--code);color:var(--text);border:1px solid var(--border);border-radius:4px;padding:8px}
  .heldactions{display:flex;gap:8px;margin:8px 0;flex-wrap:wrap}
  /* work area */
  #work{flex:1;display:flex;min-height:0}
  #sidebar{width:198px;min-width:198px;background:var(--panel);border-right:1px solid var(--border);display:flex;flex-direction:column;overflow-y:auto;padding:6px 0}
  .navgroup{padding:9px 12px 3px;font-size:10.5px;font-weight:600;letter-spacing:.8px;text-transform:uppercase;color:var(--faint)}
  #tabs,#tabs2{display:flex;flex-direction:column}
  button.tab{display:flex;align-items:center;gap:8px;width:100%;background:none;border:0;border-left:2px solid transparent;border-radius:0;text-align:left;color:var(--muted);padding:4px 12px 4px 10px;min-height:26px;font-size:12.5px}
  button.tab:hover{background:var(--hover);color:var(--text)}
  button.tab.active{background:var(--sel);color:var(--text);border-left:3px solid var(--accent);font-weight:600}
  button.tab.active svg{color:var(--accent);opacity:1}
  button.tab svg{flex:none;opacity:.85}
  button.tab .badge{margin-left:auto;color:var(--faint);font-size:11px}
  button.tab.active .badge{color:var(--accent)}
  #sidebar .sidefoot{margin-top:auto;padding:8px 12px;border-top:1px solid var(--border2);color:var(--faint);font-size:11px;line-height:1.7}
  .kbd{border:1px solid var(--border);border-bottom-width:2px;border-radius:3px;padding:0 4px;font-size:10.5px;color:var(--muted);background:var(--panel2)}
  #content{flex:1;display:flex;flex-direction:column;min-width:0}
  /* open-tool tab strip */
  #toolstrip{display:flex;align-items:flex-end;gap:1px;background:var(--panel2);border-bottom:1px solid var(--border);padding:4px 8px 0;flex:none;overflow-x:auto}
  .opentab{display:inline-flex;align-items:center;gap:7px;background:var(--panel);border:1px solid var(--border2);border-bottom:0;border-radius:4px 4px 0 0;color:var(--muted);padding:4px 8px 4px 11px;font-size:12px;cursor:pointer;white-space:nowrap}
  .opentab.active{background:var(--bg);color:var(--text);box-shadow:inset 0 2px 0 var(--accent)}
  .opentab .x{color:var(--faint);border:0;background:none;padding:0 2px;min-height:0;font-size:13px;line-height:1}
  .opentab .x:hover{color:var(--text)}
  #interceptbar{background:#3a2c14;color:#e8c88a;padding:5px 12px;display:none;font-size:12px;border-bottom:1px solid var(--border)}
  html[data-theme="light"] #interceptbar{background:#f5e8cd;color:#6b4d10}
  main{flex:1;display:grid;grid-template-columns:1fr 5px 1fr;min-height:0}
  #list{overflow:auto;background:var(--bg);min-width:0}
  #detail{overflow:auto;background:var(--bg);padding:10px 14px;min-width:0}
  #resizer{cursor:col-resize;background:var(--panel2);border-left:1px solid var(--border2);border-right:1px solid var(--border2)}
  #resizer:hover{background:var(--accent-dim)}
  /* status bar */
  #statusbar{display:flex;align-items:center;gap:16px;background:var(--panel);border-top:1px solid var(--border);padding:0 12px;height:25px;flex:none;font-size:11.5px;color:var(--muted);white-space:nowrap;overflow:hidden}
  #statusbar .dot{display:inline-block;width:7px;height:7px;border-radius:50%;background:var(--ok);margin-right:5px}
  #statusbar .dot.off{background:var(--faint)}
  #statusbar .right{margin-left:auto;display:flex;gap:16px}
  #updatebtn{display:none;background:var(--accent,#c3d809);color:var(--on-accent,#222022);border:0;border-radius:3px;padding:2px 10px;font-size:11.5px;font-weight:600;cursor:pointer}
  #updatepanel,#whatsnew,#donatepanel,#capanel,#scopepanel{display:none;position:fixed;right:16px;bottom:36px;width:420px;max-width:92vw;max-height:70vh;overflow:auto;background:var(--panel);border:1px solid var(--border);border-radius:4px;padding:14px;z-index:60;box-shadow:0 8px 30px rgba(0,0,0,.45)}
  #updatepanel h3,#whatsnew h3,#donatepanel h3,#capanel h3,#scopepanel h3{margin:0 0 8px;font-size:14px}
  #updatepanel pre,#whatsnew pre{white-space:pre-wrap;font:12px/1.5 ui-monospace,monospace;color:var(--muted)}
  #updatebarwrap{display:none;height:8px;background:var(--panel2);border:1px solid var(--border);border-radius:4px;overflow:hidden;margin:10px 0 4px}
  #updatebar{height:100%;width:0;background:var(--accent,#c3d809);transition:width .3s ease}
  /* labs */
  .labgrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:12px;padding:12px}
  .labcard{background:var(--panel);border:1px solid var(--border2);border-top:3px solid var(--accent);border-radius:6px;padding:12px}
  .labcard h4{margin:0 0 4px;font-size:14px}
  .labcard p{color:var(--muted);margin:4px 0 8px}
  .pill{display:inline-block;border:1px solid var(--border);border-radius:999px;padding:1px 8px;font-size:11px;color:var(--muted)}
  .pill.on{color:var(--on-accent);background:var(--accent);border-color:var(--accent);font-weight:700}
  .chips{display:flex;flex-wrap:wrap;gap:4px;margin:8px 0}
  .chip{font:11px ui-monospace,monospace;background:var(--code);border:1px solid var(--border2);border-radius:3px;padding:1px 6px;color:var(--muted)}
  .scorebar{height:8px;background:var(--panel3);border-radius:4px;overflow:hidden;margin:8px 0 4px}
  .scorebar i{display:block;height:100%;background:var(--accent)}
  .labactions{display:flex;gap:6px;flex-wrap:wrap;margin-top:10px}
  .setwrap{padding:12px;display:flex;flex-direction:column;gap:12px;max-width:860px}
  .setcard{background:var(--panel);border:1px solid var(--border2);border-radius:6px;padding:12px 14px}
  .setcard h3{margin:0 0 8px;font-size:14px}
  .setrow{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:6px 0}
  .setrow label{width:110px;color:var(--muted);font-size:12px}
  .setrow input,.setrow select{flex:1;min-width:180px}
  details.help{color:var(--muted);font-size:12px;margin-top:6px}
  details.help summary{cursor:pointer;color:var(--faint)}
  table.mini{border-collapse:collapse;width:100%} table.mini td,table.mini th{border-bottom:1px solid var(--border2);padding:4px 6px;text-align:left;font-size:12px}
  .labhead{padding:14px 14px 0}.labhead h3{margin:0;font-size:16px}.labhead p{color:var(--muted);margin:4px 0 0}
  /* tables */
  table{width:100%;border-collapse:collapse;font-size:12px}
  th{position:sticky;top:0;background:var(--panel2);color:var(--muted);font-weight:600;text-align:left;padding:4px 8px;border-bottom:1px solid var(--border);z-index:1;white-space:nowrap;cursor:pointer;user-select:none}
  th:hover{color:var(--text)}
  th .arr{color:var(--accent);font-size:10px}
  td{padding:var(--rowpad) 8px;border-bottom:1px solid var(--border2);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:320px;color:var(--text)}
  tbody tr:nth-child(even){background:var(--zebra)}
  tr.row{cursor:pointer}
  tr.row:hover{background:var(--hover)}
  tr.row.selected{background:var(--sel);box-shadow:inset 2px 0 0 var(--accent)}
  .histtable td:nth-child(4){max-width:200px}
  .num{text-align:right;font-variant-numeric:tabular-nums}
  /* sections / overview */
  .section{border-bottom:1px solid var(--border2);padding:10px 14px 12px}
  .section>h2,.tool>h3,#detail>h3{font-size:12px;font-weight:600;letter-spacing:.6px;text-transform:uppercase;color:var(--muted);margin:2px 0 8px}
  #detail h3{font-size:13px;text-transform:none;letter-spacing:0;color:var(--text)}
  .tool{padding:10px 14px}
  .tool h4,.pane h4{font-size:11px;font-weight:600;letter-spacing:.6px;text-transform:uppercase;color:var(--faint);margin:12px 0 5px}
  .tool label{color:var(--muted);font-size:11.5px}
  .tool p,#detail p{color:var(--muted);margin:5px 0;max-width:76ch}
  .kv{display:grid;grid-template-columns:150px 1fr;row-gap:3px;font-size:12.5px}
  .kv dt{color:var(--faint)} .kv dd{margin:0}
  .sevbar{display:flex;align-items:center;gap:8px;font-size:12px;padding:2px 0}
  .sevbar .name{width:64px;color:var(--muted)}
  .sevbar .track{flex:1;height:9px;background:var(--panel2);border:1px solid var(--border2)}
  .sevbar .fill{height:100%}
  .sevbar .n{width:34px;text-align:right;font-variant-numeric:tabular-nums}
  .actions{list-style:none;margin:0;padding:0}
  .actions li{padding:3px 0;border-bottom:1px solid var(--border2)}
  .actions a{color:var(--text)} .actions a:hover{color:var(--accent);text-decoration:none}
  .actions .desc{color:var(--faint);font-size:11.5px;margin-left:8px}
  /* code panes with line numbers */
  pre:empty{display:none}
  pre{background:var(--code);border:1px solid var(--border2);border-radius:4px;padding:8px 10px;overflow:auto;white-space:pre-wrap;word-break:break-all;font:12px/1.5 ui-monospace,"Cascadia Code",Menlo,Consolas,monospace}
  .code{background:var(--code);border:1px solid var(--border2);border-radius:4px;overflow:auto;font:12px/1.55 ui-monospace,"Cascadia Code",Menlo,Consolas,monospace;padding:6px 0}
  .code .ln{display:flex;min-height:1.55em}
  .code .ln:hover{background:var(--hover)}
  .code .no{flex:none;width:42px;text-align:right;padding-right:10px;color:var(--faint);user-select:none;border-right:1px solid var(--border2);margin-right:10px}
  .code .tx{white-space:pre-wrap;word-break:break-all;padding-right:10px}
  .editor{display:flex;border:1px solid var(--border);border-radius:4px;background:var(--code);overflow:hidden}
  .editor .gutter{flex:none;width:42px;text-align:right;padding:6px 10px 6px 0;color:var(--faint);border-right:1px solid var(--border2);font:12px/1.55 ui-monospace,Menlo,Consolas,monospace;overflow:hidden;user-select:none}
  .editor textarea{border:0;border-radius:0;background:transparent;resize:vertical;line-height:1.55;padding:6px 10px}
  .http-method{color:var(--ok);font-weight:600}
  .http-status{color:var(--warn);font-weight:600}
  .http-head{color:var(--info)}
  .tag{color:var(--accent)}
  .split{display:grid;grid-template-columns:1fr 1fr;gap:12px}
  @media (max-width:1050px){.split{grid-template-columns:1fr}}
  /* severity: plain text with marker, no pills */
  .sev{font-size:11.5px;font-weight:600}
  .sev::before{content:"";display:inline-block;width:7px;height:7px;margin-right:6px;background:currentColor}
  .sev-critical{color:#e05a4e}.sev-high{color:#d8a13a}.sev-medium{color:#d8a13a}.sev-low{color:#8aa3b8}.sev-info{color:var(--faint)}
  .chip{font-size:11.5px;font-weight:600}
  .chip::before{content:"";display:inline-block;width:7px;height:7px;margin-right:6px;background:currentColor}
  .chip-critical{color:#e05a4e}.chip-high{color:#d8a13a}.chip-medium{color:#d8a13a}.chip-low{color:#8aa3b8}.chip-info{color:var(--faint)}
  .tree{font-size:12.5px;line-height:1.65;padding:8px 14px}
  .tree .host{font-weight:600}
  .tree .oos{color:var(--warn)}
  .tree ul{list-style:none;margin:0;padding-left:16px;border-left:1px solid var(--border2)}
  .params{color:var(--faint)}
  .empty{padding:14px;color:var(--faint);font-size:12.5px}
  .loading{padding:14px;color:var(--muted)}
  /* repeater sub-tabs */
  .subtabs{display:flex;gap:1px;border-bottom:1px solid var(--border);margin:0 0 10px;align-items:flex-end}
  .subtab{background:var(--panel2);border:1px solid var(--border2);border-bottom:0;border-radius:4px 4px 0 0;color:var(--muted);padding:4px 10px;cursor:pointer;font-size:12px;display:inline-flex;gap:7px;align-items:center}
  .subtab.active{background:var(--bg);color:var(--text);box-shadow:inset 0 2px 0 var(--accent)}
  .subtab .x{color:var(--faint);background:none;border:0;padding:0;min-height:0}
  /* context menu + toasts */
  #ctxmenu{display:none;position:fixed;z-index:100;min-width:190px;background:var(--panel2);border:1px solid var(--border);border-radius:4px;padding:4px;box-shadow:0 8px 22px rgba(0,0,0,.4)}
  #ctxmenu button{display:block;width:100%;background:none;border:0;text-align:left;padding:5px 9px;border-radius:3px}
  #ctxmenu button:hover{background:var(--hover)}
  #ctxmenu hr{border:0;border-top:1px solid var(--border2);margin:4px 2px}
  #toasts{position:fixed;right:14px;bottom:38px;z-index:110;display:flex;flex-direction:column;gap:6px}
  .toast{background:var(--panel2);border:1px solid var(--border);border-left:3px solid var(--accent);border-radius:4px;padding:8px 12px;font-size:12.5px;max-width:360px;box-shadow:0 6px 18px rgba(0,0,0,.35)}
  .toast.err{border-left-color:var(--bad)}
  @media (max-width:900px){#sidebar{width:52px;min-width:52px}button.tab .lbl,button.tab .badge,.navgroup,#sidebar .sidefoot{display:none}button.tab{justify-content:center;padding:6px 0}}
</style>
</head>
<body>
<div id="app">
<div id="menubar">
  <span class="brand"><svg width="26" height="26" viewBox="0 0 64 64"><rect width="64" height="64" rx="10" fill="#222022"/><text x="12" y="46" font-family="monospace" font-size="40" font-weight="bold" fill="#c3d809">F</text><circle cx="44" cy="42" r="9" fill="none" stroke="#c3d809" stroke-width="5"/><line x1="51" y1="49" x2="58" y2="56" stroke="#c3d809" stroke-width="5" stroke-linecap="round"/></svg><span>Fum<em>bo</em></span></span>
  <div class="menu"><button data-menu>Project</button><div class="dropdown">
    <button onclick="gotoTab('dashboard')">Project overview<span class="hint">1</span></button>
    <button onclick="gotoTab('report')">Export report</button>
    <button onclick="gotoTab('more')">Export project (team merge)</button>
    <hr><button onclick="load()">Reload project data<span class="hint">F5</span></button>
  </div></div>
  <div class="menu"><button data-menu>Proxy</button><div class="dropdown">
    <button onclick="gotoTab('history')">HTTP history</button>
    <button onclick="gotoTab('intercept')">Intercept</button>
    <button onclick="document.getElementById('intercept').click()">Toggle intercept</button>
    <hr><a href="/ca.pem"><button>Download CA certificate</button></a>
    <button onclick="gotoTab('phone')">Phone setup (QR)</button>
  </div></div>
  <div class="menu"><button data-menu>Tools</button><div class="dropdown">
    <button onclick="gotoTab('repeater')">Repeater<span class="hint">Ctrl+R</span></button>
    <button onclick="gotoTab('intruder')">Intruder</button>
    <button onclick="gotoTab('collaborator')">Collaborator</button>
    <button onclick="gotoTab('decoder')">Decoder</button>
    <button onclick="gotoTab('comparer')">Comparer</button>
    <button onclick="gotoTab('sequencer')">Sequencer</button>
    <hr><button onclick="gotoTab('hunt')">Agent hunt</button>
    <button onclick="gotoTab('labs')">Labs</button>
  </div></div>
  <div class="menu"><button data-menu>View</button><div class="dropdown">
    <button onclick="setTheme(document.documentElement.dataset.theme==='light'?'dark':'light')">Toggle light / dark theme</button>
    <button onclick="setDensity(document.body.dataset.density==='comfortable'?'compact':'comfortable')">Toggle density</button>
    <hr><button onclick="gotoTab('search')">Search<span class="hint">/</span></button>
    <button onclick="gotoTab('logger')">Logger</button>
    <button onclick="gotoTab('graph')">Attack graph</button>
  </div></div>
  <div class="menu"><button data-menu>Help</button><div class="dropdown">
    <button onclick="toast('Ctrl+R Repeater - Ctrl+Enter Send - / Search - 1-9 tools - right-click a history row for actions')">Keyboard shortcuts</button>
    <button onclick="gotoTab('more')">Academy lessons</button>
    <button onclick="togglePanel('capanel')">CA setup wizard</button>
    <button onclick="togglePanel('donatepanel')">Donate</button>
    <button onclick="toast('Fumbo: free intercepting proxy and scanner. Scope is enforced before any socket opens.')">About Fumbo</button>
  </div></div>
  <span class="right"><span id="menu-scope"></span><span id="menu-version"></span></span>
  <span id="wincontrols"><button title="Minimize" onclick="winCtl('min')">&#8211;</button><button title="Maximize / restore" onclick="winCtl('max')">&#9634;</button><button class="close" title="Close Fumbo" onclick="winCtl('close')">&#10005;</button></span>
</div>
<div id="toolbar">
  <button id="scopebtn" class="primary tbtn" onclick="togglePanel('scopepanel')" title="Add or remove scope hosts">Scope</button>
  <input id="scopeadd" placeholder="add host e.g. *.example.com" size="24" spellcheck="false" onkeydown="if(event.key==='Enter')addScope()">
  <button onclick="addScope()">Add</button>
  <span id="scope"></span><span class="sep"></span>
  <input id="seed" placeholder="seed URL or host" size="30" spellcheck="false">
  <button id="crawl" class="primary tbtn"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="6.5"/><path d="M16 16l5 5"/></svg>Crawl + passive</button>
  <button id="scanactive" class="tbtn"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l8 3v6c0 4.5-3.5 7.5-8 9-4.5-1.5-8-4.5-8-9V6z"/><path d="M12 8v5M12 16.5v.5"/></svg>Active scan</button>
  <span class="sep"></span>
  <button id="intercept" class="off tbtn"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8 12V6a1.8 1.8 0 0 1 3.6 0v5V4.5a1.8 1.8 0 0 1 3.6 0V11V6a1.8 1.8 0 0 1 3.6 0v7c0 4-2.6 8-6.6 8S6 17.5 4.6 13.6L3 9.4c-.4-1.2 1.2-2.2 2.2-1.4L8 10"/></svg>Intercept: off</button>
  <a href="/ca.pem"><button class="tbtn"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 2.5h9L20 7.5v14H6z"/><path d="M14.5 2.5v5.5H20M9 13h7M9 17h7"/></svg>CA cert</button></a>
  <span class="sep"></span>
  <input id="search" placeholder="filter history" size="18" spellcheck="false">
  <select id="severity" title="Issue severity filter">
    <option value="">all severities</option>
    <option>critical</option><option>high</option><option>medium</option>
    <option>low</option><option>info</option>
  </select>
  <button id="refresh" class="tbtn"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M17 3l4 4-4 4"/><path d="M21 7H8a4 4 0 0 0-4 4"/><path d="M7 21l-4-4 4-4"/><path d="M3 17h13a4 4 0 0 0 4-4"/></svg>Refresh</button>
  <button class="tbtn" onclick="togglePanel('capanel')">CA setup</button>
  <button class="tbtn" onclick="togglePanel('donatepanel')" style="color:var(--accent);font-weight:700">Donate</button>
  <span id="statusline" role="status" aria-live="polite"></span>
</div>
<div id="work">
<nav id="sidebar">
<div class="navgroup">Tools</div><div id="tabs"><button class="tab" data-tab="dashboard"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="7" height="9"/><rect x="14" y="3" width="7" height="5"/><rect x="14" y="12" width="7" height="9"/><rect x="3" y="16" width="7" height="5"/></svg><span class="lbl">Dashboard</span></button><button class="tab" data-tab="history"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 6h16M4 12h16M4 18h10"/></svg><span class="lbl">Proxy / History</span></button><button class="tab" data-tab="sitemap"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="19" r="2.5"/><circle cx="19" cy="19" r="2.5"/><path d="M12 7.5V12m0 0-6 4.5M12 12l6 4.5"/></svg><span class="lbl">Target / Site map</span></button><button class="tab" data-tab="repeater"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M17 3l4 4-4 4"/><path d="M21 7H8a4 4 0 0 0-4 4"/><path d="M7 21l-4-4 4-4"/><path d="M3 17h13a4 4 0 0 0 4-4"/></svg><span class="lbl">Repeater</span></button><button class="tab" data-tab="intruder"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/><path d="M12 2v4M12 18v4M2 12h4M18 12h4"/></svg><span class="lbl">Intruder</span></button><button class="tab" data-tab="issues"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l8 3v6c0 4.5-3.5 7.5-8 9-4.5-1.5-8-4.5-8-9V6z"/><path d="M12 8v5M12 16.5v.5"/></svg><span class="lbl">Scanner / Issues</span><span class="badge" id="issuecount"></span></button><button class="tab" data-tab="collaborator"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="2"/><path d="M7.5 7.5a6.4 6.4 0 0 0 0 9M16.5 7.5a6.4 6.4 0 0 1 0 9M4.8 4.8a10.2 10.2 0 0 0 0 14.4M19.2 4.8a10.2 10.2 0 0 1 0 14.4"/></svg><span class="lbl">Collaborator</span><span class="badge" id="oastcount"></span></button><button class="tab" data-tab="decoder"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8 4c-2.5 0-3 1.5-3 4v2c0 1-.5 2-2 2 1.5 0 2 1 2 2v2c0 2.5.5 4 3 4M16 4c2.5 0 3 1.5 3 4v2c0 1 .5 2 2 2-1.5 0-2 1-2 2v2c0 2.5-.5 4-3 4"/></svg><span class="lbl">Decoder</span></button><button class="tab" data-tab="comparer"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="4" width="8" height="16"/><rect x="13" y="4" width="8" height="16"/><path d="M6 9h2M6 13h2M16 9h2M16 15h2"/></svg><span class="lbl">Comparer</span></button><button class="tab" data-tab="sequencer"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 19V10M10 19V5M15 19v-8M20 19V7"/></svg><span class="lbl">Sequencer</span></button><button class="tab" data-tab="organizer"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></svg><span class="lbl">Organizer</span></button><button class="tab" data-tab="hunt"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="6"/><path d="M15.5 15.5 21 21M11 8v3l2 2"/></svg><span class="lbl">Hunt</span><span class="badge" id="huntcount"></span></button></div><div class="navgroup">More tools</div><div id="tabs2"><button class="tab" data-tab="labs"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 3h4M11 3v6l-5.5 9A2 2 0 0 0 7.2 21h9.6a2 2 0 0 0 1.7-3L13 9V3"/><path d="M8 15h8"/></svg><span class="lbl">Labs</span></button><button class="tab" data-tab="scoreboard"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 20V10M10 20V4M16 20v-8M22 20H2"/></svg><span class="lbl">Scoreboard</span></button><button class="tab" data-tab="graph"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="5" cy="6" r="2.5"/><circle cx="19" cy="8" r="2.5"/><circle cx="9" cy="19" r="2.5"/><path d="M7.3 7.2 16.6 7.8M6.2 8.3l1.8 8.2M17.2 10.2l-5.6 6.4"/></svg><span class="lbl">Graph</span></button><button class="tab" data-tab="phone"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="7" y="2.5" width="10" height="19" rx="2"/><path d="M11 18.5h2"/></svg><span class="lbl">Phone</span></button><button class="tab" data-tab="intercept"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8 12V6a1.8 1.8 0 0 1 3.6 0v5V4.5a1.8 1.8 0 0 1 3.6 0V11V6a1.8 1.8 0 0 1 3.6 0v7c0 4-2.6 8-6.6 8S6 17.5 4.6 13.6L3 9.4c-.4-1.2 1.2-2.2 2.2-1.4L8 10"/></svg><span class="lbl">Intercept</span><span class="badge" id="pendingcount"></span></button><button class="tab" data-tab="api"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8 7l-5 5 5 5M16 7l5 5-5 5"/></svg><span class="lbl">API import</span></button><button class="tab" data-tab="report"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 2.5h9L20 7.5v14H6z"/><path d="M14.5 2.5v5.5H20M9 13h7M9 17h7"/></svg><span class="lbl">Report</span></button><button class="tab" data-tab="bounty"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="9" r="6"/><path d="M8.5 14 7 22l5-3 5 3-1.5-8"/></svg><span class="lbl">Bounty</span></button><button class="tab" data-tab="logger"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 4h14M5 9h14M5 14h9M5 19h12"/></svg><span class="lbl">Logger</span></button><button class="tab" data-tab="search"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="6.5"/><path d="M16 16l5 5"/></svg><span class="lbl">Search</span></button><button class="tab" data-tab="more"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="3"/><path d="M12 3v3M12 18v3M3 12h3M18 12h3M5.6 5.6l2.2 2.2M16.2 16.2l2.2 2.2M18.4 5.6l-2.2 2.2M7.8 16.2l-2.2 2.2"/></svg><span class="lbl">Settings / More</span></button></div>
  <div class="sidefoot"><span class="kbd">Ctrl+R</span> Repeater<br><span class="kbd">Ctrl+Enter</span> Send<br><span class="kbd">/</span> Search <span class="kbd">1-9</span> tools</div>
</nav>
<div id="content">
<div id="toolstrip"></div>
<div id="interceptbar"></div>
<main>
  <div id="list"></div>
  <div id="resizer" title="Drag to resize panes"></div>
  <div id="detail"><div class="empty">Nothing selected.</div></div>
</main>
</div>
</div>

<div id="scopepanel"><h3>Scope</h3>
<p id="scopewarn" style="color:var(--warn)"></p>
<div id="scopelist"></div>
<div class="setrow"><input id="scopeadd2" placeholder="host or *.example.com" onkeydown="if(event.key==='Enter')addScope('scopeadd2')"><button class="primary" onclick="addScope('scopeadd2')">Add to scope</button></div>
<p class="muted">Saved in the project. Active tools refuse anything outside scope.
Wildcard <code>*.example.com</code> covers subdomains. Only test what you own or may test.</p>
<button onclick="togglePanel('scopepanel')">Close</button></div>
<div id="donatepanel"><h3>Donate - keep Fumbo free</h3>
<p>Fumbo is free and open source. Support algorethmpwd:</p>
<div class="setrow"><b style="width:110px">M-Pesa Till</b><code>4402875</code><button onclick="copyText('4402875')">Copy</button></div>
<div class="setrow"><b style="width:110px">BTC</b><code style="word-break:break-all">15MG2nFd9mpx1x2oR2shBfqiNjeo4VWEqk</code><button onclick="copyText('15MG2nFd9mpx1x2oR2shBfqiNjeo4VWEqk')">Copy</button></div>
<div class="setrow"><b style="width:110px">USDT TRC20</b><code style="word-break:break-all">TKtLZjLbsWa8st3Zr6qwzAewD1x5bdcFGs</code><button onclick="copyText('TKtLZjLbsWa8st3Zr6qwzAewD1x5bdcFGs')">Copy</button></div>
<div class="setrow"><b style="width:110px">USDT ERC20</b><code style="word-break:break-all">0x8c0b61567ab141f129fa114d0d74951b37290ac1</code><button onclick="copyText('0x8c0b61567ab141f129fa114d0d74951b37290ac1')">Copy</button></div>
<div class="setrow"><b style="width:110px">USDT BEP20</b><code style="word-break:break-all">0x8c0b61567ab141f129fa114d0d74951b37290ac1</code><button onclick="copyText('0x8c0b61567ab141f129fa114d0d74951b37290ac1')">Copy</button></div>
<img alt="BTC QR" width="140" src="/api/qr?text=bitcoin:15MG2nFd9mpx1x2oR2shBfqiNjeo4VWEqk">
<p class="muted">Check the network before sending crypto. Transfers cannot be reversed.</p>
<button onclick="togglePanel('donatepanel')">Close</button></div>
<div id="capanel"><h3>CA setup wizard</h3>
<ol>
<li>Proxy: <code>127.0.0.1:8080</code> (HTTP). Recommended: FoxyProxy extension, profile <b>Fumbo</b>, pattern <code>*</code> or your scope hosts, proxy 127.0.0.1:8080.</li>
<li>Download CA: <a href="/ca.pem">ca.pem</a> or browse <code>http://fumbo.local/ca.pem</code> through the proxy.</li>
<li>Install it as a trusted root: Chrome/Edge Settings, Privacy, Security, Manage certificates, Trusted Root. Firefox Settings, Privacy, View Certificates, Authorities, Import, trust for websites. Windows certmgr.msc Trusted Root. macOS Keychain Access, System, Always Trust. Android Settings, Security, Install certificate (CA). iOS install profile, then Settings, General, About, Certificate Trust Settings, enable.</li>
<li>Verify: open an HTTPS site in scope, it must appear in Proxy / History with no warning.</li>
</ol>
<details class="help"><summary>Cert warning?</summary>CA not trusted in that browser (Firefox has its own store), wrong proxy port, or site uses pinning. Re-import ca.pem, restart browser, check FoxyProxy profile is on.</details>
<p><a href="https://algorethmpwd.github.io/fumbo/#docs" target="_blank">Full CA docs</a></p>
<button onclick="togglePanel('capanel')">Close</button></div>
<div id="statusbar">
  <span id="sb-proxy"><span class="dot"></span>Proxy 127.0.0.1:8080</span>
  <span id="sb-scope">Scope: -</span>
  <span id="sb-intercept">Intercept off</span>
  <span class="right"><button id="updatebtn" onclick="showUpdatePanel()"></button><span id="sb-counts"></span><span id="sb-version"></span></span>
</div>
</div>
<div id="updatepanel"><h3 id="updatetitle">Update available</h3><pre id="updatenotes"></pre>
<p class="muted" id="updatefile"></p>
<button class="tbtn" id="updateinstallbtn" onclick="updateInstallFromPanel()">Update now (silent, restarts itself)</button>
<button class="tbtn" onclick="document.getElementById('updatepanel').style.display='none'">Later</button>
<div id="updatebarwrap"><div id="updatebar"></div></div>
<p class="muted" id="updatestatus"></p></div>
<div id="whatsnew"><h3 id="whatsnewtitle">What's new</h3><pre id="whatsnewnotes"></pre>
<button class="tbtn" onclick="dismissWhatsNew()">Got it</button></div>
<div id="ctxmenu"></div>
<div id="toasts"></div>

<div class="rz e" data-rz="e"></div><div class="rz w" data-rz="w"></div><div class="rz s" data-rz="s"></div><div class="rz se" data-rz="se"></div>
<script>
// One title bar only: the dark menu bar IS the title bar inside the
// native frameless window (?frameless=1, set by fumbo-desktop).
// In a plain browser / Chrome app window the native bar is the only
// one and the in-page window controls stay hidden.
if (new URLSearchParams(location.search).get('frameless') === '1') document.body.classList.add('frameless');
function winCtl(a){ if (window.ipc) window.ipc.postMessage(a); }
document.getElementById('menubar').addEventListener('mousedown', e => {
  if (!document.body.classList.contains('frameless')) return;
  if (e.target.closest('button,a,input,select,.dropdown')) return;
  winCtl('drag');
});
document.getElementById('menubar').addEventListener('dblclick', e => {
  if (e.target.closest('button,a,input,select')) return;
  winCtl('max');
});
document.querySelectorAll('.rz').forEach(el => el.addEventListener('mousedown', e => { e.preventDefault(); winCtl('resize:' + el.dataset.rz); }));
const list = document.getElementById('list');
const detail = document.getElementById('detail');
const ALL_TABS = ['dashboard','history','sitemap','repeater','intruder','issues','collaborator','decoder','comparer','sequencer','organizer','hunt','labs','scoreboard','graph','phone','bounty','more','intercept','api','report','logger','search'];
let tab = location.hash.slice(1);
if (tab === 'oast') tab = 'collaborator';
if (!ALL_TABS.includes(tab)) tab = 'dashboard';
function gotoTab(name){ interceptSig = ''; tab = name; location.hash = name;
  if (!openTools.includes(name)) openTools.push(name);
  document.querySelectorAll('button.tab').forEach(x => x.className = 'tab' + (x.dataset.tab === name ? ' active' : ''));
  renderToolstrip();
  load(); }
document.querySelectorAll('button.tab').forEach(x => x.className = 'tab' + (x.dataset.tab === tab ? ' active' : ''));
let interceptOn = false;
let lastStatus = null;
let interceptSig = '';

/* --- shell: theme, density, menus, toasts, open-tool strip --- */
function setTheme(t){ document.documentElement.dataset.theme = t; try{localStorage.setItem('fumbo-theme',t);}catch(e){} }
function setDensity(d){ document.body.dataset.density = d; try{localStorage.setItem('fumbo-density',d);}catch(e){} }
try{ setTheme(localStorage.getItem('fumbo-theme') || 'dark'); setDensity(localStorage.getItem('fumbo-density') || 'compact'); }catch(e){}
function toast(msg, err){
  const box = document.getElementById('toasts');
  const el = document.createElement('div');
  el.className = 'toast' + (err ? ' err' : '');
  el.textContent = msg;
  box.appendChild(el);
  setTimeout(() => el.remove(), 4200);
}
document.querySelectorAll('.menu > button[data-menu]').forEach(b => b.onclick = e => {
  const m = b.parentElement, was = m.classList.contains('open');
  document.querySelectorAll('.menu.open').forEach(x => x.classList.remove('open'));
  if (!was) m.classList.add('open');
  e.stopPropagation();
});
document.addEventListener('click', e => {
  if (!e.target.closest('.menu')) document.querySelectorAll('.menu.open').forEach(x => x.classList.remove('open'));
  if (!e.target.closest('#ctxmenu')) hideCtx();
});
const TAB_LABELS = {dashboard:'Dashboard',history:'Proxy / History',sitemap:'Target / Site map',repeater:'Repeater',intruder:'Intruder',issues:'Scanner / Issues',collaborator:'Collaborator',decoder:'Decoder',comparer:'Comparer',sequencer:'Sequencer',organizer:'Organizer',hunt:'Hunt',labs:'Labs',scoreboard:'Scoreboard',graph:'Graph',bounty:'Bounty',phone:'Phone',more:'Settings / More',intercept:'Intercept',api:'API import',report:'Report',logger:'Logger',search:'Search'};
let openTools = ['dashboard'];
function renderToolstrip(){
  const strip = document.getElementById('toolstrip');
  strip.innerHTML = openTools.map(t =>
    `<span class="opentab ${t === tab ? 'active' : ''}" data-open="${t}">${TAB_LABELS[t] || t}` +
    (t === 'dashboard' ? '' : `<button class="x" data-close="${t}" title="Close tab">x</button>`) + '</span>').join('');
  strip.querySelectorAll('[data-open]').forEach(el => el.onclick = e => {
    if (e.target.dataset.close) return;
    gotoTab(el.dataset.open);
  });
  strip.querySelectorAll('[data-close]').forEach(el => el.onclick = e => {
    e.stopPropagation();
    openTools = openTools.filter(t => t !== el.dataset.close);
    if (tab === el.dataset.close) gotoTab(openTools[openTools.length - 1] || 'dashboard');
    else renderToolstrip();
  });
}
/* context menu on history rows */
function hideCtx(){ document.getElementById('ctxmenu').style.display = 'none'; }
document.addEventListener('contextmenu', e => {
  const tr = e.target.closest('tr.row[data-id]');
  if (!tr || tab !== 'history') return;
  e.preventDefault();
  const id = tr.dataset.id;
  const menu = document.getElementById('ctxmenu');
  menu.innerHTML =
    `<button data-act="open">Open request / response</button><hr>` +
    `<button data-act="repeater">Send to Repeater</button>` +
    `<button data-act="intruder">Send to Intruder</button>` +
    `<button data-act="organizer">Send to Organizer</button><hr>` +
    `<button data-act="copy">Copy URL</button>`;
  menu.style.display = 'block';
  menu.style.left = Math.min(e.clientX, innerWidth - 210) + 'px';
  menu.style.top = Math.min(e.clientY, innerHeight - 190) + 'px';
  menu.querySelectorAll('button').forEach(b => b.onclick = async () => {
    hideCtx();
    if (b.dataset.act === 'open') showHistory(id);
    else if (b.dataset.act === 'repeater') sendToRepeater(id);
    else if (b.dataset.act === 'intruder') sendToIntruder(id);
    else if (b.dataset.act === 'organizer') organize(id);
    else if (b.dataset.act === 'copy') {
      const en = await (await fetch('/api/history/' + id)).json();
      const url = en.scheme + '://' + en.host + ':' + en.port + en.path;
      if (navigator.clipboard) navigator.clipboard.writeText(url);
      toast('Copied ' + url);
    }
  });
});
/* sortable tables: click a header */
document.addEventListener('click', e => {
  const th = e.target.closest('th');
  if (!th || !th.closest('table') || !th.closest('#list')) return;
  const table = th.closest('table'), idx = [...th.parentElement.children].indexOf(th);
  const dir = th.dataset.dir === 'asc' ? -1 : 1;
  table.querySelectorAll('th').forEach(x => { x.dataset.dir = ''; const a = x.querySelector('.arr'); if (a) a.remove(); });
  th.dataset.dir = dir === 1 ? 'asc' : 'desc';
  th.insertAdjacentHTML('beforeend', ' <span class="arr">' + (dir === 1 ? '^' : 'v') + '</span>');
  const rows = [...table.querySelectorAll('tbody tr')];
  rows.sort((a, b) => {
    const av = a.children[idx] ? a.children[idx].textContent.trim() : '';
    const bv = b.children[idx] ? b.children[idx].textContent.trim() : '';
    const an = parseFloat(av), bn = parseFloat(bv);
    const cmp = (!isNaN(an) && !isNaN(bn) && /^[\d.]+/.test(av) && /^[\d.]+/.test(bv)) ? an - bn : av.localeCompare(bv);
    return cmp * dir;
  });
  rows.forEach(r => table.querySelector('tbody').appendChild(r));
});
/* numbered code pane */
function codePane(text){
  const lines = colorHttp(text).split('\n');
  return '<div class="code">' + lines.map((l, i) =>
    `<div class="ln"><span class="no">${i + 1}</span><span class="tx">${l || ' '}</span></div>`).join('') + '</div>';
}
function updateStatusbar(st, histCount, issueCount, oastCount){
  const scope = (st.scope || []).join(', ') || '(empty)';
  document.getElementById('sb-scope').textContent = 'Scope: ' + scope;
  document.getElementById('sb-intercept').textContent = 'Intercept ' + (st.intercept ? 'on' : 'off');
  document.getElementById('sb-counts').textContent =
    'History ' + histCount + '   Issues ' + issueCount + '   Collaborator ' + oastCount;
  document.getElementById('sb-version').textContent = 'Fumbo ' + (st.version || '');
  document.getElementById('menu-version').textContent = 'v' + (st.version || '');
  document.getElementById('menu-scope').textContent = scope;
  currentScope = st.scope || [];
  renderScope();
  if (!currentScope.length && !window.__scopeWarned) { window.__scopeWarned = true; togglePanel('scopepanel'); }
}

function colorHttp(text){
  const lines = String(text == null ? '' : text).split('\n');
  return lines.map((line, i) => {
    const e = esc(line);
    if (i === 0) {
      return e.replace(/^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT)\b/, '<span class="http-method">$1</span>')
              .replace(/^(HTTP\/[0-9.]+) (\d{3})/, '<span class="http-status">$1 $2</span>');
    }
    const m = e.match(/^([A-Za-z0-9-]+):/);
    if (m) return '<span class="http-head">' + m[1] + '</span>' + e.slice(m[1].length);
    return e;
  }).join('\n');
}
function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));}
async function load(){
  const mainEl = document.querySelector('main');
  if (mainEl && !window.__paneDragged) {
    mainEl.style.gridTemplateColumns = (tab === 'dashboard' || tab === 'repeater' || tab === 'intruder' || tab === 'collaborator' || tab === 'scoreboard' || tab === 'bounty')
      ? '2.4fr 5px 1fr' : '1.15fr 5px 1fr';
  }
  if (!list.innerHTML) list.innerHTML = '<div class="loading">Loading...</div>';
  const st = await (await fetch('/api/status')).json();
  document.getElementById('scope').innerHTML = 'Scope <b>' + esc(st.scope.length ? st.scope.join(', ') : '(empty)') + '</b>';
  interceptOn = st.intercept;
  lastStatus = st;
  const btn = document.getElementById('intercept');
  btn.innerHTML = btn.innerHTML.replace(/Intercept: (on|off)/, 'Intercept: ' + (interceptOn ? 'on' : 'off'));
  if (!/Intercept:/.test(btn.textContent)) btn.textContent = 'Intercept: ' + (interceptOn ? 'on' : 'off');
  btn.className = 'tbtn ' + (interceptOn ? 'on' : 'off');
  const pending = await (await fetch('/api/intercept/pending')).json();
  document.getElementById('pendingcount').textContent = pending.length ? pending.length + ' held' : '';
  const bar = document.getElementById('interceptbar');
  if (pending.length && tab !== 'intercept') {
    bar.style.display = 'block';
    bar.textContent = pending.length + ' request(s) held by intercept. Open the Intercept tab.';
  } else { bar.style.display = 'none'; }
  const oast = await (await fetch('/api/oast')).json();
  document.getElementById('oastcount').textContent = oast.interactions.length ? String(oast.interactions.length) : '';
  const issues = await (await fetch('/api/issues?limit=500')).json();
  const histCount = (await (await fetch('/api/history?limit=500')).json()).length;
  updateStatusbar(st, histCount, issues.length, oast.interactions.length);
  document.getElementById('issuecount').textContent = issues.length ? String(issues.length) : '';
  if (tab === 'dashboard') return loadDashboard(st, issues, oast);
  if (tab === 'history') return loadHistory();
  if (tab === 'repeater') return loadRepeater();
  if (tab === 'intruder') return loadIntruder();
  if (tab === 'collaborator') return loadCollaborator();
  if (tab === 'decoder') return loadDecoder();
  if (tab === 'comparer') return loadComparer();
  if (tab === 'sequencer') return loadSequencer();
  if (tab === 'sitemap') return loadSitemap();
  if (tab === 'issues') return loadIssues(issues);
  if (tab === 'organizer') return loadOrganizer();
  if (tab === 'intercept') return loadIntercept(pending);
  if (tab === 'api') return loadApi();
  if (tab === 'report') return loadReport();
  if (tab === 'hunt') return loadHunt();
  if (tab === 'logger') return loadLogger();
  if (tab === 'search') return loadSearch();
  if (tab === 'labs') return loadLabs();
  if (tab === 'scoreboard') return loadScoreboard();
  if (tab === 'bounty') return loadBounty();
  if (tab === 'graph') return loadGraph();
  if (tab === 'phone') return loadPhone();
  if (tab === 'more') return loadMore();
}
async function loadHistory(){
  const q = document.getElementById('search').value;
  const data = await (await fetch('/api/history?limit=200' + (q ? '&text=' + encodeURIComponent(q) : ''))).json();
  if (!data.length) { list.innerHTML = '<div class="empty">No history. Browse via proxy 127.0.0.1:8080 (trust the CA), or crawl a seed.</div>'; return; }
  list.innerHTML = '<table class="histtable"><thead><tr><th>#</th><th>Method</th><th>Host</th><th>Path</th><th>Status</th><th>Length</th><th>Time</th><th>Source</th></tr></thead><tbody>' +
    data.map(e => `<tr class="row" data-id="${e.id}"><td>${e.id}</td><td>${esc(e.method)}</td><td>${esc(e.host)}</td><td>${esc(e.path)}</td><td>${esc(e.status)}</td><td>${(e.resp_body||'').length}</td><td>${e.duration_ms} ms</td><td>${esc(e.source)}</td></tr>`).join('') +
    '</tbody></table>';
  list.querySelectorAll('tr.row').forEach(tr => tr.onclick = () => showHistory(tr.dataset.id));
}
let prettyOn = true;
function prettyBody(head, body){
  if (!prettyOn) return head + '\n' + body;
  let out = body;
  try { out = JSON.stringify(JSON.parse(body), null, 2); } catch(e) {}
  return head + '\n' + out;
}
async function showHistory(id){
  const e = await (await fetch('/api/history/' + id)).json();
  window.__hist = e;
  detail.innerHTML = `<h3>#${e.id} ${esc(e.method)} ${esc(e.scheme)}://${esc(e.host)}:${e.port}${esc(e.path)}</h3>
    <p>Status <span class="tag">${esc(e.status)}</span> - length ${(e.resp_body||'').length} - ${e.duration_ms} ms - source ${esc(e.source)}</p>
    <button class="primary" onclick="sendToRepeater(${e.id})">Send to Repeater</button>
    <button onclick="sendToIntruder(${e.id})">Send to Intruder</button>
    <button onclick="organize(${e.id})">Send to Organizer</button>
    <button class="off" onclick="prettyOn=!prettyOn;showHistory(${e.id})">${prettyOn ? 'Raw' : 'Pretty'}</button>
    <button onclick="inspectEntry(${e.id})">Inspector</button>
    <button onclick="ai(${e.id},'explain')">AI explain (BYOK)</button>
    <div class="split">
      <div class="pane"><h4>Request</h4>${codePane(prettyBody(e.req_head, e.req_body))}</div>
      <div class="pane"><h4>Response</h4>${codePane(prettyBody(e.resp_head, e.resp_body))}</div>
    </div>
    <pre id="aiout"></pre>`;
}
async function entryRaw(id){
  const e = await (await fetch('/api/history/' + id)).json();
  return {e, raw: e.req_head + '\r\n\r\n' + (e.req_body || '')};
}
async function sendToRepeater(id){
  const {e, raw} = await entryRaw(id);
  repeaterTabs.push({scheme:e.scheme, host:e.host, port:e.port, raw:raw, sends:[], last:null});
  repeaterIdx = repeaterTabs.length - 1;
  repeaterState = repeaterTabs[repeaterIdx];
  gotoTab('repeater');
}
async function sendToIntruder(id){
  const {e, raw} = await entryRaw(id);
  intruderState = {scheme:e.scheme, host:e.host, port:e.port, raw:raw, payloads:intruderState.payloads, mode:intruderState.mode, results:[]};
  gotoTab('intruder');
}
function treeHtml(node){
  const eps = (node.endpoints || []).map(e =>
    ` <span class="tag">${esc(e.method)}</span> ${esc(e.status)}${e.params && e.params.length ? ' <span class="params">?'+e.params.map(esc).join('&amp;')+'</span>' : ''}${e.in_scope ? '' : ' <span class="oos">out of scope</span>'}`).join('');
  const kids = (node.children || []).map(c => `<li>/${esc(c.name)}${treeHtml(c)}</li>`).join('');
  return eps + (kids ? `<ul>${kids}</ul>` : '');
}
async function loadSitemap(){
  const data = await (await fetch('/api/sitemap')).json();
  const scopeBox = '<div class="tree"><h3>Scope</h3><div id="scopelist"></div>' +
    '<div class="setrow"><input id="scopeadd2" placeholder="host or *.example.com" onkeydown="if(event.key===\'Enter\')addScope(\'scopeadd2\')"><button class="primary" onclick="addScope(\'scopeadd2\')">Add</button></div>' +
    (currentScope.length ? '' : '<p style="color:var(--warn)">Scope empty: active tools refuse everything.</p>') + '</div>';
  if (!data.hosts.length) { list.innerHTML = scopeBox + '<div class="empty">No site map. Crawl a seed or proxy traffic.</div>'; renderScope(); return; }
  list.innerHTML = scopeBox + '<div class="tree">' + data.hosts.map(h =>
    `<div><span class="host">${esc(h.host)}</span> ${h.endpoint_count} endpoints ${h.in_scope ? '' : '<span class="oos">out of scope</span>'}${treeHtml(h.tree)}</div>`
  ).join('') + '</div>';
  renderScope();
  detail.innerHTML = '<h3>Target</h3><p>Scope left, site map below.</p><button onclick="aiSitemap()">AI suggest tests from site map (BYOK)</button><pre id="aiout"></pre>';
}
async function loadIssues(all){
  const sev = document.getElementById('severity').value;
  const data = sev ? all.filter(f => f.severity === sev) : all;
  const scanBar = '<div class="tool"><b>Scanner</b> ' +
    '<button onclick="scanControl(\'pause\')">Pause scan</button> ' +
    '<button onclick="scanControl(\'resume\')">Resume scan</button> ' +
    '<button class="off" onclick="scanControl(\'cancel\')">Cancel scan</button> ' +
    '<button onclick="deepChecks()">Deep checks on seed</button> <span id="scanstate"></span></div>';
  if (!data.length) { list.innerHTML = scanBar + '<div class="empty">No issues. Run a crawl or scan.</div>'; return; }
  list.innerHTML = scanBar + '<table><thead><tr><th>#</th><th>Severity</th><th>Issue</th><th>Host</th><th>Path</th><th>Param</th></tr></thead><tbody>' +
    data.map(f => `<tr class="row" data-id="${f.id}"><td>${f.id}</td><td><span class="chip chip-${esc(f.severity)}">${esc(f.severity)}</span></td><td>${esc(f.title)}</td><td>${esc(f.host)}</td><td>${esc(f.path)}</td><td>${esc(f.param)}</td></tr>`).join('') +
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
    <a  href="/api/report/bounty?issue=${f.id}&platform=hackerone" target="_blank">HackerOne report</a>
    <a  href="/api/report/bounty?issue=${f.id}&platform=bugcrowd" target="_blank">Bugcrowd report</a>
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
function interceptWhy(st, pending){
  const d = (st && st.intercept_diag) || {};
  if (pending.length) return pending.length + ' request(s) held now. Edit below, then Forward or Drop. Auto-forward after 120s.';
  if (!interceptOn) return 'Intercept is OFF. Turn it on, then browse. Turning it off forwards everything held.';
  if (!d.proxy_requests) return 'Intercept is ON but NO traffic has reached Fumbo yet. In FoxyProxy select the Fumbo profile (HTTP, 127.0.0.1, 8080), not Off/Patterns, and remove localhost/127.0.0.1 from bypass/no-proxy. Test: open http://fumbo.local/ - it must load.';
  if (d.tls_errors && d.last_reason && d.last_reason.indexOf('TLS handshake') === 0) return 'HTTPS reached Fumbo but TLS failed: the browser does not trust the Fumbo CA yet. Open CA setup, import ca.pem as a trusted root authority, restart the browser, then browse again. Last host: ' + (d.last_host || '?');
  if (d.last_host && !d.last_in_scope) return 'Last traffic was ' + d.last_host + ', which is OUT OF SCOPE, so it passed through untouched and was not held. Add it to Scope (top bar) or clear scope for learning mode, then browse again.';
  return 'Intercept is ON and traffic is reaching Fumbo (' + d.proxy_requests + ' seen, ' + (d.held_total || 0) + ' held so far). Browse an in-scope page; the request pauses here. Last: ' + (d.last_scheme || '') + ' ' + (d.last_host || '') + ' - ' + (d.last_reason || '');
}
async function loadIntercept(pending){
  const st = lastStatus || await (await fetch('/api/status')).json();
  const ws = await (await fetch('/api/ws/pending')).json().catch(() => ({hold:false,pending:[]}));
  const sig = JSON.stringify([interceptOn, pending.map(p=>p.id), ws.hold, ws.pending.map(f=>f.id), st.intercept_diag]);
  // Do not wipe an in-progress edit on the 1s refresh.
  if (sig === interceptSig && document.querySelector('.heldcard textarea')) return;
  interceptSig = sig;
  const d = st.intercept_diag || {};
  let html = '<div class="interceptwrap"><div class="intercepthead"><h2>Intercept</h2>' +
    '<span class="queuecount">' + pending.length + ' held</span>' +
    '<button class="' + (interceptOn ? 'off' : 'primary') + '" onclick="toggleIntercept()">' + (interceptOn ? 'Turn intercept OFF (forward held)' : 'Turn intercept ON') + '</button>' +
    (pending.length ? '<button class="primary" onclick="decideAll(\'forward-all\')">Forward all</button><button class="off" onclick="decideAll(\'drop-all\')">Drop all</button>' : '') +
    '<span>Proxy 127.0.0.1:8080 - scope: ' + esc((st.scope||[]).join(', ') || '(empty = hold everything)') + '</span></div>' +
    '<div class="diagbox"><b>Why:</b> ' + esc(interceptWhy(st, pending)) +
    '<br>Seen by proxy: ' + (d.proxy_requests||0) + ' - CONNECT: ' + (d.connect_requests||0) + ' - TLS ok: ' + (d.tls_handshakes||0) + ' - TLS failed: ' + (d.tls_errors||0) + ' - held total: ' + (d.held_total||0) + ' - forwarded: ' + (d.forwarded||0) + ' - dropped: ' + (d.dropped||0) + ' - out of scope: ' + (d.out_of_scope||0) +
    (d.last_host && !d.last_in_scope ? ' <button onclick="addScopeHost(\'' + esc(d.last_host) + '\')">Add ' + esc(d.last_host) + ' to scope</button>' : '') +
    ' <button onclick="togglePanel(\'capanel\')">CA / FoxyProxy setup</button></div>';
  if (!pending.length) html += '<div class="empty">Nothing held. Keys: <span class="kbd">f</span> forward first held, <span class="kbd">d</span> drop first held.</div>';
  html += pending.map(p =>
    '<div class="heldcard"><b>Held #' + p.id + ': ' + esc(p.method) + ' ' + esc(p.scheme) + '://' + esc(p.host) + esc(p.path) + '</b> <span>held ' + Math.max(0, Math.round((Date.now() - (p.held_at_ms||Date.now()))/1000)) + 's</span>' +
    '<div class="heldactions"><button class="primary" onclick="decide(' + p.id + ',\'forward\')">Forward edited (f)</button>' +
    '<button class="off" onclick="decide(' + p.id + ',\'drop\')">Drop (d)</button></div>' +
    '<textarea id="held-' + p.id + '" spellcheck="false">' + esc(p.raw) + '</textarea></div>').join('');
  html += '<div class="heldcard"><b>WebSocket frames: ' + ws.pending.length + ' held</b> ' +
    '<button onclick="wsHoldIntercept(' + (!ws.hold) + ')">' + (ws.hold ? 'Turn WS hold off' : 'Turn WS hold on') + '</button>' +
    ws.pending.map(f => '<div>#' + f.id + ' ' + esc(f.direction) + '<div class="heldactions"><button class="primary" onclick="wsDecideIntercept(' + f.id + ',\'forward\')">Forward frame</button><button class="off" onclick="wsDecideIntercept(' + f.id + ',\'drop\')">Drop frame</button></div><textarea id="wsheld-' + f.id + '">' + esc(f.payload) + '</textarea></div>').join('') + '</div>';
  html += '</div>';
  list.innerHTML = html;
  detail.innerHTML = '<h3>Intercept</h3><p>Requests pause here before they reach the server. Edit the raw request, Forward sends your edited version, Drop blocks it.</p><p>If nothing appears, read the Why box: no traffic (FoxyProxy), out of scope, or CA not trusted.</p>';
}
async function toggleIntercept(){
  const res = await fetch('/api/intercept', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({on: !interceptOn})});
  const data = await res.json();
  interceptOn = data.intercept;
  interceptSig = '';
  toast('Intercept ' + (interceptOn ? 'ON - browse an in-scope page' : 'OFF' + (data.released ? ', forwarded ' + data.released + ' held' : '')));
  load();
}
async function addScopeHost(host){
  if (!currentScope.includes(host)) currentScope.push(host);
  await saveScope();
  interceptSig = '';
  toast(host + ' added to scope - browse again');
  load();
}
async function decideAll(action){
  await fetch('/api/intercept/' + action, {method:'POST'});
  interceptSig = '';
  load();
}
async function wsHoldIntercept(on){
  await fetch('/api/ws/hold', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({on:on})});
  interceptSig = '';
  load();
}
async function wsDecideIntercept(id, action){
  const el = document.getElementById('wsheld-' + id);
  await fetch('/api/ws/pending/' + id + '/' + action, {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({payload: el ? el.value : ''})});
  interceptSig = '';
  load();
}

async function loadDashboard(st, issues, oast){
  const hist = await (await fetch('/api/history?limit=500')).json();
  const sevOrder = ['critical','high','medium','low','info'];
  const sevColors = {critical:'#e05a4e',high:'#d8a13a',medium:'#d8a13a',low:'#8aa3b8',info:'#767676'};
  const counts = {};
  issues.forEach(f => counts[f.severity] = (counts[f.severity] || 0) + 1);
  const maxSev = Math.max(1, ...sevOrder.map(x => counts[x] || 0));
  const hosts = [...new Set(hist.map(e => e.host))];
  list.innerHTML =
    '<div class="section"><h2>Project</h2><dl class="kv">' +
    '<dt>Version</dt><dd>Fumbo ' + esc(st.version || '') + '</dd>' +
    '<dt>Proxy</dt><dd>127.0.0.1:8080, intercept ' + (st.intercept ? 'on' : 'off') + '</dd>' +
    '<dt>Scope</dt><dd>' + esc((st.scope || []).join(', ') || '(empty - active tools refuse)') + '</dd>' +
    '<dt>Hosts seen</dt><dd>' + hosts.length + (hosts.length ? ' (' + esc(hosts.slice(0, 6).join(', ')) + (hosts.length > 6 ? ', ...' : '') + ')' : '') + '</dd>' +
    '<dt>History</dt><dd>' + hist.length + ' requests</dd>' +
    '<dt>Collaborator</dt><dd>' + oast.interactions.length + ' interactions</dd>' +
    '<dt>AI (BYOK)</dt><dd>' + esc((st.ai && st.ai.provider) || 'not configured') + '</dd>' +
    '</dl></div>' +
    '<div class="section"><h2>Issues by severity (' + issues.length + ')</h2>' +
    sevOrder.map(x => `<div class="sevbar"><span class="name">${x}</span><span class="track"><span class="fill" style="display:block;width:${Math.round((counts[x]||0)/maxSev*100)}%;background:${sevColors[x]}"></span></span><span class="n">${counts[x] || 0}</span></div>`).join('') +
    '</div>' +
    '<div class="section" style="padding:0"><h2 style="padding:10px 14px 0">Recent activity</h2>' +
    (hist.length
      ? '<table><thead><tr><th>#</th><th>Method</th><th>Host</th><th>Path</th><th>Status</th><th>Length</th><th>Time</th><th>Source</th></tr></thead><tbody>' +
        hist.slice(0, 14).map(e => `<tr class="row" data-id="${e.id}"><td>${e.id}</td><td>${esc(e.method)}</td><td>${esc(e.host)}</td><td>${esc(e.path)}</td><td>${esc(e.status)}</td><td class="num">${(e.resp_body||'').length}</td><td class="num">${e.duration_ms} ms</td><td>${esc(e.source)}</td></tr>`).join('') +
        '</tbody></table>'
      : '<div class="empty">No traffic yet. Crawl a seed, start a lab, or browse via the proxy.</div>') +
    '</div>' +
    '<div class="section" style="padding:0"><h2 style="padding:10px 14px 0">Latest issues</h2>' +
    (issues.length
      ? '<table><thead><tr><th>#</th><th>Severity</th><th>Issue</th><th>Host</th><th>Path</th></tr></thead><tbody>' +
        issues.slice(0, 10).map(f => `<tr class="row" data-issue="${f.id}"><td>${f.id}</td><td><span class="sev sev-${esc(f.severity)}">${esc(f.severity)}</span></td><td>${esc(f.title)}</td><td>${esc(f.host)}</td><td>${esc(f.path)}</td></tr>`).join('') +
        '</tbody></table>'
      : '<div class="empty">None recorded.</div>') +
    '</div>';
  list.querySelectorAll('tr.row[data-id]').forEach(tr => tr.onclick = () => { gotoTab('history'); setTimeout(() => showHistory(tr.dataset.id), 60); });
  list.querySelectorAll('tr.row[data-issue]').forEach(tr => tr.onclick = () => { gotoTab('issues'); setTimeout(() => showIssue(tr.dataset.issue), 60); });
  const fr = await (await fetch('/api/firstrun')).json();
  const sb = await (await fetch('/api/scoreboard')).json();
  const sbLine = sb.labs.filter(l => l.status === 'run').map(l => esc(l.name) + ' ' + esc(l.recall_text)).join(' - ');
  detail.innerHTML =
    (fr.done ? '' :
      '<h3>First run</h3><ol class="actions">' +
      '<li>1. Set scope <input id="fr-scope" placeholder="example.com" size="18"> <button onclick="frSetScope()">Save scope</button></li>' +
      '<li>2. <a href="/ca.pem">Download the CA</a> and trust it in your browser/OS</li>' +
      '<li>3. <button onclick="launchBrowser()">Launch isolated browser via proxy</button></li>' +
      '<li><button class="off" onclick="frDone()">Done, hide this</button></li></ol>') +
    '<h3>Quick actions</h3><ul class="actions">' +
    '<li><a href="#" onclick="gotoTab(\'labs\');return false">Start a lab</a><span class="desc">local practice target</span></li>' +
    '<li><a href="#" onclick="document.getElementById(\'seed\').focus();return false">Crawl a seed</a><span class="desc">passive checks included</span></li>' +
    '<li><a href="#" onclick="gotoTab(\'history\');return false">Review history</a><span class="desc">request / response, right-click for actions</span></li>' +
    '<li><a href="#" onclick="gotoTab(\'repeater\');return false">Open Repeater</a><span class="desc">Ctrl+R from a history item</span></li>' +
    '<li><a href="#" onclick="gotoTab(\'collaborator\');return false">Generate Collaborator payload</a><span class="desc">server callback catcher</span></li>' +
    '<li><a href="#" onclick="gotoTab(\'hunt\');return false">Plan an agent hunt</a><span class="desc">approval queue, budget capped</span></li>' +
    '<li><a href="#" onclick="gotoTab(\'report\');return false">Export report</a><span class="desc">HTML, Markdown, JSON</span></li>' +
    '<li><a href="#" onclick="gotoTab(\'scoreboard\');return false">Lab scoreboard</a><span class="desc">' + sbLine + '</span></li>' +
    '<li><a href="#" onclick="gotoTab(\'bounty\');return false">Bounty writer</a><span class="desc">HackerOne, Bugcrowd, Intigriti</span></li>' +
    '</ul>' +
    '<h3 style="margin-top:16px">Scope</h3><p>' + esc((st.scope || []).join(', ') || '(empty)') + '</p>' +
    '<p>Active tools refuse out-of-scope hosts before any socket opens. Set scope at launch: <span class="kbd">fumbo serve --scope host</span></p>' +
    '<h3 style="margin-top:16px">Session</h3><dl class="kv">' +
    '<dt>Intercept</dt><dd>' + (st.intercept ? 'on' : 'off') + '</dd>' +
    '<dt>Collaborator</dt><dd>' + ((oast.listeners || []).length ? oast.listeners.map(l => esc(l.protocol) + ' ' + esc(l.addr)).join(', ') : 'no listener') + '</dd>' +
    '<dt>AI provider</dt><dd>' + esc((st.ai && st.ai.provider) || '-') + '</dd>' +
    '<dt>AI key</dt><dd>' + esc((st.ai && st.ai.key_status) || '-') + '</dd></dl>';
}

async function frSetScope(){
  const v = document.getElementById('fr-scope').value.trim();
  if (!v) { toast('Enter a scope host first', true); return; }
  await fetch('/api/scope', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({scope:[v]})});
  toast('Scope set to ' + v);
  load();
}
async function frDone(){
  await fetch('/api/firstrun/done', {method:'POST', headers:{'Content-Type':'application/json'}, body: '{}'});
  load();
}
let repeaterTabs = [{scheme:'https', host:'', port:443, raw:'GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n', sends:[], last:null}];
let repeaterIdx = 0;
let repeaterState = repeaterTabs[0];
function repSync(){ repeaterTabs[repeaterIdx] = repeaterState; }
function repSwitch(i){ repSave(); repeaterIdx = i; repeaterState = repeaterTabs[i]; loadRepeater(); }
function repNew(){ repSave(); repeaterTabs.push({scheme:'https', host:'', port:443, raw:'GET / HTTP/1.1\r\nHost: \r\nConnection: close\r\n\r\n', sends:[], last:null}); repeaterIdx = repeaterTabs.length - 1; repeaterState = repeaterTabs[repeaterIdx]; loadRepeater(); }
function repClose(i){ repeaterTabs.splice(i, 1); if (!repeaterTabs.length) repeaterTabs.push({scheme:'https', host:'', port:443, raw:'GET / HTTP/1.1\r\nHost: \r\n\r\n', sends:[], last:null}); repeaterIdx = Math.min(repeaterIdx, repeaterTabs.length - 1); repeaterState = repeaterTabs[repeaterIdx]; loadRepeater(); }
function repSave(){
  const raw = document.getElementById('rep-raw');
  if (!raw) return;
  repeaterState.scheme = document.getElementById('rep-scheme').value;
  repeaterState.host = document.getElementById('rep-host').value.trim();
  repeaterState.port = parseInt(document.getElementById('rep-port').value || '443', 10);
  repeaterState.raw = raw.value;
  repSync();
}
function gutterSync(ta){
  const g = document.getElementById('rep-gutter');
  if (!g) return;
  const n = ta.value.split('\n').length;
  g.innerHTML = Array.from({length:n}, (_, i) => i + 1).join('<br>');
  g.scrollTop = ta.scrollTop;
}
async function loadRepeater(){
  const hist = await (await fetch('/api/history?limit=100')).json();
  const r = repeaterState;
  list.innerHTML = `<div class="tool">
    <div class="subtabs">${repeaterTabs.map((t, i) =>
      `<span class="subtab ${i === repeaterIdx ? 'active' : ''}" onclick="repSwitch(${i})">${i + 1}${t.host ? ' ' + esc(t.host) : ''}<button class="x" onclick="event.stopPropagation();repClose(${i})" title="Close">x</button></span>`).join('')}
      <button class="off" onclick="repNew()" title="New request tab">+</button></div>
    <label>Load from history</label>
    <select id="rep-history"><option value="">pick a history item</option>
    ${hist.map(e => `<option value="${e.id}">#${e.id} ${esc(e.method)} ${esc(e.host)}${esc(e.path)} ${esc(e.status)}</option>`).join('')}</select>
    <button class="off" onclick="repLoadHistory()">Load</button><br>
    <label>Scheme</label> <select id="rep-scheme" onchange="document.getElementById('rep-tls').checked=this.value==='https'"><option ${r.scheme==='https'?'selected':''}>https</option><option ${r.scheme==='http'?'selected':''}>http</option></select>
    <label>Host</label> <input id="rep-host" value="${esc(r.host)}" size="26" placeholder="target host">
    <label>Port</label> <input id="rep-port" type="number" value="${r.port}" style="width:80px">
    <label><input type="checkbox" id="rep-tls" ${r.scheme==='https'?'checked':''} onchange="document.getElementById('rep-scheme').value=this.checked?'https':'http'"> TLS</label>
    <h4>Request</h4>
    <div class="editor"><div class="gutter" id="rep-gutter"></div><textarea id="rep-raw" rows="14" spellcheck="false" oninput="gutterSync(this)" onscroll="gutterSync(this)">${esc(r.raw)}</textarea></div>
    <div style="margin-top:8px"><button class="primary" onclick="repSend()">Send</button>
    <span id="rep-status" style="color:var(--muted)"></span></div>
    <h4>Response</h4><div id="rep-response">${r.last ? codePane(r.last) : '<div class="empty">No response yet.</div>'}</div></div>`;
  gutterSync(document.getElementById('rep-raw'));
  detail.innerHTML = '<h3>Repeater sends</h3>' + (r.sends.length
    ? r.sends.map((x,i) => `<div class="tree">#${i+1} ${esc(x.when)} status ${esc(x.status)} length ${x.length} ${x.ms} ms history #${x.history_id}</div>`).join('')
    : '<p>No sends yet this session.</p>');
}
async function repLoadHistory(){
  const id = document.getElementById('rep-history').value;
  if (!id) return;
  await sendToRepeater(id);
}
async function repSend(){
  const scheme = document.getElementById('rep-scheme').value;
  const host = document.getElementById('rep-host').value.trim();
  const port = parseInt(document.getElementById('rep-port').value || (scheme==='https'?'443':'80'), 10);
  const raw = document.getElementById('rep-raw').value;
  Object.assign(repeaterState, {scheme, host, port, raw}); repSync();
  const statusEl = document.getElementById('rep-status');
  statusEl.textContent = 'sending...';
  const res = await fetch('/api/repeater', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({scheme, host, port, raw})});
  const data = await res.json();
  if (data.error) { statusEl.textContent = data.error; toast(data.error, true); return; }
  const text = data.response_head + '\n' + data.response_body;
  repeaterState.last = text;
  repeaterState.sends.unshift({when:new Date().toLocaleTimeString(), status:data.status, length:(data.response_body||'').length, ms:data.duration_ms, history_id:data.history_id});
  statusEl.textContent = 'status ' + data.status + ' length ' + (data.response_body||'').length + ' ' + data.duration_ms + ' ms';
  document.getElementById('rep-response').innerHTML = codePane(text);
  detail.innerHTML = '<h3>Repeater sends</h3>' + repeaterState.sends.map((x,i) =>
    `<div class="tree">#${i+1} ${esc(x.when)} status ${esc(x.status)} length ${x.length} ${x.ms} ms history #${x.history_id}</div>`).join('');
}
let intruderState = {scheme:'https', host:'', port:443, raw:'GET /search?q=\u00a7test\u00a7 HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n', payloads:'admin\ntest\n<svg onload=alert(1)>', mode:'sniper', results:[]};
function loadIntruder(){
  const r = intruderState;
  list.innerHTML = `<div class="tool"><h3>Intruder</h3>
    <p>Mark payload positions with \u00a7value\u00a7 in the request. One payload per line. Scope checked before sending.</p>
    <label>Scheme</label> <select id="int-scheme"><option ${r.scheme==='https'?'selected':''}>https</option><option ${r.scheme==='http'?'selected':''}>http</option></select>
    <label>Host</label> <input id="int-host" value="${esc(r.host)}" size="26" placeholder="target host">
    <label>Port</label> <input id="int-port" type="number" value="${r.port}" style="width:80px">
    <label>Attack type</label> <select id="int-mode">
      ${['sniper','battering-ram','pitchfork','cluster-bomb'].map(m => `<option ${r.mode===m?'selected':''}>${m}</option>`).join('')}</select>
    <button class="off" onclick="intMark()">Add \u00a7 \u00a7 around selection</button>
    <h4>Request template</h4><textarea id="int-raw" rows="12">${esc(r.raw)}</textarea>
    <h4>Payloads (one per line)</h4><textarea id="int-payloads" rows="6">${esc(r.payloads)}</textarea><br>
    <button class="primary" onclick="intStart()">Start attack</button> <span id="int-status"></span>
    <div id="int-results">${intResultsHtml(r.results)}</div></div>`;
  detail.innerHTML = '<h3>Intruder</h3><p>Mark positions, pick mode, attack.</p><details class=help><summary>Modes</summary>Sniper one at a time. Battering Ram same everywhere. Pitchfork in step. Cluster Bomb all combos.</details>';
}
function intResultsHtml(results){
  if (!results.length) return '<p>No results yet.</p>';
  return '<table><thead><tr><th>Payload</th><th>Status</th><th>Length</th><th>Time</th><th>History</th></tr></thead><tbody>' +
    results.map(x => `<tr class="row" onclick="showHistory(${x.history_id})"><td>${esc(x.position_values)}</td><td>${esc(x.status)}</td><td>${x.length}</td><td>${x.duration_ms} ms</td><td>#${x.history_id}</td></tr>`).join('') + '</tbody></table>';
}
function intMark(){
  const ta = document.getElementById('int-raw');
  const a = ta.selectionStart, b = ta.selectionEnd;
  ta.value = ta.value.slice(0,a) + '\u00a7' + ta.value.slice(a,b) + '\u00a7' + ta.value.slice(b);
  ta.focus();
}
async function intStart(){
  const scheme = document.getElementById('int-scheme').value;
  const host = document.getElementById('int-host').value.trim();
  const port = parseInt(document.getElementById('int-port').value || (scheme==='https'?'443':'80'), 10);
  const raw = document.getElementById('int-raw').value;
  const payloads = document.getElementById('int-payloads').value;
  const mode = document.getElementById('int-mode').value;
  intruderState = {scheme, host, port, raw, payloads, mode, results:[]};
  const lines = payloads.split('\n').map(x => x.trim()).filter(Boolean);
  document.getElementById('int-status').textContent = 'attacking...';
  const res = await fetch('/api/intruder', {method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({scheme, host, port, raw, mode, payload_sets:[lines], concurrency:10})});
  const data = await res.json();
  if (data.error) { document.getElementById('int-status').textContent = data.error; return; }
  intruderState.results = data.results;
  document.getElementById('int-status').textContent = 'sent ' + data.sent + ' requests';
  document.getElementById('int-results').innerHTML = intResultsHtml(data.results);
}
let collaboratorPayload = null;
async function loadCollaborator(){
  const data = await (await fetch('/api/oast')).json();
  document.getElementById('oastcount').textContent = data.interactions.length ? String(data.interactions.length) : '';
  const listeners = data.listeners || [];
  list.innerHTML = `<div class="tool"><h3>Collaborator</h3>
    <p>Server callback catcher. Place a payload URL where a target may fetch it (SSRF, XXE, blind injection). Callbacks are recorded below.</p>
    <p>Listeners: ${listeners.length ? listeners.map(l => esc(l.protocol) + ' ' + esc(l.addr) + ' running').join(', ') : 'none running in this serve. Start with: fumbo serve --oast-http 127.0.0.1:18080 --oast-dns 127.0.0.1:15353 (local), or fumbo oast serve on a VPS with your domain for real targets.'}</p>
    <button class="primary" onclick="collabGenerate()">Generate payload</button>
    <button class="off" onclick="loadCollaborator()">Poll interactions</button>
    <button onclick="oastDoctor()">OAST doctor</button> <span id="oastdoctor"></span>
    <div id="collab-payload">${collaboratorPayload ? collabPayloadHtml(collaboratorPayload) : '<p>No payload yet. Press Generate payload.</p>'}</div>
    <h4>Interactions (${data.interactions.length})</h4>
    <table><thead><tr><th>#</th><th>Protocol</th><th>Token</th><th>From</th><th>Detail</th></tr></thead><tbody>
    ${data.interactions.map(i => `<tr><td>${i.id}</td><td>${esc(i.protocol)}</td><td>${esc(i.token)}</td><td>${esc(i.source_ip)}</td><td>${esc(String(i.detail).split('\n')[0])}</td></tr>`).join('')}
    </tbody></table></div>`;
  detail.innerHTML = '<h3>Collaborator</h3><p>Callback server (OAST).</p><details class=help><summary>Help</summary>HTTP, DNS, SMTP callbacks with token and source. SSRF/XXE checks use it automatically.</details>';
}
function collabPayloadHtml(d){
  return `<p>Payload URL (copy into the target):<br><input id="collab-url" value="${esc(d.payload_url)}" size="60" readonly>
    <button onclick="copyText('collab-url')">Copy URL</button></p>
    <p>Payload host for DNS:<br><input id="collab-host" value="${esc(d.payload_host)}" size="60" readonly>
    <button onclick="copyText('collab-host')">Copy host</button></p>
    <p>Token: ${esc(d.token)}</p>`;
}
async function collabGenerate(){
  const data = await (await fetch('/api/oast/token', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({note:'collaborator-ui'})})).json();
  if (data.error) { document.getElementById('collab-payload').textContent = data.error; return; }
  collaboratorPayload = data;
  document.getElementById('collab-payload').innerHTML = collabPayloadHtml(data);
}
function copyText(id){
  const el = document.getElementById(id);
  el.select();
  if (navigator.clipboard) navigator.clipboard.writeText(el.value);
  toast('Copied ' + el.value);
}
function loadDecoder(){
  const ops = ['base64-encode','base64-decode','url-encode','url-decode','hex-encode','hex-decode','html-encode','html-decode','jwt','md5','sha1','sha256'];
  list.innerHTML = `<div class="tool"><h3>Decoder</h3>
    <label>Operation</label> <select id="dec-op">${ops.map(o => `<option>${o}</option>`).join('')}</select>
    <h4>Input</h4><textarea id="dec-input" rows="6" placeholder="paste text, token or JWT"></textarea><br>
    <button class="primary" onclick="decRun()">Decode / encode</button>
    <button class="off" onclick="document.getElementById('dec-input').value=document.getElementById('dec-output').value">Output to input</button>
    <h4>Output</h4><textarea id="dec-output" rows="6" readonly></textarea></div>`;
  detail.innerHTML = '<h3>Decoder</h3><p>Encode / decode, chainable.</p>';
}
async function decRun(){
  const res = await fetch('/api/decoder', {method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({op:document.getElementById('dec-op').value, input:document.getElementById('dec-input').value})});
  const data = await res.json();
  document.getElementById('dec-output').value = data.result || data.error || '';
}
function loadComparer(){
  list.innerHTML = `<div class="tool"><h3>Comparer</h3>
    <div class="split"><div class="pane"><h4>Left</h4><textarea id="cmp-left" rows="12"></textarea></div>
    <div class="pane"><h4>Right</h4><textarea id="cmp-right" rows="12"></textarea></div></div>
    <button onclick="cmpRun()">Compare</button>
    <h4>Diff (- left only, + right only)</h4><pre id="cmp-out"></pre></div>`;
  detail.innerHTML = '<h3>Comparer</h3><p>Diff two responses.</p>';
}
async function cmpRun(){
  const res = await fetch('/api/comparer', {method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({left:document.getElementById('cmp-left').value, right:document.getElementById('cmp-right').value})});
  const data = await res.json();
  document.getElementById('cmp-out').textContent = data.diff || data.error || '';
}
function loadSequencer(){
  list.innerHTML = `<div class="tool"><h3>Sequencer</h3>
    <p>Paste token samples, one per line. More samples, better verdict. Collect them with Intruder or Repeater first.</p>
    <textarea id="seq-input" rows="12" placeholder="one session token or reset code per line"></textarea><br>
    <button onclick="seqRun()">Analyse randomness</button>
    <h4>Analysis</h4><pre id="seq-out"></pre></div>`;
  detail.innerHTML = '<h3>Sequencer</h3><p>Token randomness tests.</p>';
}
async function seqRun(){
  const res = await fetch('/api/sequencer', {method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({text:document.getElementById('seq-input').value})});
  const data = await res.json();
  document.getElementById('seq-out').textContent = data.error || JSON.stringify(data, null, 2);
}
function loadApi(){
  list.innerHTML = `<div class="tree">
    <p>Paste an OpenAPI 3 JSON/YAML, Postman collection, or WSDL. Import builds site map entries; sending is scope-gated and budget-capped.</p>
    <textarea id="apispec" rows="16" placeholder="{\"openapi\":\"3.0.0\", ...}"></textarea><br>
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
  document.getElementById('oastcount').textContent = oast.interactions.length ? String(oast.interactions.length) : '';
  const issues = await (await fetch('/api/issues?limit=500')).json();
  const histCount = (await (await fetch('/api/history?limit=500')).json()).length;
  updateStatusbar(st, histCount, issues.length, oast.interactions.length);
  const counts = {};
  issues.forEach(f => counts[f.severity] = (counts[f.severity] || 0) + 1);
  list.innerHTML = '<div class="tree"><h3>Report</h3><p>' + issues.length + ' findings: ' +
    ['critical','high','medium','low','info'].map(s => s + ' ' + (counts[s] || 0)).join(', ') + '</p>' +
    '<p><a  href="/api/report?format=html" target="_blank">HTML report</a> - ' +
    '<a  href="/api/report?format=markdown" target="_blank">Markdown</a> - ' +
    '<a  href="/api/report?format=json" target="_blank">JSON</a></p>' +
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
  if (!data.length) { list.innerHTML = '<div class="empty">No tool traffic yet.</div>'; return; }
  list.innerHTML = '<table><thead><tr><th>#</th><th>Source</th><th>Method</th><th>Host</th><th>Path</th><th>Status</th><th>ms</th></tr></thead><tbody>' +
    data.map(e => `<tr class="row" data-id="${e.id}"><td>${e.id}</td><td>${esc(e.source)}</td><td>${esc(e.method)}</td><td>${esc(e.host)}</td><td>${esc(e.path)}</td><td>${esc(e.status)}</td><td>${e.duration_ms}</td></tr>`).join('') +
    '</tbody></table>';
  list.querySelectorAll('tr.row').forEach(tr => tr.onclick = () => showHistory(tr.dataset.id));
  detail.innerHTML = '<h3>Logger</h3><p>All tool traffic, tagged by source.</p>';
}
async function loadSearch(){
  const saved = await (await fetch('/api/searches')).json();
  list.innerHTML = `<div class="tree"><h3>Locator search</h3>
    <input id="locatorq" placeholder="search history, issues, site map" size="40">
    <button onclick="runSearch()">Search</button>
    <button onclick="saveSearch()">Save search</button>
    <p>Saved: ${saved.map(x => esc(x.name) + ' (' + esc(x.query) + ')').join(', ') || 'none'}</p>
    <div id="searchout"></div></div>`;
  detail.innerHTML = '<h3>Search</h3><p>Traffic, findings, site map.</p>';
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
  document.getElementById('huntcount').textContent = pending ? String(pending) : '';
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
  toast('Saved to Organizer');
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
  const el = document.getElementById('held-' + id);
  const body = action === 'forward' && el ? {raw: el.value} : {};
  const res = await fetch('/api/intercept/' + id + '/' + action, {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body)});
  const data = await res.json().catch(() => ({}));
  if (data.error) { toast(data.error, true); return; }
  interceptSig = '';
  toast(action === 'forward' ? 'Forwarded held #' + id : 'Dropped held #' + id);
  load();
}
document.querySelectorAll('button.tab').forEach(b => b.onclick = () => gotoTab(b.dataset.tab));
window.addEventListener('hashchange', () => { const h = location.hash.slice(1);
  const name = h === 'oast' ? 'collaborator' : h;
  if (ALL_TABS.includes(name) && name !== tab) gotoTab(name); });
document.getElementById('refresh').onclick = load;
document.getElementById('search').oninput = () => { if (tab === 'history') loadHistory(); };
document.getElementById('severity').onchange = load;
document.getElementById('intercept').onclick = toggleIntercept;
document.getElementById('crawl').onclick = async (ev) => { await busy(ev.currentTarget, 'Crawling...', async () => {
  const seed = document.getElementById('seed').value.trim();
  if (!seed) { alert('Enter a seed URL first. Scope must include its host.'); return; }
  document.getElementById('statusline').textContent = 'crawling...';
  const res = await fetch('/api/crawl', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({seeds:[seed]})});
  const data = await res.json();
  document.getElementById('statusline').textContent = data.error || ('crawled ' + data.crawl.fetched + ' pages'); toast(data.error || ('Crawled ' + data.crawl.fetched + ' pages, ' + (data.passive ? data.passive.total_findings : '?') + ' issues'), !!data.error);
  tab = 'issues';
  document.querySelectorAll('button.tab').forEach(x => x.className = 'tab' + (x.dataset.tab === 'issues' ? ' active' : ''));
  load();
  }); };
document.getElementById('scanactive').onclick = async (ev) => { await busy(ev.currentTarget, 'Scanning...', async () => {
  document.getElementById('statusline').textContent = 'active scanning (budget 100)...';
  const res = await fetch('/api/scan-active', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({budget:100})});
  const data = await res.json();
  document.getElementById('statusline').textContent = data.error || ('sent ' + data.requests_sent + ' requests'); toast(data.error || ('Active scan: ' + data.requests_sent + ' requests, ' + data.findings.length + ' verified findings'), !!data.error);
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


async function scanControl(action){
  const data = await (await fetch('/api/scan-control', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({action:action})})).json();
  toast('Scan ' + (data.scan || data.error || action));
  const el = document.getElementById('scanstate');
  if (el) el.textContent = 'scan: ' + (data.scan || '');
}
async function deepChecks(){
  const seed = document.getElementById('seed').value.trim();
  if (!seed) { toast('Enter a seed URL first', true); return; }
  toast('Deep checks running on ' + seed);
  const data = await (await fetch('/api/deep-checks', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({url:seed, budget:60})})).json();
  toast(data.error || ('Deep confirmed: ' + (data.confirmed.join(', ') || 'none') + ' (' + data.requests_sent + ' requests)'));
  refresh();
}
async function oastDoctor(){
  const data = await (await fetch('/api/oast/doctor', {method:'POST', headers:{'Content-Type':'application/json'}, body: '{}'})).json();
  document.getElementById('oastdoctor').textContent =
    data.checks.map(c => c.check + ': ' + (c.ok ? 'ok' : 'CHECK')).join(' - ') + '. ' + data.honest_limit;
}
async function runExternalLab(id){
  const url = document.getElementById('exturl-' + id).value.trim();
  if (!url) { toast('Enter the running lab URL first', true); return; }
  document.getElementById('extout').textContent = 'Running ' + id + ' at ' + url + ' ...';
  const data = await (await fetch('/api/labs/run-external', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({lab:id, url:url, budget:300})})).json();
  document.getElementById('extout').textContent = data.error || JSON.stringify(data, null, 2);
}
async function launchBrowser(){
  const data = await (await fetch('/api/browser/launch', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({url:'about:blank'})})).json();
  toast(data.error || ('Browser launched: ' + data.browser + ' - ' + data.note));
}
async function loadLabs(){
  const data = await (await fetch('/api/labs')).json();
  let html = '<div class="labhead"><h3>Built-in labs</h3><p>Intentionally vulnerable practice targets on localhost only. Start one, crawl it, active scan, check the score.</p></div><div class="labgrid">';
  for (const lab of data.labs) {
    const score = await (await fetch('/api/labs/score?id=' + lab.id)).json();
    html += `<div class="labcard"><h4>${esc(lab.name)} <span class="pill ${lab.running_url ? 'on' : ''}">${lab.running_url ? 'RUNNING' : 'STOPPED'}</span></h4>` +
      `<p>${esc(lab.description)}</p>` +
      `<div class="chips">${lab.expected.map(e => `<span class="chip">${esc(e)}</span>`).join('')}</div>` +
      `<div class="scorebar"><i style="width:${score.score_percent}%"></i></div>` +
      `<small>Score <b>${score.score_percent}%</b> - found ${score.found.length}/${lab.expected.length}` +
      (score.missing.length ? ` - missing ${score.missing.map(esc).join(', ')}` : ' - all found') + `</small>` +
      (lab.running_url ? `<br><small><a href="${esc(lab.running_url)}" target="_blank">${esc(lab.running_url)}</a></small>` : '') +
      `<div class="labactions"><button class="primary" onclick="startLab('${lab.id}')">${lab.running_url ? 'Restart lab' : 'Start lab'}</button>` +
      (lab.running_url ? `<button onclick="crawlLab('${esc(lab.running_url)}')">Crawl + passive</button><button class="off" onclick="resetLab('${lab.id}')">Reset</button>` : '') +
      `</div></div>`;
  }
  html += '</div>';
  const ext = await (await fetch('/api/labs/external')).json();
  html += '<div class="labhead"><h3>External lab scoreboard</h3><p>Independent labs you run on loopback. Enter the URL, Fumbo crawls and scans inside budget, then scores recall.</p></div>' +
    '<table><thead><tr><th>Lab</th><th>Expected checks</th><th>Run hint</th><th>URL</th><th></th></tr></thead><tbody>' +
    ext.labs.map(l => `<tr><td><b>${esc(l.name)}</b></td><td>${l.expected_checks.map(e => `<span class="chip">${esc(e)}</span>`).join(' ')}</td>` +
      `<td><small>${esc(l.run_hint)}</small></td>` +
      `<td><input id="exturl-${l.id}" placeholder="http://127.0.0.1:3000/" size="26"></td>` +
      `<td><button class="primary" onclick="runExternalLab('${l.id}')">Run + score</button></td></tr>`).join('') +
    '</tbody></table><pre id="extout"></pre>';
  list.innerHTML = html;
  detail.innerHTML = '<h3>Labs</h3><p>CLI: fumbo lab list, fumbo lab serve shop, fumbo lab score shop.</p><p>Labs bind 127.0.0.1 only and refuse networks. Only test systems you own or have written permission to test.</p><pre id="labout"></pre>';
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

async function loadScoreboard(){
  const data = await (await fetch('/api/scoreboard')).json();
  let html = '<div class="tree"><h3>Lab scoreboard - public proof</h3>' +
    '<p>Scanner recall on independent labs, denominator shown. ' +
    'Export: <a href="/api/scoreboard/export?format=html" target="_blank">HTML</a> - ' +
    '<a href="/api/scoreboard/export?format=markdown" target="_blank">Markdown</a> - ' +
    '<a href="/api/scoreboard/export?format=json" target="_blank">JSON</a> - ' +
    '<a href="/api/scoreboard/export?format=badge" target="_blank">Badge SVG</a></p>' +
    '<img src="/api/scoreboard/export?format=badge" alt="Fumbo lab recall badge">' +
    '<table><thead><tr><th>Lab</th><th>Pinned</th><th>Recall (catalog)</th><th>Verified / findings</th><th>Verified share</th><th>Requests</th><th>Scope escapes</th><th>Date</th></tr></thead><tbody>' +
    data.labs.map(l => l.status === 'run'
      ? `<tr><td>${esc(l.name)}</td><td>${esc(l.pinned)}</td><td><b>${esc(l.recall_text)}</b> (${l.recall.toFixed(2)})</td><td>${l.verified} / ${l.total_findings}</td><td>${l.verified_share.toFixed(2)}</td><td>${l.requests}</td><td>${l.scope_escapes}</td><td>${esc(l.date)}</td></tr>`
      : `<tr><td>${esc(l.name)}</td><td colspan="7">not run - ${esc(l.notes)}</td></tr>`).join('') +
    '</tbody></table></div>';
  html += '<div class="tree"><h3>Honest limits</h3>' +
    data.honest_limits.map(x => '<p>' + esc(x) + '</p>').join('') + '</div>';
  for (const l of data.labs) {
    html += `<div class="tree"><span class="host">${esc(l.name)}</span> ${esc(l.status)}<br>` +
      `catalog: ${l.expected_checks.map(esc).join(', ')}<br>found: ${l.found_checks.map(esc).join(', ') || 'none'}<br>` +
      `<small>reproduce: ${esc(l.run_instructions)}</small><br><small>${esc(l.notes)}</small></div>`;
  }
  list.innerHTML = html;
  detail.innerHTML = '<h3>Scoreboard</h3><p>CLI: fumbo scoreboard export --format html --out scoreboard.html. ' +
    'Docs copy: docs/SCOREBOARD.md. Recall is vs the catalogued classes per lab, never a hidden denominator.</p>' +
    '<button onclick="runPerf()">Run full-speed proof (local lab)</button><pre id="perfout"></pre>' +
    '<button class="off" onclick="showScopeAudit()">Scope-at-socket audit</button><pre id="auditout"></pre>';
}
async function runPerf(){
  const out = document.getElementById('perfout');
  out.textContent = 'running Intruder + scanner on a local lab, zero delay...';
  const res = await fetch('/api/perf', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({intruder_requests:300, history_rows:20000})});
  const data = await res.json();
  out.textContent = data.error || ('Intruder ' + data.intruder.requests_per_second + ' req/s (' + data.intruder.requests + ' requests, concurrency ' + data.intruder.concurrency + ', delay ' + data.intruder.delay_ms + 'ms)\n' +
    'Scanner ' + data.scanner.requests_per_second + ' req/s (crawled ' + data.scanner.crawled + ', active ' + data.scanner.active_requests + ', findings ' + data.scanner.findings + ')\n' +
    'History ' + JSON.stringify(data.history));
}
async function showScopeAudit(){
  const data = await (await fetch('/api/scope-audit')).json();
  document.getElementById('auditout').textContent = data.rule + '\n' +
    data.tools.map(t => t.tool + ': ' + t.gate).join('\n') + '\nProof: ' + data.proof;
}
async function loadBounty(){
  const issues = await (await fetch('/api/issues?limit=500')).json();
  list.innerHTML = '<div class="tree"><h3>Bounty writer</h3>' +
    '<p>One click from an issue to a platform-ready report: evidence, estimated CVSS, remediation, secrets redacted. Review before submitting; Fumbo never submits for you.</p>' +
    '<label>Issue</label> <select id="bounty-issue">' +
    (issues.length ? issues.map(f => `<option value="${f.id}">#${f.id} [${esc(f.severity)}] ${esc(f.title)} - ${esc(f.host)}${esc(f.path)}</option>`).join('') : '<option value="">no issues yet - crawl and scan a lab</option>') +
    '</select> <label>Platform</label> <select id="bounty-platform">' +
    '<option value="hackerone">HackerOne</option><option value="bugcrowd">Bugcrowd</option><option value="intigriti">Intigriti</option></select> ' +
    '<button class="primary" onclick="genBounty()">Generate report</button> ' +
    '<button class="off" onclick="copyBounty()">Copy</button>' +
    '<textarea id="bounty-out" rows="26" style="width:100%" placeholder="Generated report appears here"></textarea></div>';
  detail.innerHTML = '<h3>Bounty</h3><p>Templates: HackerOne, Bugcrowd, Intigriti. CVSS is an estimate, the platform triager sets the real score. ' +
    'CLI: fumbo report --format bounty --issue ID --platform intigriti</p>';
  if (issues.length) genBounty();
}
async function genBounty(){
  const id = document.getElementById('bounty-issue').value;
  const platform = document.getElementById('bounty-platform').value;
  if (!id) return;
  const text = await (await fetch('/api/report/bounty?issue=' + id + '&platform=' + platform)).text();
  document.getElementById('bounty-out').value = text;
}
function copyBounty(){
  const el = document.getElementById('bounty-out');
  el.select();
  if (navigator.clipboard) navigator.clipboard.writeText(el.value);
  toast('Bounty report copied');
}

async function loadGraph(){
  const data = await (await fetch('/api/graph')).json();
  if (!data.nodes.length) { list.innerHTML = '<div class="empty">No graph. Crawl a target or start a lab.</div>'; return; }
  const cols = {host:64, page:196, param:330, finding:486};
  const colors = {host:'#9c9c9c', page:'#8aa3b8', param:'#d8a13a', finding:'#d8a13a'};
  const sevColors = {critical:'#e05a4e', high:'#d8a13a', medium:'#d8a13a', low:'#8aa3b8', info:'#767676'};
  const byKind = {host:[], page:[], param:[], finding:[]};
  data.nodes.forEach(n => (byKind[n.kind] || byKind.page).push(n));
  const pos = {};
  const rowH = 34;
  const height = Math.max(320, Math.max(...Object.values(byKind).map(a => a.length)) * rowH + 60);
  for (const kind of Object.keys(byKind)) {
    byKind[kind].forEach((n, i) => { pos[n.id] = {x: cols[kind], y: 50 + i * rowH}; });
  }
  let svg = `<svg width="640" height="${height}" style="background:var(--code);border:1px solid var(--border2);border-radius:4px">`;
  for (const kind of Object.keys(cols)) {
    svg += `<text x="${cols[kind]}" y="24" fill="#9c9c9c" font-size="12" text-anchor="middle">${kind}s</text>`;
  }
  for (const e of data.edges) {
    const a = pos[e.from], b = pos[e.to];
    if (!a || !b) continue;
    const dash = e.kind === 'links-to' ? ' stroke-dasharray="4 3"' : '';
    svg += `<line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="#34373a" stroke-width="1"${dash}><title>${esc(e.kind)}</title></line>`;
  }
  for (const n of data.nodes) {
    const p = pos[n.id];
    const fill = n.kind === 'finding' ? (sevColors[n.severity] || colors.finding) : colors[n.kind];
    const label = n.label.length > 17 ? n.label.slice(0, 17) + '..' : n.label;
    svg += `<g class="gnode" data-id="${esc(n.id)}" style="cursor:pointer"><circle cx="${p.x}" cy="${p.y}" r="7" fill="${fill}"><title>${esc(n.detail)}</title></circle>` +
      `<text x="${p.x + 11}" y="${p.y + 4}" fill="#c3d809" font-size="11">${esc(label)}</text></g>`;
  }
  svg += '</svg>';
  list.innerHTML = '<div class="tree"><h3>Attack graph</h3><p>' + data.nodes.length + ' nodes, ' + data.edges.length + ' edges. Dashed lines are page links. Click a node for detail, or jump straight to its history / issue.</p>' +
    '<p><a href="/api/graph.svg" target="_blank">Export SVG</a> - <button class="off" onclick="graphPng()">Export PNG</button> - <a href="/api/graph" target="_blank">Export JSON</a></p>' + svg + '</div>';
  const byId = {};
  data.nodes.forEach(n => byId[n.id] = n);
  list.querySelectorAll('.gnode').forEach(g => g.onclick = () => {
    const n = byId[g.dataset.id];
    detail.innerHTML = `<h3>${esc(n.kind)}: ${esc(n.label)}</h3><p>${esc(n.detail)}</p>` +
      (n.severity ? `<p class="sev-${esc(n.severity)}">${esc(n.severity)}</p>` : '') +
      (n.history_id ? `<p><button onclick="gotoTab('history');setTimeout(() => showHistory(${n.history_id}), 60)">Open history #${n.history_id}</button></p>` : '') +
      (n.issue_id ? `<p><button onclick="gotoTab('issues');setTimeout(() => showIssue(${n.issue_id}), 60)">Open issue #${n.issue_id}</button> ` +
        `<button class="off" onclick="gotoTab('bounty');setTimeout(() => { const sel = document.getElementById('bounty-issue'); if (sel) { sel.value = '${n.issue_id}'; genBounty(); } }, 80)">Write bounty report</button></p>` : '');
  });
  detail.innerHTML = '<h3>Attack graph</h3><p>Click a node for detail.</p>';
}

function graphPng(){
  const svgEl = list.querySelector('svg');
  if (!svgEl) return;
  const xml = new XMLSerializer().serializeToString(svgEl);
  const img = new Image();
  img.onload = () => {
    const canvas = document.createElement('canvas');
    canvas.width = img.width || 640; canvas.height = img.height || 400;
    canvas.getContext('2d').drawImage(img, 0, 0);
    const a = document.createElement('a');
    a.href = canvas.toDataURL('image/png');
    a.download = 'fumbo-attack-graph.png';
    a.click();
    toast('Attack graph PNG downloaded');
  };
  img.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(xml);
}
async function loadPhone(){
  const data = await (await fetch('/api/phone')).json();
  if (data.error) {
    list.innerHTML = '<div class="empty">' + esc(data.error) + '<br>CLI: fumbo phone --host YOUR-LAN-IP</div>';
    return;
  }
  list.innerHTML = `<div class="tree"><h3>Phone proxy setup</h3>
    <p>Scan with your phone camera (same Wi-Fi):</p>
    <div style="background:#fff;display:inline-block;padding:10px;border-radius:4px">${data.qr_svg}</div>
    <p>Setup page: <a  href="${esc(data.setup_url)}">${esc(data.setup_url)}</a></p>
    <p>Phone proxy: <b>${esc(data.proxy_host)}:${data.proxy_port}</b></p>
    ${data.warnings.map(w => '<p>' + esc(w) + '</p>').join('')}
    </div>`;
  const pst = await (await fetch('/api/phone/status')).json();
  detail.innerHTML = '<h3>Phone</h3><p>The setup page serves the CA download plus Android and iOS steps. Fumbo never binds 0.0.0.0 by itself; use the explicit serve flags in the warnings.</p>' +
    '<h3>Cert check</h3><p>Proxied requests seen: ' + pst.proxied_requests_seen + '<br>Cert check seen: ' + (pst.cert_check_seen ? 'yes' : 'no') + '</p><p>' + esc(pst.note) + '</p>' +
    '<button class="off" onclick="loadPhone()">Recheck</button>';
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
  await fetch('/api/comments', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({finding_id:id, author:'algorethmpwd', body:body, assignee:assignee})});
  loadComments(id);
}
async function markFp(id){
  await fetch('/api/brain/mark', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({issue_id:id, false_positive:true})});
  document.getElementById('statusline').textContent = 'issue ' + id + ' marked false positive (still visible)';
  load();
}


let currentScope = [];
function togglePanel(id){
  const el = document.getElementById(id);
  const show = el.style.display !== 'block';
  ['donatepanel','capanel','scopepanel'].forEach(x => document.getElementById(x).style.display = 'none');
  el.style.display = show ? 'block' : 'none';
  if (show && id === 'scopepanel') renderScope();
}
function copyText(t){ navigator.clipboard.writeText(t).then(() => toast('copied')); }
async function refreshScope(){
  const d = await (await fetch('/api/scope')).json();
  currentScope = d.scope || [];
  renderScope();
}
function renderScope(){
  const warn = document.getElementById('scopewarn');
  if (warn) warn.textContent = currentScope.length ? '' : 'Scope is empty: active tools will refuse everything. Add a host first.';
  const list = document.getElementById('scopelist');
  if (list) list.innerHTML = currentScope.length
    ? currentScope.map(h => '<div class="setrow"><code>' + esc(h) + '</code><button class="off" onclick="removeScope(\'' + esc(h) + '\')">Remove</button></div>').join('')
    : '<p class="muted">No scope hosts yet.</p>';
  const btn = document.getElementById('scopebtn');
  if (btn) btn.textContent = currentScope.length ? 'Scope (' + currentScope.length + ')' : 'Scope: add host';
}
async function saveScope(){
  const d = await (await fetch('/api/scope', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({scope: currentScope})})).json();
  currentScope = d.scope || currentScope;
  renderScope(); load();
}
async function addScope(inputId){
  const el = document.getElementById(inputId || 'scopeadd');
  let host = el.value.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0];
  if (!host) { togglePanel('scopepanel'); return; }
  if (!currentScope.includes(host)) currentScope.push(host);
  el.value = '';
  await saveScope();
  toast('scope: ' + currentScope.join(', '));
}
async function removeScope(host){
  currentScope = currentScope.filter(h => h !== host);
  await saveScope();
}
async function loadMore(){
  const [plugins, profiles, schedules, tls, ws, academy, analysis, aicfg] = await Promise.all([
    fetch('/api/plugins').then(r => r.json()),
    fetch('/api/profiles').then(r => r.json()),
    fetch('/api/schedules').then(r => r.json()),
    fetch('/api/tls').then(r => r.json()),
    fetch('/api/ws/pending').then(r => r.json()),
    fetch('/api/academy').then(r => r.json()),
    fetch('/api/analysis').then(r => r.json()),
    fetch('/api/ai/config').then(r => r.json()).catch(() => ({})),
  ]);
  const reg = (plugins.registry && plugins.registry.plugins) || [];
  const prov = aicfg.provider || 'openai-compatible';
  const sel = v => prov === v ? ' selected' : '';
  let html = '<div class="setwrap">';
  // AI
  html += '<section class="setcard"><h3>AI (bring your own key)</h3>' +
    '<div class="setrow"><label>Provider</label><select id="ai-provider" onchange="aiPreset()">' +
    '<option value="openai-compatible"' + sel('openai-compatible') + '>OpenAI-compatible</option>' +
    '<option value="anthropic"' + sel('anthropic') + '>Anthropic</option>' +
    '<option value="gemini"' + sel('gemini') + '>Gemini</option>' +
    '<option value="ollama"' + sel('ollama') + '>Ollama (local)</option>' +
    '<option value="lmstudio"' + sel('lmstudio') + '>LM Studio (local)</option></select></div>' +
    '<div class="setrow"><label>Model</label><input id="ai-model" placeholder="e.g. gpt-4o-mini, claude-sonnet-4-5, llama3.1" value="' + esc(aicfg.model || '') + '"></div>' +
    '<div class="setrow"><label>Base URL</label><input id="ai-base" value="' + esc(aicfg.base_url || '') + '"></div>' +
    '<div class="setrow"><label>API key</label><input id="ai-key" type="password" autocomplete="off" placeholder="' + (aicfg.has_key ? 'saved in OS keyring - type to replace' : 'paste key, stored in OS keyring only') + '"></div>' +
    '<div class="setrow"><button class="primary" onclick="saveAi()">Save</button>' +
    '<button onclick="testAi()">Test connection</button>' +
    '<button class="off" onclick="detectAi()">Detect local AI</button><span id="ai-status">' + esc(aicfg.key_status || '') + '</span></div>' +
    '<div id="ai-models"></div>' +
    '<details class="help"><summary>How AI is used</summary>Triage, suggest, hunt proposals. Secrets redacted before sending. Local providers send nothing out. Fumbo works with no AI.</details>' +
    '<div class="setrow" style="margin-top:10px"><input id="ai-cmd" placeholder="Ask AI: list issues / triage issue 3 / propose scan of https://host" onkeydown="if(event.key===\'Enter\')aiCommand()">' +
    '<button class="primary" onclick="aiCommand()">Ask</button></div><pre id="ai-cmd-out"></pre></section>';
  // Plugins
  html += '<section class="setcard"><h3>Plugins</h3><table class="mini"><tr><th>Name</th><th>Version</th><th></th></tr>' +
    reg.map(p => '<tr><td>' + esc(p.name) + '</td><td>' + esc(p.version) + '</td><td><button onclick="pluginInstall(\'' + esc(p.name) + '\')">Install</button> <button class="off" onclick="pluginRemove(\'' + esc(p.name) + '\')">Remove</button></td></tr>').join('') +
    '</table><p>Installed: ' + (plugins.installed.map(p => esc(p.name)).join(', ') || 'none') + '</p>' +
    '<details class="help"><summary>Help</summary>Signed registry, checksum pinned. ' + esc(plugins.warning || '') + '</details></section>';
  // Profiles
  html += '<section class="setcard"><h3>Profiles</h3><table class="mini"><tr><th>Name</th><th>Budget</th><th>Checks</th></tr>' +
    profiles.profiles.map(p => '<tr><td>' + esc(p.name) + '</td><td>' + p.budget + '</td><td>' + esc(p.checks.join(', ')) + '</td></tr>').join('') + '</table>' +
    '<div class="setrow"><input id="profileseed" placeholder="seed URL (in scope)"><button onclick="runProfile()">Run quick</button></div>' +
    '<details class="help"><summary>Schedules + CI</summary>' +
    (schedules.schedules.map(x => '#' + x.id + ' ' + esc(x.name) + ' ' + esc(x.cron)).join('; ') || 'No schedules.') +
    ' <a href="/api/ci?platform=github&profile=standard" target="_blank">GitHub YAML</a> <a href="/api/ci?platform=gitlab&profile=standard" target="_blank">GitLab YAML</a></details></section>';
  // Updates
  html += '<section class="setcard"><h3>Updates</h3>' +
    '<div class="setrow"><button onclick="updateCheck()">Check</button><button onclick="updateInstall()">Download + install</button></div>' +
    '<details class="help"><summary>Help</summary>One click, then silent: downloads the portable package, verifies SHA-256, replaces this install in place and restarts. No installer wizard. <input id="updatefeed" placeholder="feed URL (blank = GitHub)" size="40"></details><pre id="moreout"></pre></section>';
  // Advanced, collapsed
  html += '<section class="setcard"><h3>Advanced</h3>' +
    '<details class="help"><summary>Browser / TLS / upstream</summary>' +
    '<div class="setrow"><button onclick="launchBrowser()">Launch browser via proxy</button></div>' +
    '<p>TLS ' + esc(tls.versions || 'both') + ', upstream ' + esc(tls.upstream_proxy || '(none)') + '</p>' +
    '<div class="setrow"><input id="upstream" placeholder="http://host:port or socks5://host:port" value="' + esc(tls.upstream_proxy || '') + '"><button onclick="saveUpstream()">Save</button></div></details>' +
    '<details class="help"><summary>WebSocket hold (' + ws.pending.length + ' held)</summary>' +
    '<button onclick="wsHold(' + (!ws.hold) + ')">' + (ws.hold ? 'Turn hold off' : 'Turn hold on') + '</button>' +
    ws.pending.map(f => '<div>#' + f.id + ' ' + esc(f.direction) + ' <pre>' + esc(f.payload) + '</pre><button onclick="wsDecide(' + f.id + ',\'forward\')">Forward</button> <button class="off" onclick="wsDecide(' + f.id + ',\'drop\')">Drop</button></div>').join('') + '</details>' +
    '<details class="help"><summary>Target analysis</summary><p>Hosts ' + esc((analysis.hosts || []).join(', ') || 'none') +
    ' - endpoints ' + analysis.endpoint_count + ' - params ' + analysis.param_count +
    ' - tech ' + esc((analysis.technologies || []).join(', ') || 'unknown') + '</p>' +
    '<p><a href="/api/analysis?format=markdown" target="_blank">Markdown</a> <a href="/api/project/export" target="_blank">Export project</a></p></details>' +
    '<details class="help"><summary>Academy</summary>' +
    academy.lessons.map(l => '<div>' + (l.done ? '[done]' : '[ ]') + ' ' + esc(l.title) + ' - lab ' + esc(l.lab) + '</div>').join('') + '</details>' +
    '</section></div>';
  list.innerHTML = html;
  detail.innerHTML = '<h3>Settings</h3><p>AI, plugins, profiles, updates.</p>';
}
function aiPreset(){
  const p = document.getElementById('ai-provider').value;
  const base = {'openai-compatible':'https://api.openai.com/v1','anthropic':'https://api.anthropic.com',
    'gemini':'https://generativelanguage.googleapis.com','ollama':'http://127.0.0.1:11434/v1',
    'lmstudio':'http://127.0.0.1:1234/v1'}[p];
  if (base) document.getElementById('ai-base').value = base;
}
function aiForm(){
  return {provider: document.getElementById('ai-provider').value,
    model: document.getElementById('ai-model').value.trim(),
    base_url: document.getElementById('ai-base').value.trim(),
    api_key: document.getElementById('ai-key').value.trim()};
}
async function saveAi(){
  const res = await fetch('/api/ai/config', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(aiForm())});
  const d = await res.json();
  document.getElementById('ai-key').value = '';
  document.getElementById('ai-status').textContent = d.error || ('saved: ' + d.provider + ' ' + d.model + (d.key_stored ? ' - key in OS keyring' : '') + ' - ' + d.key_status);
}
async function testAi(){
  const st = document.getElementById('ai-status');
  st.textContent = 'testing...';
  const res = await fetch('/api/ai/test', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(aiForm())});
  const d = await res.json();
  st.textContent = d.error ? ('failed: ' + d.error) : ('connected: ' + d.provider + ' ' + d.model + ' ' + d.latency_ms + 'ms - ' + d.reply);
}
async function aiCommand(){
  const out = document.getElementById('ai-cmd-out');
  const msg = document.getElementById('ai-cmd').value.trim();
  if (!msg) return;
  out.textContent = 'thinking...';
  const res = await fetch('/api/ai/command', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({message: msg})});
  const d = await res.json();
  out.textContent = d.error || (d.reply + '\n[tool: ' + d.tool + ']\n' + JSON.stringify(d.tool_result, null, 2));
}

async function detectAi(){
  const box = document.getElementById('ai-models');
  box.innerHTML = 'probing 127.0.0.1:11434 (Ollama) and 127.0.0.1:1234 (LM Studio)...';
  const data = await (await fetch('/api/ai/detect')).json();
  document.getElementById('ai-status').textContent =
    'current: ' + data.config.provider + ' ' + (data.config.model || '(no model)') + ' - ' + data.config.key_status;
  box.innerHTML = data.local.map(e =>
    '<p><b>' + esc(e.name) + '</b> ' + esc(e.base_url) + ' reachable=' + e.reachable + ' - ' + esc(e.note) + '<br>' +
    e.models.map(m => `<button class="off" onclick="useLocalAi('${e.name === 'Ollama' ? 'ollama' : 'lmstudio'}', '${esc(m)}')">Use ${esc(m)}</button>`).join(' ') + '</p>').join('');
}
async function useLocalAi(provider, model){
  const res = await fetch('/api/ai/use-local', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({provider:provider, model:model})});
  const data = await res.json();
  toast(data.error || ('Local AI: ' + data.model + ' via ' + data.base_url), !!data.error);
  detectAi();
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
  document.getElementById('moreout').textContent = 'checking release feed (opt-in)...';
  const feed = (document.getElementById('updatefeed') || {}).value || '';
  const res = await fetch('/api/update/check', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({feed: feed.trim()})});
  const data = await res.json();
  document.getElementById('moreout').textContent = data.error || ('current ' + data.current + ' latest ' + data.latest + ' update_available=' + data.update_available + (data.installer_name ? ' installer=' + data.installer_name : '') + ' ' + data.download_url);
}
async function pollUpdateProgress(statusEl){
  const wrap = document.getElementById('updatebarwrap');
  const bar = document.getElementById('updatebar');
  if (wrap) wrap.style.display = 'block';
  for (let i = 0; i < 600; i++) {
    try {
      const p = await (await fetch('/api/update/progress')).json();
      if (bar) bar.style.width = (p.percent || 0) + '%';
      if (statusEl) statusEl.textContent = (p.message || p.phase || '') + (p.percent ? ' ' + p.percent + '%' : '');
      if (p.error) return p;
      if (p.restarting) { if (statusEl) statusEl.textContent = 'Installing silently, Fumbo is restarting itself...'; return p; }
      if (p.done) return p;
    } catch (e) { /* core exiting for restart: keep last message */ return null; }
    await new Promise(r => setTimeout(r, 300));
  }
  return null;
}
async function updateInstall(){
  if (!confirm('Download the update, verify its SHA-256, silently replace this install and restart Fumbo?')) return;
  const out = document.getElementById('moreout');
  out.textContent = 'downloading, verifying and installing silently...';
  const feed = (document.getElementById('updatefeed') || {}).value || '';
  const polling = pollUpdateProgress(out);
  try {
    const res = await fetch('/api/update/install', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({feed: feed.trim()})});
    const data = await res.json();
    out.textContent = data.error || (data.note + ' sha256=' + data.sha256);
  } catch (e) { out.textContent = 'Installing silently, Fumbo is restarting itself...'; }
  await polling;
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
document.addEventListener('click', e => {
  const tr = e.target.closest('tr.row');
  if (tr) { document.querySelectorAll('tr.row.selected').forEach(x => x.classList.remove('selected')); tr.classList.add('selected'); }
});
document.addEventListener('keydown', e => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'r') { e.preventDefault();
    if (window.__hist) sendToRepeater(window.__hist.id); else gotoTab('repeater'); }
  else if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') { e.preventDefault();
    if (tab === 'repeater') repSend(); else if (tab === 'intruder') intStart(); }
  else if (e.key === '/' && !e.target.matches('input, textarea, select')) { e.preventDefault();
    gotoTab('search'); setTimeout(() => { const q = document.getElementById('locatorq'); if (q) q.focus(); }, 50); }
  else if (/^[1-9]$/.test(e.key) && !e.target.matches('input, textarea, select') && !e.ctrlKey && !e.metaKey) {
    gotoTab(ALL_TABS[parseInt(e.key, 10) - 1]); }
});
(function(){ const rz = document.getElementById('resizer'); if (!rz) return; let drag = false;
  rz.addEventListener('mousedown', () => { drag = true; window.__paneDragged = true; document.body.style.cursor = 'col-resize'; });
  document.addEventListener('mouseup', () => { drag = false; document.body.style.cursor = ''; });
  document.addEventListener('mousemove', e => { if (!drag) return;
    const main = document.querySelector('main'); const rect = main.getBoundingClientRect();
    const pct = Math.min(80, Math.max(20, (e.clientX - rect.left) / rect.width * 100));
    main.style.gridTemplateColumns = pct + '% 6px 1fr'; });
})();
let pendingUpdate = null;
const updateFeedParam = new URLSearchParams(location.search).get('feed') || '';
async function checkForUpdateQuiet(){
  try {
    const res = await fetch('/api/update/check', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({feed: updateFeedParam})});
    const data = await res.json();
    if (data && data.update_available) {
      pendingUpdate = data;
      const btn = document.getElementById('updatebtn');
      btn.textContent = 'Update available: ' + data.latest;
      btn.style.display = 'inline-block';
    }
  } catch (e) { /* offline or no release yet: stay quiet */ }
}
function showUpdatePanel(){
  if (!pendingUpdate) return;
  document.getElementById('updatetitle').textContent = 'Fumbo ' + pendingUpdate.latest + ' is available';
  document.getElementById('updatenotes').textContent = pendingUpdate.notes || 'See the release page for notes.';
  document.getElementById('updatefile').textContent = pendingUpdate.installer_name ? ('Silent update package: ' + pendingUpdate.installer_name) : '';
  document.getElementById('updatepanel').style.display = 'block';
}
async function updateInstallFromPanel(){
  const st = document.getElementById('updatestatus');
  const btn = document.getElementById('updateinstallbtn');
  if (btn) btn.disabled = true;
  st.textContent = 'Downloading update...';
  const polling = pollUpdateProgress(st);
  try {
    const res = await fetch('/api/update/install', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({feed: updateFeedParam})});
    const data = await res.json();
    st.textContent = data.error || 'Installing silently, Fumbo is restarting itself. What\'s New shows on relaunch.';
    if (data.error && btn) btn.disabled = false;
  } catch (e) { st.textContent = 'Installing silently, Fumbo is restarting itself...'; }
  await polling;
}
let whatsNewVersion = '';
async function maybeShowWhatsNew(){
  try {
    const data = await (await fetch('/api/whatsnew')).json();
    whatsNewVersion = data.version;
    const seen = localStorage.getItem('fumbo_seen_version');
    const force = new URLSearchParams(location.search).get('whatsnew') === '1';
    if (force || (seen && seen !== data.version)) {
      document.getElementById('whatsnewtitle').textContent = "What's new in Fumbo " + data.version;
      document.getElementById('whatsnewnotes').textContent = data.notes;
      document.getElementById('whatsnew').style.display = 'block';
    } else if (!seen) {
      localStorage.setItem('fumbo_seen_version', data.version);
    }
  } catch (e) {}
}
function dismissWhatsNew(){
  if (whatsNewVersion) localStorage.setItem('fumbo_seen_version', whatsNewVersion);
  document.getElementById('whatsnew').style.display = 'none';
}
renderToolstrip();
load().then(() => { const t = new URLSearchParams(location.search).get('tab'); if (t && ALL_TABS.includes(t)) gotoTab(t); });
checkForUpdateQuiet();
maybeShowWhatsNew();
setInterval(checkForUpdateQuiet, 6 * 60 * 60 * 1000);
setInterval(() => { if (tab === 'intercept') load(); }, 1000);
setInterval(() => { if (tab === 'history') load(); }, 4000);
</script>
</body>
</html>
"##;
