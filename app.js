/* ARACHNID SOC dashboard: reads Loki through the nginx proxy at /soc-api/ */
(function () {
  'use strict';

  var C = { blue: '#3b82f6', green: '#22a55a', yellow: '#e6b21f', red: '#ef4f45', cyan: '#22b4d4', purple: '#8b6cf0', orange: '#f97316' };
  var BT = '`';
  var STATS_MS = 1000;     /* statistics, charts, top lists, health (about 25 queries per refresh) */
  var PLAYERS_MS = 1000;   /* players, incidents, audit log, cheat watch (3 queries per refresh) */

  /* ---------- LogQL building blocks ---------- */
  var BASE = '{service="nginx"} !~ "GET /track"';
  var PAT = '<ip> - - [<_>] "<method> <path> <_>" <status> <_> "<_>" "<_>"';
  var CPAT = '<ip> - - [<_>] "GET /track?k=c&u=<user>&tm=<team>&p=<page>&e=<event> <_>" <_> <_> "<_>" "<_>"';
  var CLICKS = '{service="nginx"} |= "GET /track?k=c&"';
  var PATHS = '\\.env|\\.git|wp-login|wp-admin|phpmyadmin|xmlrpc|etc/passwd|\\.\\./|/admin\\.php|/cgi-bin|/vendor/|\\.sql|\\.bak|/shell|cmd=|union.+select|<script';
  var TOOLS = 'sqlmap|nikto|gobuster|dirbuster|dirb|ffuf|hydra|nmap|masscan|wpscan|burp|nuclei|python-requests|curl/|wget/';
  var SUSP_RE = '(?i)(' + PATHS + '|' + TOOLS + ')';
  var TOOLS_RE = '(?i)(' + TOOLS + ')';
  var STATIC_FILTER = ' !~ ' + BT + '\\.(js|css|png|jpe?g|gif|ico|svg|woff2?|map)( |\\?)' + BT + ' !~ "/themes/"';

  function pat(p) { return ' | pattern ' + BT + p + BT; }
  var Q = {
    req: BASE,
    clicks: CLICKS,
    fail: '{service="nginx"}' + pat(PAT) + ' | method="POST" | path=~"/login.*" | status="200"',
    flag: '{service="nginx"}' + pat(PAT) + ' | method="POST" | path=~"/api/v1/challenges/attempt.*"',
    susp: BASE + ' |~ ' + BT + SUSP_RE + BT,
    nf: BASE + pat(PAT) + ' | status="404"'
  };

  /* ---------- helpers ---------- */
  function $(s) { return document.querySelector(s); }
  function $$(s) { return Array.prototype.slice.call(document.querySelectorAll(s)); }
  function esc(s) {
    return String(s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function fmt(n) {
    n = Number(n) || 0;
    if (n >= 1e6) return (n / 1e6).toFixed(1) + 'M';
    if (n >= 1e4) return (n / 1e3).toFixed(1) + 'k';
    return Math.round(n).toLocaleString();
  }
  function pad(n) { return n < 10 ? '0' + n : '' + n; }
  function hhmmss(t) { var d = new Date(t * 1000); return pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds()); }
  function stamp(t) {
    var d = new Date(t * 1000), h = d.getHours(), ap = h >= 12 ? 'PM' : 'AM';
    h = h % 12; if (h === 0) h = 12;
    return pad(d.getMonth() + 1) + '/' + pad(d.getDate()) + ' ' + pad(h) + ':' + pad(d.getMinutes()) + ' ' + ap;
  }
  function ago(ts, now) {
    var s = Math.max(0, Math.round((now || Date.now() / 1000) - ts));
    if (s < 60) return s + 's ago';
    if (s < 3600) return Math.round(s / 60) + 'm ago';
    if (s < 86400) return Math.round(s / 3600) + 'h ago';
    return Math.round(s / 86400) + 'd ago';
  }
  function nsOf(s) { return String(Math.floor(s)) + '000000000'; }
  function dec(s) {
    try { return decodeURIComponent(String(s).replace(/\+/g, ' ')); } catch (e) { return String(s).replace(/\+/g, ' '); }
  }
  function download(name, text, type) {
    var a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([text], { type: type || 'text/plain' }));
    a.download = name; document.body.appendChild(a); a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 500);
  }
  function csvCell(v) { v = String(v == null ? '' : v); return /[",\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; }

  /* ---------- API ---------- */
  /* request scheduler: browsers allow only 6 parallel connections over HTTP/1.1, so reserve slots for the
     fast player/feed queries ('hi') and cap the heavy statistics queries ('lo') */
  var LIMIT = { hi: 3, lo: 3 }, inflight = { hi: 0, lo: 0 }, waiting = { hi: [], lo: [] };
  function runJob(prio, job) {
    inflight[prio]++;
    job.fn().then(function (v) { inflight[prio]--; job.resolve(v); pump(); },
                  function (e) { inflight[prio]--; job.reject(e); pump(); });
  }
  function pump() {
    ['hi', 'lo'].forEach(function (prio) {
      while (inflight[prio] < LIMIT[prio] && waiting[prio].length) runJob(prio, waiting[prio].shift());
    });
  }
  function api(path, params, prio) {
    prio = prio || 'lo';
    return new Promise(function (resolve, reject) {
      waiting[prio].push({ fn: function () { return rawApi(path, params); }, resolve: resolve, reject: reject });
      pump();
    });
  }
  function rawApi(path, params) {
    var u = new URL('/soc-api/' + path, location.origin);
    Object.keys(params).forEach(function (k) { u.searchParams.set(k, params[k]); });
    var ctl = new AbortController();
    var timer = setTimeout(function () { ctl.abort(); }, 25000);   /* never hang forever */
    return fetch(u.toString(), { cache: 'no-store', credentials: 'same-origin', signal: ctl.signal }).then(function (r) {
      clearTimeout(timer);
      if (!r.ok) return r.text().then(function (t) { throw new Error(r.status + ' ' + t.slice(0, 160)); });
      return r.json();
    }).then(function (j) { return j.data; }, function (e) {
      clearTimeout(timer);
      throw (e && e.name === 'AbortError') ? new Error('request timed out after 25 s') : e;
    });
  }
  function qRange(q, start, end, step) { return api('query_range', { query: q, start: nsOf(start), end: nsOf(end), step: String(step) }); }
  function qInst(q, t) { return api('query', { query: q, time: nsOf(t) }); }
  function qLogs(q, start, end, limit, prio) {
    return api('query_range', { query: q, start: nsOf(start), end: nsOf(end), limit: String(limit), direction: 'backward' }, prio);
  }
  function seriesOf(data) {
    if (!data || !data.result) return [];
    return data.result.map(function (s) {
      return { metric: s.metric || {}, pts: (s.values || []).map(function (p) { return [Number(p[0]), parseFloat(p[1]) || 0]; }) };
    });
  }
  function vectorOf(data) {
    if (!data || !data.result) return [];
    return data.result.map(function (s) { return { metric: s.metric || {}, v: parseFloat(s.value[1]) || 0 }; });
  }
  function scalar(data) { var v = vectorOf(data); return v.length ? v[0].v : 0; }
  function logsOf(data) {
    var out = [];
    if (!data || !data.result) return out;
    data.result.forEach(function (s) {
      (s.values || []).forEach(function (v) { out.push({ ts: Number(v[0]) / 1e9, line: v[1] }); });
    });
    out.sort(function (a, b) { return b.ts - a.ts; });
    return out;
  }
  function sumPts(pts, from) { var s = 0; pts.forEach(function (p) { if (!from || p[0] >= from) s += p[1]; }); return s; }
  function firstSeries(arr) { return arr.length ? arr[0].pts : []; }

  /* ---------- log line parsing ---------- */
  var SID_RE = /"sid=([0-9A-Za-z-]+)"/;
  function sidOf(line) {
    var m = SID_RE.exec(line);
    return m && m[1] !== '-' ? m[1] : '';
  }
  var NGX = /^([0-9a-fA-F:.]+) \S+ \S+ \[[^\]]+\] "(\S+) (\S+)[^"]*" (\d{3}) (\d+) "[^"]*" "([^"]*)"/;
  var SUSP_JS = new RegExp(PATHS + '|' + TOOLS, 'i');
  function parseNginx(line) {
    var m = NGX.exec(line);
    if (!m) return null;
    return { ip: m[1], method: m[2], path: m[3], status: +m[4], ua: m[6], sid: sidOf(line) };
  }
  function classify(r) {
    if (SUSP_JS.test(r.path) || SUSP_JS.test(r.ua)) {
      var tool = SUSP_JS.test(r.ua) && !SUSP_JS.test(r.path);
      return { sev: 'HIGH', title: tool ? 'Attack-tool user agent' : 'Scanner path requested' };
    }
    if (r.method === 'POST' && /^\/login/.test(r.path) && r.status === 200) return { sev: 'MED', title: 'Failed login' };
    if (r.status >= 500) return { sev: 'MED', title: 'Server error (' + r.status + ')' };
    if (r.status === 404 || r.status === 401 || r.status === 403 || r.status === 429) return { sev: 'LOW', title: 'Probe / blocked request (' + r.status + ')' };
    return null;
  }
  function taskOf(r) {
    var p = r.path;
    if (r.method === 'POST' && /\/challenges\/attempt/.test(p)) return 'Submitting flag';
    if (/^\/login/.test(p)) return 'Logging in';
    if (/^\/register/.test(p)) return 'Registering';
    if (/^\/(api\/v1\/)?challenges/.test(p)) return 'Browsing challenges';
    if (/^\/(api\/v1\/)?scoreboard/.test(p)) return 'Viewing scoreboard';
    if (/^\/(api\/v1\/)?(teams|users)/.test(p)) return 'Viewing profiles';
    if (/^\/admin/.test(p)) return 'Admin panel';
    if (/^\/api\//.test(p)) return 'API call';
    return r.method + ' ' + (p.length > 26 ? p.slice(0, 26) + '...' : p);
  }
  function auditOf(r) {
    if (r.method === 'GET' || r.method === 'HEAD' || r.method === 'OPTIONS') return null;
    if (/\/challenges\/attempt/.test(r.path)) return null;
    var t = null, icon = 'edit';
    if (r.method === 'POST' && /^\/login/.test(r.path) && r.status === 302) { t = 'User login'; icon = 'lock'; }
    else if (r.method === 'POST' && /^\/register/.test(r.path) && r.status === 302) { t = 'New registration'; icon = 'user'; }
    else if (/^\/admin/.test(r.path)) { t = 'Admin action'; icon = 'gear'; }
    else {
      var m = /^\/api\/v1\/([a-z_]+)/.exec(r.path);
      if (m) {
        var verb = r.method === 'POST' ? 'created' : r.method === 'DELETE' ? 'deleted' : 'updated';
        var ent = m[1].replace(/_/g, ' ');
        t = ent.charAt(0).toUpperCase() + ent.slice(1) + ' ' + verb;
        icon = r.method === 'DELETE' ? 'trash' : 'edit';
      }
    }
    return t ? { title: t, icon: icon } : null;
  }
  var HB_RE = /\/track\?k=h&u=([^&]*)&tm=([^&]*)&p=([^&\s]*)/;
  function parseBeat(line) {
    var m = HB_RE.exec(line), ip = /^(\S+)/.exec(line);
    if (!m) return null;
    return { ip: ip ? ip[1] : '', user: dec(m[1]), team: dec(m[2]), page: dec(m[3]), sid: sidOf(line) };
  }
  var CLICK_RE = /\/track\?k=c&u=([^&]*)&tm=([^&]*)&p=([^&\s]*)&e=(\S*)/;
  function parseClick(line) {
    var m = CLICK_RE.exec(line), ip = /^(\S+)/.exec(line);
    if (!m) return null;
    return { ip: ip ? ip[1] : '', user: dec(m[1]), team: dec(m[2]), page: dec(m[3]), ev: dec(m[4]), sid: sidOf(line) };
  }

  /* ---------- who is this IP? (names from click tracking and CTFd's logins.log) ---------- */
  var LOGIN_RE = /\[[^\]]*\]\s+(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]{3,})\s+-\s+(.+?)\s+(?:logged in|registered)/i;
  function parseLogin(line) {
    var m = LOGIN_RE.exec(line);
    return m ? { ip: m[1], name: m[2].trim() } : null;
  }
  function humanEv(ev) {
    var i = ev.indexOf(' | '), s = i >= 0 ? ev.slice(i + 3) : ev;
    s = s.replace(/\s+/g, ' ').trim() || ev;
    return 'Clicked ' + (s.length > 60 ? s.slice(0, 60) + '...' : s);
  }
  function who(ip) {
    var a = state.names[ip];
    if (!a || !a.length) return '';
    a.sort(function (x, y) { return y.ts - x.ts; });
    return a[0].name + (a.length > 1 ? ' +' + (a.length - 1) : '');
  }
  function whoTag(ip, user) {
    var w = user || who(ip);
    return w ? '<strong style="color:var(--txt);font-weight:600">' + esc(w) + '</strong> ' : '';
  }

  /* ---------- state ---------- */
  var state = {
    range: 3600, filter: '', status: '', sort: 'risk', plFilter: '',
    sources: [], raw: [], alerts: [], audit: [], players: [], names: {}, chart: null, heat: null, lastData: null
  };
  try { var saved = +localStorage.getItem('soc.range'); if (saved) state.range = saved; } catch (e) {}
  state.since = 0;   /* optional event start time (epoch seconds): when set, nothing older than this is shown */
  try { var savedSince = +localStorage.getItem('soc.since'); if (savedSince) state.since = savedSince; } catch (e) {}

  /* the time window every query uses: from the chosen start time if there is one, otherwise the last N seconds */
  function winStart(now) { return state.since ? state.since : now - state.range; }
  function winSecs(now) { return state.since ? Math.max(30, now - state.since) : state.range; }
  function notStarted(now) { return state.since && state.since > now; }

  /* ---------- tooltip ---------- */
  function showTip(html, color, x, y) {
    var t = $('#gtip');
    t.innerHTML = html; t.style.borderLeftColor = color || C.red; t.style.display = 'block';
    var w = t.offsetWidth, h = t.offsetHeight;
    t.style.left = Math.min(x + 14, window.innerWidth - w - 10) + 'px';
    t.style.top = Math.min(y + 14, window.innerHeight - h - 10) + 'px';
  }
  function hideTip() { $('#gtip').style.display = 'none'; }

  /* ---------- KPI cards ---------- */
  var KPI_DEFS = [
    { id: 'req', label: 'Requests', color: C.blue },
    { id: 'users', label: 'Active users', color: C.green },
    { id: 'clicks', label: 'Clicks', color: C.cyan },
    { id: 'fail', label: 'Failed logins', color: C.yellow },
    { id: 'susp', label: 'Suspicious hits', color: C.red }
  ];
  function sparkline(canvas, pts, color) {
    var dpr = window.devicePixelRatio || 1, w = canvas.clientWidth, h = canvas.clientHeight;
    canvas.width = w * dpr; canvas.height = h * dpr;
    var c = canvas.getContext('2d'); c.setTransform(dpr, 0, 0, dpr, 0, 0); c.clearRect(0, 0, w, h);
    if (!pts || pts.length < 2) return;
    var max = 1; pts.forEach(function (p) { if (p[1] > max) max = p[1]; });
    var x = function (i) { return i / (pts.length - 1) * w; };
    var y = function (v) { return h - 3 - v / max * (h - 8); };
    var g = c.createLinearGradient(0, 0, 0, h); g.addColorStop(0, color + '40'); g.addColorStop(1, color + '00');
    c.beginPath(); c.moveTo(0, h);
    pts.forEach(function (p, i) { c.lineTo(x(i), y(p[1])); });
    c.lineTo(w, h); c.closePath(); c.fillStyle = g; c.fill();
    c.beginPath(); pts.forEach(function (p, i) { if (i) c.lineTo(x(i), y(p[1])); else c.moveTo(x(i), y(p[1])); });
    c.strokeStyle = color; c.lineWidth = 1.7; c.lineJoin = 'round'; c.stroke();
  }
  function renderKpis(vals, spark, st) {
    var box = $('#kpis');
    if (!box.children.length) {
      box.innerHTML = KPI_DEFS.map(function (k) {
        return '<div class="card kpi clk" data-k="' + k.id + '" title="Click for details"><div class="l"><i style="background:' + k.color + '"></i>' + k.label +
          '</div><div class="v mono" id="kv-' + k.id + '">-</div><canvas id="ks-' + k.id + '"></canvas></div>';
      }).join('') + '<div class="card kpi resp clk" data-k="resp" title="Click for details"><div class="l">HTTP responses</div><div class="g" id="respGrid"></div></div>';
    }
    KPI_DEFS.forEach(function (k) {
      $('#kv-' + k.id).textContent = fmt(vals[k.id]);
      sparkline($('#ks-' + k.id), spark[k.id], k.color);
    });
    var defs = [['2xx', C.green, st.s2], ['3xx', C.blue, st.s3], ['4xx', C.yellow, st.s4], ['5xx', C.red, st.s5]];
    $('#respGrid').innerHTML = defs.map(function (d) {
      return '<div><i style="background:' + d[1] + '"></i>' + d[0] + '<b class="mono">' + fmt(d[2]) + '</b></div>';
    }).join('');
  }

  /* ---------- live source table ---------- */
  function riskLabel(r) { return r >= 60 ? 'High' : r >= 25 ? 'Medium' : 'Low'; }
  function statusOf(s, now) {
    if (s.risk >= 60) return { t: 'Flagged', c: 'r1' };
    if (s.risk >= 25) return { t: 'Watch', c: 'c1' };
    if (s.last && now - s.last < 120) return { t: 'Active', c: 'g1' };
    return { t: 'Idle', c: 'y1' };
  }
  function visibleSources() {
    var now = Date.now() / 1000, f = state.filter.toLowerCase();
    var rows = state.sources.filter(function (s) {
      if (state.status && s.status.t !== state.status) return false;
      if (!f) return true;
      return (s.ip + ' ' + (s.user || '') + ' ' + s.task).toLowerCase().indexOf(f) !== -1;
    });
    rows.sort(function (a, b) {
      if (state.sort === 'req') return b.req - a.req;
      if (state.sort === 'recent') return (b.last || 0) - (a.last || 0);
      return b.risk - a.risk || b.req - a.req;
    });
    return rows;
  }
  function renderSources() {
    var now = Date.now() / 1000, rows = visibleSources();
    if (!rows.length) { $('#srcTable').innerHTML = '<div class="empty">No sources match. Open the CTFd site to generate traffic.</div>'; return; }
    $('#srcTable').innerHTML = '<table><thead><tr><th>Source</th><th>Task</th><th>Urgency Score</th><th>Requests</th><th>Clicks</th>' +
      '<th>Status</th><th>Last Activity</th><th></th></tr></thead><tbody>' +
      rows.map(function (s) {
        return '<tr><td class="src"><b>' + esc(s.user || s.ip) + '</b>' + (s.user ? '<small class="mono">' + esc(s.ip) + '</small>' : '') +
          '</td><td>' + esc(s.task) + '</td><td>' + s.risk + ' (' + riskLabel(s.risk) + ')</td><td class="mono">' + fmt(s.req) +
          '</td><td class="mono">' + fmt(s.clicks) + '</td><td><span class="pill ' + s.status.c + '">' + s.status.t + '</span></td><td>' +
          (s.last ? ago(s.last, now) : '-') + '</td><td><button class="vd" data-ip="' + esc(s.ip) + '">View Details</button></td></tr>';
      }).join('') + '</tbody></table>';
  }
  function openDetails(ip) {
    var s = state.sources.filter(function (x) { return x.ip === ip; })[0];
    var ev = state.raw.filter(function (r) { return r.ip === ip; }).slice(0, 30);
    var now = Date.now() / 1000;
    var box = $('#modalBox');
    box.innerHTML = '<button class="x" id="mx">&times;</button><h2>' + esc(s && s.user ? s.user : ip) + '</h2>' +
      '<div class="mono" style="color:var(--dim)">' + esc(ip) + '</div>' +
      ((state.names[ip] || []).length > 1 ? '<div style="margin-top:6px;color:var(--dim)">Accounts seen on this IP: <b style="color:var(--txt)">' +
        esc(state.names[ip].map(function (n) { return n.name; }).join(', ')) + '</b></div>' : '') +
      (s ? '<div class="meta"><div>Urgency score<b>' + s.risk + ' (' + riskLabel(s.risk) + ')</b></div><div>Requests<b>' + fmt(s.req) +
        '</b></div><div>Failed logins<b>' + fmt(s.fl) + '</b></div><div>404 probes<b>' + fmt(s.nf) + '</b></div><div>Flag attempts<b>' +
        fmt(s.fa) + '</b></div><div>Scanner hits<b>' + fmt(s.su) + '</b></div></div>' : '') +
      '<div style="font-weight:600;margin:6px 0 8px">Recent requests</div>' +
      (ev.length ? '<div class="tw"><table><thead><tr><th>Time</th><th>Method</th><th>Path</th><th>Status</th><th>Client</th></tr></thead><tbody>' +
        ev.map(function (r) {
          var c = r.status >= 500 ? 'r1' : r.status >= 400 ? 'y1' : r.status >= 300 ? 'c1' : 'g1';
          return '<tr><td class="mono">' + hhmmss(r.ts) + '</td><td>' + esc(r.method) + '</td><td class="mono" style="white-space:normal;word-break:break-all">' +
            esc(r.path) + '</td><td><span class="pill ' + c + '">' + r.status + '</span></td><td style="white-space:normal;max-width:240px;color:var(--dim)">' +
            esc(r.ua.slice(0, 90)) + '</td></tr>';
        }).join('') + '</tbody></table></div>' : '<div class="empty">No recent requests in the loaded window.</div>');
    $('#modal').style.display = 'flex';
    $('#mx').addEventListener('click', closeModal);
  }
  /* ---------- live player monitoring (grouped by registered name) ---------- */
  function playerStatus(p, now) {
    if (p.loggedOut) return { t: 'Logged out', c: 'n1' };
    var a = now - p.last;
    if (a < 90) return { t: 'Active', c: 'g1' };
    if (a < 1800) return { t: 'Idle', c: 'y1' };
    return { t: 'Offline', c: 'n1' };
  }
  function visiblePlayers() {
    var f = state.plFilter.toLowerCase();
    return state.players.filter(function (p) {
      if (!f) return true;
      return (p.name + ' ' + p.team + ' ' + p.action + ' ' + p.page + ' ' + Object.keys(p.ips).join(' ')).toLowerCase().indexOf(f) !== -1;
    });
  }
  function doingOf(p, now) {
    if (p.loggedOut) return 'Logged out';
    if (p.actTs && now - p.actTs < 300) return p.action;                 /* a real click or login in the last 5 min */
    if (p.page && now - p.last < 120) return 'Viewing ' + p.page;       /* page open (heartbeat) but no recent click */
    return p.action || '-';
  }
  function renderPlayers() {
    var now = Date.now() / 1000, rows = visiblePlayers().slice(0, 1000), box = $('#plTable');
    if (!rows.length) {
      box.innerHTML = '<div class="empty">' + (state.players.length ? 'No players match the search.' :
        'No named players yet. Players appear after they log in, or click while logged in.') + '</div>';
      return;
    }
    box.innerHTML = '<table><thead><tr><th>Player</th><th>Doing</th><th>Page</th><th>IP</th><th>Clicks</th><th>Status</th><th>Last Activity</th><th></th></tr></thead><tbody>' +
      rows.map(function (p) {
        var st = playerStatus(p, now), ips = Object.keys(p.ips);
        return '<tr><td class="src"><b>' + esc(p.name) + '</b>' + (p.team ? '<small>' + esc(p.team) + '</small>' : '') + '</td><td>' + esc(doingOf(p, now)) +
          '</td><td class="mono" style="color:var(--dim)">' + esc(p.page || '-') + '</td><td class="mono">' + esc(p.ip || ips[0] || '-') +
          (ips.length > 1 ? ' +' + (ips.length - 1) : '') + '</td><td class="mono">' + fmt(p.clicks) + '</td><td><span class="pill ' + st.c + '">' + st.t +
          '</span></td><td>' + (p.last ? ago(p.last, now) : '-') + '</td><td><button class="vd vp" data-user="' + esc(p.name) + '">View Details</button></td></tr>';
      }).join('') + '</tbody></table>';
  }
  function openPlayer(name) {
    var p = state.players.filter(function (x) { return x.name === name; })[0];
    if (!p) return;
    var now = Date.now() / 1000, ips = Object.keys(p.ips);
    var ev = p.events.slice().sort(function (a, b) { return b.ts - a.ts; }).slice(0, 40);
    $('#modalBox').innerHTML = '<button class="x" id="mx">&times;</button><h2>' + esc(p.name) + '</h2>' +
      '<div style="color:var(--dim)">' + esc(p.team || 'No team recorded') + '</div>' +
      '<div class="meta"><div>Clicks<b>' + fmt(p.clicks) + '</b></div><div>Logins seen<b>' + fmt(p.logins) + '</b></div><div>Last activity<b>' +
      (p.last ? ago(p.last, now) : '-') + '</b></div><div>IP addresses<b class="mono" style="font-size:13px">' + esc(ips.join(', ') || '-') + '</b></div></div>' +
      '<div style="font-weight:600;margin:6px 0 8px">Recent activity</div>' +
      (ev.length ? '<div class="tw"><table><thead><tr><th>Time</th><th>Page</th><th>Action</th></tr></thead><tbody>' + ev.map(function (e) {
        return '<tr><td class="mono">' + hhmmss(e.ts) + '</td><td class="mono">' + esc(e.page || '-') + '</td><td style="white-space:normal">' + esc(e.ev) + '</td></tr>';
      }).join('') + '</tbody></table></div>' : '<div class="empty">No activity recorded.</div>');
    $('#modal').style.display = 'flex';
    $('#mx').addEventListener('click', closeModal);
  }
  /* ---------- KPI drill-down: click a tile to see who and what is behind the number ---------- */
  function sCls(s) { return s >= 500 ? 'r1' : s >= 400 ? 'y1' : s >= 300 ? 'c1' : 'g1'; }
  function whoOf(r) { return r.user || who(r.ip) || ''; }
  function whoCell(r) {
    var n = whoOf(r);
    return '<td class="src"><b>' + esc(n || r.ip) + '</b>' + (n ? '<small class="mono">' + esc(r.ip) + '</small>' : '') + '</td>';
  }
  function tblHtml(heads, rows, empty) {
    if (!rows.length) return '<div class="empty">' + empty + '</div>';
    return '<div class="tw" style="max-height:46vh;overflow:auto"><table><thead><tr>' + heads.map(function (h) { return '<th>' + h + '</th>'; }).join('') +
      '</tr></thead><tbody>' + rows.join('') + '</tbody></table></div>';
  }
  function reqRow(r, extra) {
    return '<tr><td class="mono">' + hhmmss(r.ts) + '</td>' + whoCell(r) + '<td>' + esc(r.method) + '</td><td class="mono" style="white-space:normal;word-break:break-all">' +
      esc(r.path.length > 120 ? r.path.slice(0, 120) + '...' : r.path) + '</td><td><span class="pill ' + sCls(r.status) + '">' + r.status + '</span></td>' +
      (extra === undefined ? '' : '<td style="white-space:normal;color:var(--dim)">' + extra + '</td>') + '</tr>';
  }
  function topBy(arr, keyFn, n) {
    var m = {}; arr.forEach(function (r) { var k = keyFn(r); if (k) m[k] = (m[k] || 0) + 1; });
    return Object.keys(m).map(function (k) { return { k: k, v: m[k] }; }).sort(function (a, b) { return b.v - a.v; }).slice(0, n);
  }
  function topHtml(title, items) {
    if (!items.length) return '';
    var max = items[0].v || 1;
    return '<div style="flex:1;min-width:230px"><div style="font-weight:600;margin:8px 0 6px">' + title + '</div>' + items.map(function (i) {
      return '<div style="margin:5px 0"><div style="display:flex;justify-content:space-between;gap:10px"><span class="mono" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' +
        esc(i.k) + '</span><b class="mono">' + fmt(i.v) + '</b></div><div class="mini"><i style="width:' + Math.max(4, i.v / max * 100) + '%;background:var(--crimson)"></i></div></div>';
    }).join('') + '</div>';
  }
  function isSusp(r) { return SUSP_JS.test(r.path) || SUSP_JS.test(r.ua); }
  function openKpi(id) {
    var now = Math.floor(Date.now() / 1000), raw = state.raw.slice().sort(function (a, b) { return b.ts - a.ts; }), title = '', note = '', body = '';
    var who2 = function (r) { return whoOf(r) || r.ip; };
    if (id === 'req') {
      title = 'Requests';
      var rr = raw.filter(function (r) { return !/^\/(track|events)/.test(r.path); });
      note = 'Latest ' + fmt(rr.length) + ' page and API requests in the loaded window (static files hidden).';
      body = '<div style="display:flex;gap:22px;flex-wrap:wrap">' + topHtml('Top sources', topBy(rr, who2, 8)) + topHtml('Top paths', topBy(rr, function (r) { return r.path.split('?')[0]; }, 8)) + '</div>' +
        '<div style="font-weight:600;margin:12px 0 8px">Recent requests</div>' +
        tblHtml(['Time', 'Source', 'Method', 'Path', 'Status'], rr.slice(0, 150).map(function (r) { return reqRow(r); }), 'No requests loaded.');
    } else if (id === 'users') {
      title = 'Active users';
      var ps = state.players.slice().sort(function (a, b) { return b.last - a.last; });
      note = 'Players seen in the loaded window. Active = activity in the last 90 s.';
      body = tblHtml(['Player', 'Team', 'Doing', 'Page', 'IP', 'Status', 'Last activity'], ps.map(function (p) {
        var st = playerStatus(p, now), ips = Object.keys(p.ips);
        return '<tr><td class="src"><b>' + esc(p.name) + '</b></td><td>' + esc(p.team || '-') + '</td><td>' + esc(doingOf(p, now)) + '</td><td class="mono" style="color:var(--dim)">' +
          esc(p.page || '-') + '</td><td class="mono">' + esc(ips.join(', ') || '-') + '</td><td><span class="pill ' + st.c + '">' + st.t + '</span></td><td>' + (p.last ? ago(p.last, now) : '-') + '</td></tr>';
      }), 'No named players yet.');
    } else if (id === 'clicks') {
      title = 'Clicks';
      var ev = [];
      state.players.forEach(function (p) { p.events.forEach(function (e) { ev.push({ ts: e.ts, name: p.name, page: e.page, ev: e.ev }); }); });
      ev.sort(function (a, b) { return b.ts - a.ts; });
      note = 'Latest tracked clicks and actions by logged-in players.';
      body = '<div style="display:flex;gap:22px;flex-wrap:wrap">' + topHtml('Most clicking players', topBy(ev, function (e) { return e.name; }, 8)) + topHtml('Most clicked pages', topBy(ev, function (e) { return e.page; }, 8)) + '</div>' +
        '<div style="font-weight:600;margin:12px 0 8px">Recent clicks</div>' +
        tblHtml(['Time', 'Player', 'Page', 'Action'], ev.slice(0, 150).map(function (e) {
          return '<tr><td class="mono">' + hhmmss(e.ts) + '</td><td class="src"><b>' + esc(e.name) + '</b></td><td class="mono">' + esc(e.page || '-') + '</td><td style="white-space:normal">' + esc(e.ev) + '</td></tr>';
        }), 'No clicks recorded yet.');
    } else if (id === 'fail') {
      title = 'Failed logins';
      var fl = raw.filter(function (r) { return r.method === 'POST' && /^\/login/.test(r.path) && r.status === 200; });
      var byIp = topBy(fl, function (r) { return r.ip; }, 8);
      note = fmt(fl.length) + ' failed login attempts in the loaded window (a login form returned again instead of redirecting).';
      body = '<div style="display:flex;gap:22px;flex-wrap:wrap">' + topHtml('Attempts by IP', byIp) + '</div>' +
        '<div style="font-weight:600;margin:12px 0 8px">Attempts</div>' +
        tblHtml(['Time', 'Source', 'Method', 'Path', 'Status', 'Client'], fl.slice(0, 150).map(function (r) { return reqRow(r, esc(r.ua.slice(0, 80))); }), 'No failed logins in the loaded window.');
    } else if (id === 'susp') {
      title = 'Suspicious hits';
      var sh = raw.filter(isSusp);
      var tools = topBy(sh, function (r) { var m = SUSP_JS.exec(r.ua + ' ' + r.path); return m ? m[0].toLowerCase() : ''; }, 8);
      note = fmt(sh.length) + ' requests matching scanner paths or attack-tool user agents in the loaded window.';
      body = '<div style="display:flex;gap:22px;flex-wrap:wrap">' + topHtml('Sources', topBy(sh, who2, 8)) + topHtml('What matched', tools) + topHtml('Paths hit', topBy(sh, function (r) { return r.path.split('?')[0]; }, 8)) + '</div>' +
        '<div style="font-weight:600;margin:12px 0 8px">Hits</div>' +
        tblHtml(['Time', 'Source', 'Method', 'Path', 'Status', 'Client'], sh.slice(0, 150).map(function (r) {
          return reqRow(r, esc(r.ua.slice(0, 80)));
        }), 'No suspicious hits in the loaded window.');
    } else if (id === 'resp') {
      title = 'HTTP responses';
      note = 'Status codes in the loaded window. Click a code row in the list to see paths by looking at the table below.';
      body = '<div style="display:flex;gap:22px;flex-wrap:wrap">' + topHtml('By status code', topBy(raw, function (r) { return String(r.status); }, 10)) +
        topHtml('Error paths (4xx / 5xx)', topBy(raw.filter(function (r) { return r.status >= 400; }), function (r) { return r.status + ' ' + r.path.split('?')[0]; }, 10)) + '</div>' +
        '<div style="font-weight:600;margin:12px 0 8px">Recent errors</div>' +
        tblHtml(['Time', 'Source', 'Method', 'Path', 'Status'], raw.filter(function (r) { return r.status >= 400; }).slice(0, 100).map(function (r) { return reqRow(r); }), 'No error responses loaded.');
    } else return;
    $('#modalBox').innerHTML = '<button class="x" id="mx">&times;</button><h2>' + title + '</h2><div style="color:var(--dim);font-size:12px;margin:4px 0 8px">' + note + '</div>' + body;
    $('#modal').style.display = 'flex';
    $('#mx').addEventListener('click', closeModal);
  }
  function closeModal() { $('#modal').style.display = 'none'; }

  /* ---------- heatmap ---------- */
  var DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
  function buildHeat(pts) {
    var cells = [], d, h;
    for (d = 0; d < 7; d++) { cells.push([]); for (h = 0; h < 24; h++) cells[d].push({ sum: 0, peak: 0, peakT: 0 }); }
    pts.forEach(function (p) {
      var dt = new Date(p[0] * 1000), dd = (dt.getDay() + 6) % 7, hh = dt.getHours(), c = cells[dd][hh];
      c.sum += p[1];
      if (p[1] > c.peak) { c.peak = p[1]; c.peakT = p[0]; }
    });
    var max = 0;
    cells.forEach(function (r) { r.forEach(function (c) { if (c.sum > max) max = c.sum; }); });
    state.heat = { cells: cells, max: max };
    renderHeat();
  }
  function levelOf(v, max) {
    if (!v || !max) return 0;
    var f = v / max;
    return f > .8 ? 5 : f > .6 ? 4 : f > .4 ? 3 : f > .2 ? 2 : 1;
  }
  function renderHeat() {
    var H = state.heat, html = '', d, h;
    if (!H) { $('#heat').innerHTML = '<div class="empty">Loading heatmap...</div>'; return; }
    html += '<div class="heat">';
    for (d = 0; d < 7; d++) {
      html += '<div class="lab">' + DAYS[d] + '</div>';
      for (h = 0; h < 24; h++) html += '<div class="hc l' + levelOf(H.cells[d][h].sum, H.max) + '" data-d="' + d + '" data-h="' + h + '"></div>';
    }
    html += '</div><div class="hx"><span></span>';
    for (h = 0; h < 24; h++) html += '<span>' + (h % 3 === 0 ? pad(h) : '') + '</span>';
    html += '</div>';
    $('#heat').innerHTML = html;
  }
  function heatHover(e) {
    var el = e.target;
    if (!el.classList || !el.classList.contains('hc') || !state.heat) { return; }
    var d = +el.dataset.d, h = +el.dataset.h, c = state.heat.cells[d][h], lv = levelOf(c.sum, state.heat.max);
    var names = ['No activity', 'Low Risk', 'Guarded', 'Elevated Risk', 'High Risk', 'Critical Risk Detected'];
    var col = [C.green, C.green, C.yellow, C.orange, C.red, C.red][lv];
    showTip('<b>' + names[lv] + '</b><div><span>Window</span><span>' + DAYS[d] + ' ' + pad(h) + ':00-' + pad((h + 1) % 24) + ':00</span></div>' +
      '<div><span>Detections</span><span>' + fmt(c.sum) + '</span></div>' +
      (c.peakT ? '<div><span>Peak hour</span><span>' + stamp(c.peakT) + ' (' + fmt(c.peak) + ')</span></div>' : ''), col, e.clientX, e.clientY);
  }

  /* ---------- step chart ---------- */
  function niceMax(m) {
    if (m <= 4) return 4;
    var p = Math.pow(10, Math.floor(Math.log10(m))), n = m / p;
    return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10) * p;
  }
  function drawPerf(series) {
    var cv = $('#perf'), dpr = window.devicePixelRatio || 1;
    var w = cv.clientWidth, h = cv.clientHeight;
    cv.width = w * dpr; cv.height = h * dpr;
    var c = cv.getContext('2d'); c.setTransform(dpr, 0, 0, dpr, 0, 0); c.clearRect(0, 0, w, h);
    var L = 44, R = 10, T = 10, B = 40, pw = w - L - R, ph = h - T - B, times = {}, max = 1;
    series.forEach(function (s) { s.pts.forEach(function (p) { times[p[0]] = 1; if (p[1] > max) max = p[1]; }); });
    var ts = Object.keys(times).map(Number).sort(function (a, b) { return a - b; });
    max = niceMax(max);
    state.chart = { series: series, ts: ts, L: L, pw: pw, T: T, ph: ph };
    c.font = '11px ui-monospace,Menlo,monospace'; c.fillStyle = '#7d7d88'; c.strokeStyle = '#2b1013'; c.lineWidth = 1;
    for (var i = 0; i <= 4; i++) {
      var yy = T + ph - ph * i / 4;
      c.beginPath(); c.moveTo(L, yy); c.lineTo(L + pw, yy); c.stroke();
      c.textAlign = 'right'; c.fillText(fmt(max * i / 4), L - 8, yy + 4);
    }
    $('#legend').innerHTML = series.map(function (s) { return '<span><i style="background:' + s.color + '"></i>' + s.name + '</span>'; }).join('');
    if (ts.length < 2) { c.textAlign = 'center'; c.fillText('waiting for data...', w / 2, h / 2); return; }
    var x = function (t) { return L + (t - ts[0]) / (ts[ts.length - 1] - ts[0]) * pw; };
    var y = function (v) { return T + ph - v / max * ph; };
    c.textAlign = 'center';
    for (var k = 0; k <= 5; k++) {
      var tt = ts[0] + (ts[ts.length - 1] - ts[0]) * k / 5;
      var parts = stamp(tt).split(' ');
      c.fillText(parts[0], x(tt), h - 22); c.fillText(parts[1] + ' ' + parts[2], x(tt), h - 8);
    }
    series.slice().reverse().forEach(function (s) {
      if (s.pts.length < 2) return;
      c.beginPath(); c.moveTo(x(s.pts[0][0]), T + ph);
      c.lineTo(x(s.pts[0][0]), y(s.pts[0][1]));
      for (var j = 1; j < s.pts.length; j++) { c.lineTo(x(s.pts[j][0]), y(s.pts[j - 1][1])); c.lineTo(x(s.pts[j][0]), y(s.pts[j][1])); }
      c.lineTo(x(s.pts[s.pts.length - 1][0]), T + ph); c.closePath();
      c.fillStyle = s.color + '26'; c.fill();
      c.beginPath(); c.moveTo(x(s.pts[0][0]), y(s.pts[0][1]));
      for (var q = 1; q < s.pts.length; q++) { c.lineTo(x(s.pts[q][0]), y(s.pts[q - 1][1])); c.lineTo(x(s.pts[q][0]), y(s.pts[q][1])); }
      c.strokeStyle = s.color; c.lineWidth = 1.6; c.lineJoin = 'round'; c.stroke();
    });
  }
  function perfHover(e) {
    var st = state.chart;
    if (!st || st.ts.length < 2) return;
    var r = $('#perf').getBoundingClientRect(), mx = e.clientX - r.left;
    var t0 = st.ts[0], t1 = st.ts[st.ts.length - 1], t = t0 + (mx - st.L) / st.pw * (t1 - t0);
    if (t < t0 || t > t1) { hideTip(); return; }
    var best = st.ts.reduce(function (a, b) { return Math.abs(b - t) < Math.abs(a - t) ? b : a; });
    showTip('<b>' + stamp(best) + '</b>' + st.series.map(function (s) {
      var v = 0; s.pts.forEach(function (p) { if (p[0] === best) v = p[1]; });
      return '<div><span><i style="display:inline-block;width:7px;height:7px;border-radius:50%;background:' + s.color + ';margin-right:6px"></i>' +
        s.name + '</span><span class="mono">' + fmt(v) + '</span></div>';
    }).join(''), C.blue, e.clientX, e.clientY);
  }

  /* ---------- health ---------- */
  function renderHealth(rows) {
    $('#healthTable').innerHTML = '<table><thead><tr><th>Component</th><th>Status</th><th>Detail</th><th>Last Checked</th></tr></thead><tbody>' +
      rows.map(function (r) {
        return '<tr><td>' + esc(r.name) + '</td><td><span class="pill ' + r.c + '">' + r.s + '</span></td><td style="color:var(--dim)">' + esc(r.detail) +
          '</td><td>' + esc(r.checked) + '</td></tr>';
      }).join('') + '</tbody></table>';
  }
  function healthRows(d, now, errCount, s) {
    function lastTs(k) { var l = logsOf(d[k]); return l.length ? l[0].ts : 0; }
    function ageStatus(ts, goodSec, label) {
      if (!ts) return { s: 'No data', c: 'n1', detail: 'No ' + label + ' in the last 24 h' };
      var age = now - ts;
      return age < goodSec ? { s: 'Healthy', c: 'g1', detail: 'Last ' + label + ' ' + ago(ts, now) }
                           : { s: 'Idle', c: 'y1', detail: 'Last ' + label + ' ' + ago(ts, now) };
    }
    var ng = ageStatus(lastTs('lastNginx'), 600, 'request');
    var ck = ageStatus(lastTs('lastClick'), 900, 'click');
    var ev = ageStatus(lastTs('lastFiles'), 3600, 'event log line');
    var total = s.s2 + s.s3 + s.s4 + s.s5, rate = total ? s.s5 / total * 100 : 0;
    var app = !total ? { s: 'Idle', c: 'y1', detail: 'No requests in range' }
      : rate < 2 ? { s: 'Healthy', c: 'g1', detail: rate.toFixed(1) + '% server errors' }
      : rate < 10 ? { s: 'Degraded', c: 'y1', detail: rate.toFixed(1) + '% server errors' }
      : { s: 'Failed', c: 'r1', detail: rate.toFixed(1) + '% server errors' };
    var lk = errCount === 0 ? { s: 'Healthy', c: 'g1', detail: 'All queries answered' }
      : { s: 'Degraded', c: 'y1', detail: errCount + ' queries failed' };
    var t = hhmmss(now);
    return [
      { name: 'Web server (nginx)', s: ng.s, c: ng.c, detail: ng.detail, checked: 'just now' },
      { name: 'CTFd application', s: app.s, c: app.c, detail: app.detail, checked: 'just now' },
      { name: 'Loki log store', s: lk.s, c: lk.c, detail: lk.detail, checked: 'just now' },
      { name: 'Click tracking (/track)', s: ck.s, c: ck.c, detail: ck.detail, checked: t },
      { name: 'CTFd event logs', s: ev.s, c: ev.c, detail: ev.detail, checked: t }
    ];
  }

  /* ---------- right rail ---------- */
  function renderRing(score, parts) {
    var label = score >= 30 ? 'HIGH' : score >= 10 ? 'ELEVATED' : 'LOW';
    var col = score >= 30 ? C.red : score >= 10 ? C.yellow : C.green;
    var len = 314 * Math.min(score / 60, 1), arc = $('#ringArc');
    arc.setAttribute('stroke-dasharray', len + ' ' + (314 - len)); arc.setAttribute('stroke', col);
    $('#ringVal').textContent = Math.round(score);
    $('#ringLab').textContent = label; $('#ringLab').style.color = col;
    $('#reasons').innerHTML = parts.map(function (p) {
      return '<div><span>' + p[0] + '</span><b class="mono">' + fmt(p[1]) + '</b></div>';
    }).join('');
  }
  var SEV = { HIGH: { l: 'High Risk', c: C.red }, MED: { l: 'Medium Risk', c: C.yellow }, LOW: { l: 'Low Risk', c: C.green } };
  function renderIncidents(now) {
    var a = state.alerts, box = $('#incFeed');
    if (!a.length) { box.innerHTML = '<div class="empty">No incidents in the loaded window.</div>'; }
    else {
      box.innerHTML = a.slice(0, 14).map(function (x) {
        var s = SEV[x.sev];
        return '<div class="it"><i style="background:' + s.c + '"></i><div><b>' + s.l + '</b><p>' + esc(x.title) + ' &middot; ' + whoTag(x.ip, x.user) + '<span class="mono">' + esc(x.ip) +
          '</span> ' + esc(x.path.length > 60 ? x.path.slice(0, 60) + '...' : x.path) + '</p><small>' + ago(x.ts, now) + '</small></div></div>';
      }).join('');
    }
    var cnt = { HIGH: 0, MED: 0, LOW: 0 };
    a.forEach(function (x) { cnt[x.sev]++; });
    var tot = cnt.HIGH + cnt.MED + cnt.LOW;
    var cols = { HIGH: '#ef4444', MED: '#e6b21f', LOW: '#2fbf71' };
    $('#distBar').innerHTML = tot ? ['HIGH', 'MED', 'LOW'].filter(function (k) { return cnt[k]; }).map(function (k) {
      return '<i style="width:' + (cnt[k] / tot * 100) + '%;background:' + cols[k] + '"></i>';
    }).join('') : '<i style="width:100%;background:#1a1a1e"></i>';
    $('#distLegend').innerHTML = ['HIGH', 'MED', 'LOW'].map(function (k) {
      return '<div><i style="background:' + SEV[k].c + '"></i>' + SEV[k].l + ' - ' + cnt[k] + '</div>';
    }).join('');
  }
  var ICONS = {
    lock: '<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 018 0v3"/>',
    user: '<circle cx="12" cy="8" r="3.5"/><path d="M5 20c0-3.5 3-6 7-6s7 2.500 7 6"/>',
    gear: '<circle cx="12" cy="12" r="3"/><path d="M12 3v3M12 18v3M3 12h3M18 12h3M5.600 5.600l2.100 2.100M16.300 16.300l2.100 2.100M5.600 18.400l2.100-2.100M16.300 7.700l2.100-2.100"/>',
    edit: '<path d="M4 20h4L19 9l-4-4L4 16z"/>',
    trash: '<path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13"/>'
  };
  function renderAudit(now) {
    var a = state.audit, box = $('#auditFeed');
    if (!a.length) { box.innerHTML = '<div class="empty">No logins, registrations or admin changes in the loaded window.</div>'; return; }
    box.innerHTML = a.slice(0, 300).map(function (x) {
      return '<div class="it"><div class="ib"><svg viewBox="0 0 24 24">' + ICONS[x.icon] + '</svg></div><div><b>' + esc(x.title) + '</b><p>' + whoTag(x.ip, x.user) + '<span class="mono">' +
        esc(x.ip) + '</span> &middot; ' + esc(x.method) + ' ' + esc(x.path.length > 50 ? x.path.slice(0, 50) + '...' : x.path) + ' (' + x.status +
        ')</p><small>' + ago(x.ts, now) + '</small></div></div>';
    }).join('');
  }
  /* flag submissions feed (from CTFd's submissions.log): time, player, challenge, flag text, result */
  /* challenge id -> name, read from CTFd's own API (needs an admin CTFd session in this browser; falls back to #id) */
  var chalMap = {}, chalAt = 0, chalErr = '';
  function loadChals() {
    if (Date.now() - chalAt < 60000) return;
    chalAt = Date.now();
    var H = { credentials: 'same-origin', cache: 'no-store', headers: { Accept: 'application/json' } };
    function get(u) { return fetch(u, H).then(function (r) { if (!r.ok) throw new Error('HTTP ' + r.status); return r.text(); }).then(function (t) {
      if (/^\s*</.test(t)) throw new Error('CTFd sent its login page: this browser is not logged in to CTFd');
      return JSON.parse(t);
    }); }
    get('/api/v1/challenges?view=admin').catch(function () { return get('/api/v1/challenges'); }).then(function (j) {
      if (!j || !j.success || !j.data) throw new Error('unexpected reply');
      var m = {}; j.data.forEach(function (c) { m[c.id] = { name: c.name, cat: c.category }; });
      chalMap = m; chalErr = ''; renderFlags(Math.floor(Date.now() / 1000));
    }).catch(function (e) {
      chalErr = String(e.message || e); chalAt = Date.now() - 50000;   /* retry in ~10 s */
      if (window.console) console.warn('ARACHNID: challenge names unavailable:', chalErr);
    });
  }
  function chalText(id) { return chalMap[id] ? '"' + chalMap[id].name + '"' : 'challenge ' + id; }
  function chalName(id) {
    var c = chalMap[id];
    return c ? '<b>' + esc(c.name) + '</b>' + (c.cat ? '<small style="display:block;color:var(--mute);font-size:10.5px">' + esc(c.cat) + ' &middot; #' + esc(id) + '</small>' : '')
             : '<span class="mono">#' + esc(id) + '</span>';
  }
  function renderFlags(now) {
    loadChals();
    var box = $('#flTable'); if (!box) return;
    var q = ($('#flSearch').value || '').toLowerCase(), f = $('#flFilter').value;
    var rows = (state.subs || []).filter(function (s) {
      if (state.since && s.ts < state.since) return false;
      if (f === 'CORRECT' && s.status !== 'CORRECT') return false;
      if (f === 'INCORRECT' && !/INCORRECT|WRONG/.test(s.status)) return false;
      return !q || (s.name + ' ' + s.flag + ' ' + s.chal + ' ' + (chalMap[s.chal] ? chalMap[s.chal].name : '')).toLowerCase().indexOf(q) >= 0;
    });
    if (!rows.length) { box.innerHTML = '<div class="empty">No flag submissions in the loaded window.</div>'; return; }
    box.innerHTML = (chalErr ? '<div style="color:var(--gold);font-size:11px;margin:0 0 8px">Challenge names unavailable (' + esc(chalErr) +
      '). Log in to CTFd as admin in this browser, then reload.</div>' : '') +
      '<table><thead><tr><th>Time</th><th>Player</th><th>Challenge</th><th>Flag entered</th><th>Result</th></tr></thead><tbody>' +
      rows.slice(0, 1000).map(function (s) {
        var ok = s.status === 'CORRECT', bad = /INCORRECT|WRONG/.test(s.status);
        return '<tr><td>' + ago(s.ts, now) + '</td><td><b>' + esc(s.name) + '</b></td><td>' + chalName(s.chal) +
          '</td><td class="mono" style="white-space:normal;word-break:break-all">' + esc(s.flag) + '</td><td><span class="pill ' +
          (ok ? 'g1' : bad ? 'r1' : 'y1') + '">' + esc(s.status.toLowerCase()) + '</span></td></tr>';
      }).join('') + '</tbody></table>';
  }
  function renderList(sel, items, color, emptyMsg) {
    var box = $(sel);
    if (!items.length) { box.innerHTML = '<div class="empty">' + emptyMsg + '</div>'; return; }
    var max = Math.max.apply(null, items.map(function (i) { return i.v; })) || 1;
    box.innerHTML = items.map(function (i) {
      return '<div class="it"><div class="nm">' + esc(i.name || '(none)') + '<div class="mini"><i style="width:' + Math.max(4, i.v / max * 100) +
        '%;background:' + (i.color || color) + '"></i></div></div><b class="mono">' + fmt(i.v) + '</b></div>';
    }).join('');
  }
  function renderDonut(a, b) {
    var tot = a + b, r = 46, Cc = 2 * Math.PI * r, fa = tot ? a / tot : 0, arcA = fa * Cc;
    $('#mix').innerHTML = '<svg viewBox="0 0 120 120"><circle cx="60" cy="60" r="' + r + '" fill="none" stroke="' + C.blue + '" stroke-width="14"/>' +
      '<circle cx="60" cy="60" r="' + r + '" fill="none" stroke="' + C.red + '" stroke-width="14" stroke-dasharray="' + arcA + ' ' + Cc + '"/></svg>' +
      '<div class="d"><div><i style="background:' + C.blue + '"></i>Browsers &amp; other<b class="mono">' + fmt(b) + '</b></div>' +
      '<div><i style="background:' + C.red + '"></i>Automation tools<b class="mono">' + fmt(a) + '</b></div>' +
      '<div style="color:var(--mute);font-size:11.5px">' + (tot ? Math.round(fa * 100) : 0) + '% automated</div></div>';
  }

  /* ---------- data assembly ---------- */
  function buildFromLogs(reqLines, clickLines, loginLines, hbLines, now) {
    var raw = [], alerts = [], audit = [], seen = {};
    if (state.since) {   /* nothing from before the chosen start time */
      var keep = function (e) { return e.ts >= state.since; };
      reqLines = reqLines.filter(keep); clickLines = clickLines.filter(keep);
      loginLines = loginLines.filter(keep); hbLines = hbLines.filter(keep);
    }
    /* session id fragment -> account name, learned from clicks and heartbeats (they carry both) */
    var sidUser = {};
    clickLines.concat(hbLines).forEach(function (e) {
      var c = parseClick(e.line) || parseBeat(e.line);
      if (c && c.sid && c.user && c.user !== 'anon' && !sidUser[c.sid]) sidUser[c.sid] = c.user;
    });
    reqLines.forEach(function (e) {
      var r = parseNginx(e.line); if (!r) return;
      r.ts = e.ts; r.user = (r.sid && sidUser[r.sid]) || ''; raw.push(r);
      var cl = classify(r);
      if (cl) alerts.push({ ts: e.ts, ip: r.ip, user: r.user, sev: cl.sev, title: cl.title, path: r.path });
      var au = auditOf(r);
      if (au) audit.push({ ts: e.ts, ip: r.ip, user: r.user, method: r.method, path: r.path, status: r.status, title: au.title, icon: au.icon });
    });
    var clicksByIp = {}, namesByIp = {}, players = {};
    function addName(ip, name, ts, src) {
      if (!name || name === 'anon' || !ip) return;
      var arr = namesByIp[ip] = namesByIp[ip] || [];
      var f = arr.filter(function (x) { return x.name === name; })[0];
      if (f) { if (ts > f.ts) f.ts = ts; } else arr.push({ name: name, ts: ts, src: src });
    }
    function player(name) {
      return players[name] = players[name] || { name: name, team: '', ips: {}, ip: '', ipTs: 0, clicks: 0, logins: 0, last: 0, actTs: 0, action: '', page: '', events: [] };
    }
    var clickLogout = {};
    clickLines.forEach(function (e) {
      var c = parseClick(e.line); if (!c) return;
      clicksByIp[c.ip] = (clicksByIp[c.ip] || 0) + 1;
      if (!c.user || c.user === 'anon') return;
      var p = player(c.user), act = humanEv(c.ev);
      if (/->\s*\/logout/.test(c.ev)) clickLogout[c.user] = Math.max(clickLogout[c.user] || 0, e.ts);   /* the click on Logout itself: instant signal */
      p.clicks++; p.ips[c.ip] = 1;
      if (e.ts > p.ipTs) { p.ipTs = e.ts; p.ip = c.ip; }
      if (c.team && !p.team) p.team = c.team;
      if (e.ts > p.last) { p.last = e.ts; p.page = c.page; }
      if (e.ts > p.actTs) { p.actTs = e.ts; p.action = act; }
      if (p.events.length < 60) p.events.push({ ts: e.ts, page: c.page, ev: act });
      addName(c.ip, c.user, e.ts, 'click');
    });
    loginLines.forEach(function (e) {
      var l = parseLogin(e.line); if (!l) return;
      var p = player(l.name);
      p.ips[l.ip] = 1; p.logins++;
      if (e.ts > p.ipTs) { p.ipTs = e.ts; p.ip = l.ip; }
      if (e.ts > p.last) { p.last = e.ts; p.page = ''; }
      if (e.ts > p.actTs) { p.actTs = e.ts; p.action = 'Logged in'; }
      if (p.events.length < 60) p.events.push({ ts: e.ts, page: '', ev: 'Logged in' });
      addName(l.ip, l.name, e.ts, 'login');
    });
    var lastByIp = {};
    raw.forEach(function (r) { if (!lastByIp[r.ip]) lastByIp[r.ip] = r; });   /* raw is newest first */
    /* presence heartbeats sent by the logged-in browser: real signal that the page is open (anonymous ones are ignored) */
    hbLines.forEach(function (e) {
      var b = parseBeat(e.line); if (!b || !b.user || b.user === 'anon') return;
      var p = player(b.user);
      p.ips[b.ip] = 1;
      if (e.ts > p.ipTs) { p.ipTs = e.ts; p.ip = b.ip; }
      if (b.team && !p.team) p.team = b.team;
      if (e.ts > p.last) { p.last = e.ts; p.page = b.page; }
      addName(b.ip, b.user, e.ts, 'beat');
    });
    /* session attribution: every request that carries a known session belongs to that account (works on shared IPs) */
    var sessionLogout = {};
    raw.forEach(function (r) {
      if (!r.user) return;
      var p = player(r.user);
      p.ips[r.ip] = 1; addName(r.ip, r.user, r.ts, 'session');
      if (r.ts > p.ipTs) { p.ipTs = r.ts; p.ip = r.ip; }
      if (/^\/logout/.test(r.path)) { sessionLogout[r.user] = Math.max(sessionLogout[r.user] || 0, r.ts); return; }
      if (r.ts > p.last) p.last = r.ts;
      var t = taskOf(r);
      if (t !== 'API call' && !/^\/events/.test(r.path) && r.ts > p.actTs) {
        p.actTs = r.ts; p.action = t;
        if (!/^\/api\//.test(r.path)) p.page = r.path;
      }
    });
    Object.keys(clickLogout).forEach(function (u) { sessionLogout[u] = Math.max(sessionLogout[u] || 0, clickLogout[u]); });
    Object.keys(sessionLogout).forEach(function (u) {
      var p = players[u], lo = sessionLogout[u];
      if (p && lo >= p.last - 5) {   /* 5 s tolerance: the click beacon and the /logout line can be stamped slightly out of order */ p.last = lo; p.actTs = lo; p.action = 'Logged out'; p.page = ''; p.loggedOut = true; }
    });
    /* logout fallback for log lines without a session id: an account counts as logged out when its IP requested /logout after that account's last sign of life */
    var logoutByIp = {};
    raw.forEach(function (r) { if (!r.sid && !logoutByIp[r.ip] && /^\/logout/.test(r.path)) logoutByIp[r.ip] = r.ts; });   /* raw is newest first */
    Object.keys(namesByIp).forEach(function (ip) {
      var lo = logoutByIp[ip]; if (!lo) return;
      namesByIp[ip].forEach(function (n) {
        var p = players[n.name];
        if (p && lo > n.ts - 5 && lo >= p.last - 5) { p.last = lo; p.actTs = lo; p.action = 'Logged out'; p.page = ''; p.loggedOut = true; }
      });
    });
    state.raw = raw; state.alerts = alerts; state.audit = audit; state.names = namesByIp;
    state.players = Object.keys(players).map(function (k) { return players[k]; }).sort(function (a, b) { return b.last - a.last; });
    var dets = computeDetections(now);
    renderWatch(dets); pushAlerts(dets);
    return { clicksByIp: clicksByIp, lastByIp: lastByIp };
  }

  /* ---------- cheat watch + live alerts ---------- */
  var seenAlerts = {}, alertsPrimed = false, audioCtx = null;
  var muted = false;
  try { muted = localStorage.getItem('soc.mute') === '1'; } catch (e) {}

  /* ---------- flag-sharing and fast-solve detection (from CTFd's submissions.log) ---------- */
  var SUB_RE = /^\[[^\]]*\]\s+(.+?)\s+submitted\s+b?['"](.*)['"]\s+on\s+(\d+)\s+with kpm\s+(\d+)\s+\[([^\]]+)\]\s*$/;
  function parseSubs(lines) {
    var out = [];
    lines.forEach(function (e) {
      var m = SUB_RE.exec(e.line); if (!m) return;
      out.push({ ts: e.ts, name: m[1].trim(), flag: m[2], chal: m[3], kpm: +m[4], status: m[5].toUpperCase() });
    });
    return out;   /* newest first. The flag text is shown in the Flag Submissions card. */
  }
  function subDetections(out, now) {
    var subs = (state.subs || []).filter(function (s) { return !state.since || s.ts >= state.since; }), wrong = {}, solves = {};
    subs.forEach(function (s) {
      if (/INCORRECT|WRONG/.test(s.status) && s.flag.length >= 4) {
        var k = s.chal + '|' + s.flag;
        var g = wrong[k] = wrong[k] || { chal: s.chal, who: {} };
        if (g.who[s.name] === undefined || s.ts < g.who[s.name]) g.who[s.name] = s.ts;
      } else if (s.status === 'CORRECT') {
        (solves[s.chal] = solves[s.chal] || []).push(s);
      }
      if (s.kpm >= 12 && now - s.ts < 600) {
        out.push({ key: 'kpm:' + s.name + ':' + Math.floor(s.ts / 60), sev: 'HIGH', type: 'Rapid submissions',
                   detail: s.name + ' submitted at ' + s.kpm + ' per minute on ' + chalText(s.chal) });
      }
    });
    /* different accounts sending the identical wrong flag: copying a wrong answer */
    Object.keys(wrong).forEach(function (k) {
      var g = wrong[k], names = Object.keys(g.who);
      if (names.length < 2) return;
      var ts = names.map(function (n) { return g.who[n]; }).sort(function (a, b) { return a - b; });
      var gap = ts[ts.length - 1] - ts[0];
      out.push({ key: 'cp:' + g.chal + ':' + names.slice().sort().join(','), sev: (names.length >= 3 || gap <= 120) ? 'HIGH' : 'MED', type: 'Same wrong flag',
                 detail: names.join(', ') + ' sent the identical incorrect flag on ' + chalText(g.chal) +
                         ' (' + (gap < 60 ? Math.round(gap) + ' s' : Math.round(gap / 60) + ' min') + ' apart)' });
    });
    /* two different accounts solving the same challenge within 30 s of each other */
    Object.keys(solves).forEach(function (c) {
      var arr = solves[c].slice().sort(function (a, b) { return a.ts - b.ts; });
      for (var i = 1; i < arr.length; i++) {
        var a = arr[i - 1], b = arr[i];
        if (a.name !== b.name && b.ts - a.ts <= 30) {
          out.push({ key: 'ns:' + c + ':' + a.name + ':' + b.name, sev: 'MED', type: 'Near-simultaneous solves',
                     detail: a.name + ' and ' + b.name + ' solved ' + chalText(c) + ' ' + Math.round(b.ts - a.ts) + ' s apart' });
        }
      }
    });
    /* a solve within seconds of first opening the challenge (only trusted when the loaded request window reaches back far enough) */
    var firstView = {}, oldest = now;
    state.raw.forEach(function (r) {
      if (r.ts < oldest) oldest = r.ts;
      if (!r.user || r.method !== 'GET') return;
      var m = /^\/api\/v1\/challenges\/(\d+)$/.exec(r.path); if (!m) return;
      var k = r.user + '|' + m[1];
      if (firstView[k] === undefined || r.ts < firstView[k]) firstView[k] = r.ts;
    });
    subs.forEach(function (s) {
      if (s.status !== 'CORRECT') return;
      var v = firstView[s.name + '|' + s.chal], d = v === undefined ? -1 : s.ts - v;
      if (v !== undefined && oldest <= v - 300 && d >= 0 && d <= 15) {
        out.push({ key: 'fs:' + s.name + ':' + s.chal, sev: d <= 5 ? 'HIGH' : 'MED', type: 'Very fast solve',
                   detail: s.name + ' solved ' + chalText(s.chal) + ' ' + Math.round(d) + ' s after first opening it' });
      }
    });
  }

  function computeDetections(now) {
    var out = [], att = {};
    state.raw.forEach(function (r) {
      if (r.method === 'POST' && /^\/api\/v1\/challenges\/attempt/.test(r.path) && now - r.ts <= 60) {
        var k = r.user || r.ip;
        att[k] = (att[k] || 0) + 1;
      }
    });
    Object.keys(att).forEach(function (k) {
      if (att[k] >= 10) {
        out.push({ key: 'bf:' + k + ':' + Math.floor(now / 300), sev: 'HIGH', type: 'Flag brute force',
                   detail: k + ' sent ' + att[k] + ' flag attempts in the last minute' });
      }
    });
    Object.keys(state.names).forEach(function (ip) {
      var names = state.names[ip].map(function (n) { return n.name; });
      if (names.length >= 2) {
        out.push({ key: 'sh:' + ip + ':' + names.sort().join(','), sev: names.length >= 4 ? 'HIGH' : 'MED', type: 'Shared IP',
                   detail: names.length + ' accounts on ' + ip + ': ' + names.join(', ') });
      }
    });
    state.players.forEach(function (p) {
      var n = Object.keys(p.ips).length;
      if (n >= 3) {
        out.push({ key: 'mi:' + p.name + ':' + n, sev: n >= 6 ? 'HIGH' : 'MED', type: 'Account on many IPs',
                   detail: p.name + ' seen from ' + n + ' addresses: ' + Object.keys(p.ips).slice(0, 5).join(', ') });
      }
    });
    subDetections(out, now);
    var uniq = {};
    out = out.filter(function (d) { if (uniq[d.key]) return false; uniq[d.key] = 1; return true; });
    out.sort(function (a, b) { return (a.sev === 'HIGH' ? 0 : 1) - (b.sev === 'HIGH' ? 0 : 1); });
    return out;
  }
  function renderWatch(dets) {
    var box = $('#watchList');
    if (!dets.length) { box.innerHTML = '<div class="empty">No suspicious behaviour detected.</div>'; return; }
    box.innerHTML = dets.slice(0, 12).map(function (d) {
      var c = d.sev === 'HIGH' ? C.red : C.yellow;
      return '<div class="it"><i style="background:' + c + '"></i><div><b>' + esc(d.type) + '</b><p>' + esc(d.detail) + '</p></div></div>';
    }).join('');
  }
  function beep() {
    if (muted) return;
    try {
      audioCtx = audioCtx || new (window.AudioContext || window.webkitAudioContext)();
      if (audioCtx.state === 'suspended') audioCtx.resume();
      var o = audioCtx.createOscillator(), g = audioCtx.createGain();
      o.type = 'sine'; o.frequency.value = 880; g.gain.value = 0.07;
      o.connect(g); g.connect(audioCtx.destination);
      o.start(); o.frequency.setValueAtTime(660, audioCtx.currentTime + 0.12); o.stop(audioCtx.currentTime + 0.28);
    } catch (e) {}
  }
  function toast(d) {
    var box = $('#toasts'), el = document.createElement('div'), c = d.sev === 'HIGH' ? C.red : C.yellow;
    el.className = 'toast'; el.style.setProperty('--c', c);
    el.innerHTML = '<b>' + esc(d.sev === 'HIGH' ? 'High risk · ' : 'Warning · ') + esc(d.type) + '</b><span>' + esc(d.detail) + '</span>';
    box.appendChild(el);
    setTimeout(function () { if (el.parentNode) el.parentNode.removeChild(el); }, 9000);
  }
  function pushAlerts(dets) {
    var fresh = [];
    dets.forEach(function (d) { if (!seenAlerts[d.key]) { seenAlerts[d.key] = 1; fresh.push(d); } });
    state.alerts.forEach(function (a) {
      if (a.sev !== 'HIGH') return;
      var k = 'inc:' + a.ts + a.ip + a.path;
      if (!seenAlerts[k]) {
        seenAlerts[k] = 1;
        fresh.push({ sev: 'HIGH', type: a.title, detail: (a.user || who(a.ip) || a.ip) + '  ' + (a.path.length > 50 ? a.path.slice(0, 50) + '...' : a.path) });
      }
    });
    if (!alertsPrimed) { alertsPrimed = true; return; }   /* first pass only records what already exists */
    fresh.slice(0, 4).forEach(toast);
    if (fresh.length) beep();
  }
  function setMuteLabel() { $('#btnMute').textContent = muted ? '🔕 Sound off' : '🔔 Sound on'; }

  function setStatus(ok, msg) { $('#dot').className = 'dot' + (ok ? '' : ' err'); $('#upd').textContent = msg; }
  function showError(msg) {
    var b = $('#banner');
    if (!msg) { b.style.display = 'none'; return; }
    b.className = 'banner';
    b.style.display = 'block'; b.textContent = msg;
  }
  function showInfo(msg) {
    var b = $('#banner');
    b.className = 'banner info';
    b.style.display = 'block'; b.textContent = msg;
  }
  /* before the chosen start time there is nothing to show: wait, and begin automatically when it arrives */
  function checkWait() {
    var now = Math.floor(Date.now() / 1000);
    if (!notStarted(now)) return false;
    var s = state.since - now, txt = s >= 3600 ? Math.floor(s / 3600) + ' h ' + Math.round((s % 3600) / 60) + ' min' : s >= 60 ? Math.round(s / 60) + ' min' : s + ' s';
    showInfo('Waiting for the start time (' + new Date(state.since * 1000).toLocaleString() + '). The dashboard begins automatically in ' + txt + '.');
    setStatus(true, 'waiting for start');
    return true;
  }

  var busySince = 0;
  function refresh() {   /* skip a tick while the previous refresh is still running (40 s failsafe) */
    if (checkWait()) return Promise.resolve();
    if (busySince && Date.now() - busySince < 40000) return Promise.resolve();
    busySince = Date.now();
    return refreshInner().then(function () { busySince = 0; }, function () { busySince = 0; });
  }
  /* fast lane (every 1 s): only the light log queries that feed players, incidents and the audit log */
  var fastBusy = 0, fastTick = 0;
  function refreshFast() {
    if (checkWait()) return Promise.resolve();
    if (fastBusy && Date.now() - fastBusy < 15000) return Promise.resolve();
    fastBusy = Date.now(); fastTick++;
    var now = Math.floor(Date.now() / 1000), start = winStart(now);
    var jobs = [
      qLogs(BASE + STATIC_FILTER, start, now, 1000, 'hi'),
      qLogs(CLICKS, start, now, 500, 'hi'),
      qLogs('{service="nginx"} |= "GET /track?k=h&"', now - 900, now, 500, 'hi')
    ];
    var wantLogins = !state.loginLines || fastTick % 20 === 1;   /* logins.log changes rarely: re-read about every 20 s */
    var wantSubs = !state.subs || fastTick % 10 === 1;            /* submissions.log: about every 10 s */
    if (wantLogins) jobs.push(qLogs('{job="ctfd_files", filename=~".*logins.log"}', now - 7 * 86400, now, 1000, 'hi'));
    if (wantSubs) jobs.push(qLogs('{job="ctfd_files", filename=~".*submissions.log"}', state.since ? state.since : now - 7 * 86400, now, 2000, 'hi'));
    return Promise.all(jobs).then(function (r) {
      var ri = 3;
      if (wantLogins) { state.loginLines = logsOf(r[ri]); ri++; }
      if (wantSubs) { state.subs = parseSubs(logsOf(r[ri])); }
      buildFromLogs(logsOf(r[0]), logsOf(r[1]), state.loginLines || [], logsOf(r[2]), now);
      state.sources.forEach(function (s) { s.user = who(s.ip); });
      renderPlayers(); renderIncidents(now); renderAudit(now); renderSources(); renderFlags(now);
      setStatus(true, 'live · ' + hhmmss(now));
      fastBusy = 0;
    }, function (e) { fastBusy = 0; if (window.console) console.error('ARACHNID fast refresh:', e); });
  }
  function refreshInner() {
    var now = Math.floor(Date.now() / 1000), w = winSecs(now), start = winStart(now);
    var step = Math.max(15, Math.round(w / 90));
    $('#stepTag').textContent = '· per ' + (step >= 60 ? Math.round(step / 60) + ' min' : step + ' s');
    var win = '[' + w + 's]';
    function cnt(expr) { return 'sum(count_over_time(' + expr + ' [' + step + 's]))'; }
    function status(rx) { return 'sum(count_over_time(' + BASE + pat(PAT) + ' | status=~"' + rx + '" ' + win + '))'; }
    function byIp(expr, k) { return 'topk(' + (k || 15) + ', sum by (ip) (count_over_time(' + expr + ' ' + win + ')))'; }
    var day = now - 86400;

    var jobs = {
      sReq: qRange(cnt(Q.req), start, now, step), sClk: qRange(cnt(Q.clicks), start, now, step),
      sFail: qRange(cnt(Q.fail), start, now, step), sFlag: qRange(cnt(Q.flag), start, now, step),
      sSusp: qRange(cnt(Q.susp), start, now, step), sNf: qRange(cnt(Q.nf), start, now, step),
      users: qInst('count(sum by (user) (count_over_time(' + CLICKS + pat(CPAT) + ' ' + win + ')))', now),
      s2: qInst(status('2..'), now), s3: qInst(status('3..'), now), s4: qInst(status('4..'), now), s5: qInst(status('5..'), now),
      tReq: qInst(byIp(BASE + pat(PAT)), now), tFail: qInst(byIp(Q.fail), now), tNf: qInst(byIp(Q.nf), now),
      tFlag: qInst(byIp(Q.flag), now), tSusp: qInst(byIp(Q.susp + pat(PAT)), now),
      shared: qInst('count by (ip) (sum by (ip, user) (count_over_time(' + CLICKS + pat(CPAT) + ' ' + win + '))) > 1', now),
      uTop: qInst('topk(8, sum by (user) (count_over_time(' + CLICKS + pat(CPAT) + ' ' + win + ')))', now),
      tTop: qInst('topk(8, sum by (team) (count_over_time(' + CLICKS + pat(CPAT) + ' ' + win + ')))', now),
      auto: qInst('sum(count_over_time({service="nginx"} !~ "GET /track" |~ ' + BT + TOOLS_RE + BT + ' ' + win + '))', now),
      human: qInst('sum(count_over_time({service="nginx"} !~ "GET /track" !~ ' + BT + TOOLS_RE + BT + ' ' + win + '))', now),
      reqLines: qLogs(BASE + STATIC_FILTER, start, now, 1000),
      clickLines: qLogs(CLICKS, start, now, 500),
      lastNginx: qLogs('{service="nginx"}', day, now, 1), lastClick: qLogs(CLICKS, day, now, 1),
      lastFiles: qLogs('{job="ctfd_files"}', day, now, 1),
      hbLines: qLogs('{service="nginx"} |= "GET /track?k=h&"', now - 900, now, 500),
      logins: qLogs('{job="ctfd_files", filename=~".*logins.log"}', now - 7 * 86400, now, 1000)
    };
    var keys = Object.keys(jobs);
    return Promise.all(keys.map(function (k) {
      return jobs[k].then(function (v) { return [k, v, null]; }, function (e) { return [k, null, e]; });
    })).then(function (res) {
      var d = {}, errors = [];
      res.forEach(function (r) { d[r[0]] = r[1]; if (r[2]) errors.push(r[0] + ': ' + r[2].message); });
      if (errors.length === keys.length) throw new Error(errors[0]);
      showError(errors.length ? 'Some queries failed (' + errors.length + '/' + keys.length + '): ' + errors[0] : '');

      var P = function (k) { return firstSeries(seriesOf(d[k])); };
      var pReq = P('sReq'), pClk = P('sClk'), pFail = P('sFail'), pFlag = P('sFlag'), pSusp = P('sSusp'), pNf = P('sNf');
      var st = { s2: scalar(d.s2), s3: scalar(d.s3), s4: scalar(d.s4), s5: scalar(d.s5) };
      renderKpis({ req: sumPts(pReq), users: scalar(d.users), clicks: sumPts(pClk), fail: sumPts(pFail), susp: sumPts(pSusp) },
        { req: pReq, users: pClk, clicks: pClk, fail: pFail, susp: pSusp }, st);

      drawPerf([{ name: 'Requests', color: C.blue, pts: pReq }, { name: 'Clicks', color: C.green, pts: pClk },
                { name: 'Failed logins', color: C.yellow, pts: pFail }, { name: 'Flag attempts', color: C.purple, pts: pFlag },
                { name: 'Suspicious', color: C.red, pts: pSusp }]);

      var from5 = now - 300, f5 = sumPts(pFail, from5), s5 = sumPts(pSusp, from5), n5 = sumPts(pNf, from5);
      renderRing(f5 + s5 + n5, [['Failed logins', f5], ['Scanner / tool hits', s5], ['404 probes', n5]]);

      if (d.logins) state.loginLines = logsOf(d.logins);
      var lg = buildFromLogs(logsOf(d.reqLines), logsOf(d.clickLines), state.loginLines || [], logsOf(d.hbLines), now);

      var map = {};
      function put(key, vec) {
        vectorOf(vec).forEach(function (x) {
          var ip = x.metric.ip; if (!ip) return;
          map[ip] = map[ip] || { ip: ip, req: 0, fl: 0, nf: 0, fa: 0, su: 0 };
          map[ip][key] = x.v;
        });
      }
      put('req', d.tReq); put('fl', d.tFail); put('nf', d.tNf); put('fa', d.tFlag); put('su', d.tSusp);
      state.sources = Object.keys(map).map(function (k) {
        var s = map[k], last = lg.lastByIp[s.ip];
        s.risk = Math.min(100, Math.round(s.fl * 4 + s.su * 6 + s.nf + s.fa * 0.3));
        s.user = who(s.ip);
        s.clicks = lg.clicksByIp[s.ip] || 0;
        s.task = last ? taskOf(last) : '-';
        s.last = last ? last.ts : 0;
        s.status = statusOf(s, now);
        return s;
      });
      renderSources(); renderPlayers();

      renderIncidents(now); renderAudit(now);
      renderList('#shared', vectorOf(d.shared).map(function (x) { return { name: x.metric.ip, v: x.v, color: x.v >= 4 ? C.red : C.yellow }; })
        .sort(function (a, b) { return b.v - a.v; }), C.yellow, 'No shared IPs. Every IP maps to one account.');
      renderList('#users', vectorOf(d.uTop).map(function (x) { return { name: dec(x.metric.user || ''), v: x.v }; })
        .sort(function (a, b) { return b.v - a.v; }), C.blue, 'No click data yet. Check that /track returns 204.');
      renderList('#teams', vectorOf(d.tTop).map(function (x) { return { name: dec(x.metric.team || ''), v: x.v }; })
        .sort(function (a, b) { return b.v - a.v; }), C.purple, 'No team data yet.');
      renderDonut(scalar(d.auto), scalar(d.human));
      renderHealth(healthRows(d, now, errors.length, st));

      state.lastData = { generated: new Date(now * 1000).toISOString(), range_seconds: w, http: st, sources: state.sources.map(function (s) {
        return { ip: s.ip, user: s.user, task: s.task, risk: s.risk, requests: s.req, clicks: s.clicks, status: s.status.t, failed_logins: s.fl,
                 probes_404: s.nf, flag_attempts: s.fa, scanner_hits: s.su };
      }), players: state.players.map(function (p) {
        return { name: p.name, team: p.team, ips: Object.keys(p.ips), clicks: p.clicks, logins: p.logins, last_seen: p.last ? new Date(p.last * 1000).toISOString() : '', last_action: p.action, last_page: p.page };
      }), incidents: state.alerts.slice(0, 200), audit: state.audit.slice(0, 200) };
      setStatus(true, 'live · ' + hhmmss(now));
    }).catch(function (e) {
      setStatus(false, 'offline');
      showError('Cannot reach Loki through /soc-api/: ' + e.message +
        '  — check that the nginx /soc-api/ rule is in place, you are logged in, and the loki container is running.');
    });
  }

  function refreshHeat() {
    if (checkWait()) return Promise.resolve();
    var days = +$('#heatRange').value || 7, now = Math.floor(Date.now() / 1000);
    var e = '(sum(count_over_time(' + Q.susp + ' [1h])) or vector(0)) + (sum(count_over_time(' + Q.fail + ' [1h])) or vector(0)) + ' +
            '(sum(count_over_time(' + Q.nf + ' [1h])) or vector(0))';
    return qRange(e, Math.max(now - days * 86400, state.since || 0), now, 3600).then(function (data) {
      buildHeat(firstSeries(seriesOf(data)));
    }).catch(function () { $('#heat').innerHTML = '<div class="empty">Heatmap query failed (history may be too short or Loki is busy).</div>'; });
  }

  /* ---------- wiring ---------- */
  function safe(fn) {
    try {
      var p = fn();
      if (p && p.catch) p.catch(function (e) { if (window.console) console.error('ARACHNID refresh error:', e); });
    } catch (e) {
      if (window.console) console.error('ARACHNID refresh error:', e);
      setStatus(false, 'error: ' + e.message);
    }
  }
  function init() {
    $$('#ranges button').forEach(function (b) {
      b.classList.toggle('on', +b.dataset.s === state.range);
      b.addEventListener('click', function () {
        state.range = +b.dataset.s;
        try { localStorage.setItem('soc.range', state.range); } catch (e) {}
        $$('#ranges button').forEach(function (x) { x.classList.toggle('on', x === b); });
        refresh();
      });
    });
    /* "show from" controls: pick a date and time, or start from now */
    function localISO(d) {
      return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + 'T' + pad(d.getHours()) + ':' + pad(d.getMinutes());
    }
    function paintSince() {
      var on = !!state.since, tag = $('#sinceTag');
      tag.style.display = on ? 'inline-flex' : 'none';
      tag.textContent = on ? 'Since ' + new Date(state.since * 1000).toLocaleString([], { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' }) : '';
      $('#sinceInput').value = on ? localISO(new Date(state.since * 1000)) : '';
      $$('#ranges button').forEach(function (b) {
        b.classList.toggle('on', !on && +b.dataset.s === state.range);
        b.disabled = on; b.style.opacity = on ? 0.45 : 1;
      });
    }
    function setSince(ts) {
      state.since = ts || 0;
      try { localStorage.setItem('soc.since', String(state.since)); } catch (e) {}
      state.subs = undefined; state.loginLines = undefined;     /* re-read with the new window */
      seenAlerts = {}; alertsPrimed = false;                    /* don't pop up alerts for what is already there */
      paintSince();
      safe(refresh); safe(refreshFast); safe(refreshHeat);
    }
    $('#btnSince').addEventListener('click', function () {
      var v = $('#sinceInput').value;
      if (!v) { showError('Pick a date and time first.'); setTimeout(function () { showError(''); }, 3000); return; }
      var t = new Date(v).getTime() / 1000;
      if (isNaN(t)) return;
      setSince(Math.floor(t));
    });
    $('#btnSinceNow').addEventListener('click', function () { setSince(Math.floor(Date.now() / 1000)); });
    $('#btnSinceClear').addEventListener('click', function () { setSince(0); });
    paintSince();

    $('#btnRefresh').addEventListener('click', function () { refresh(); refreshHeat(); });
    $('#btnExportAll').addEventListener('click', function () {
      if (!state.lastData) return;
      download('arachnid-export-' + Date.now() + '.json', JSON.stringify(state.lastData, null, 2), 'application/json');
    });
    $('#btnExport').addEventListener('click', function () {
      var cols = ['ip', 'user', 'task', 'risk', 'req', 'clicks', 'fl', 'nf', 'fa', 'su'];
      var lines = [cols.join(',')].concat(visibleSources().map(function (s) {
        return cols.map(function (c) { return csvCell(s[c]); }).join(',');
      }));
      download('arachnid-sources-' + Date.now() + '.csv', lines.join('\n'), 'text/csv');
    });
    $('#flSearch').addEventListener('input', function () { renderFlags(Math.floor(Date.now() / 1000)); });
    $('#flFilter').addEventListener('change', function () { renderFlags(Math.floor(Date.now() / 1000)); });
    $('#srcSearch').addEventListener('input', function (e) { state.filter = e.target.value.trim(); renderSources(); });
    $('#srcFilter').addEventListener('change', function (e) { state.status = e.target.value; renderSources(); });
    $('#srcSort').addEventListener('change', function (e) { state.sort = e.target.value; renderSources(); });
    setMuteLabel();
    $('#btnMute').addEventListener('click', function () {
      muted = !muted;
      try { localStorage.setItem('soc.mute', muted ? '1' : '0'); } catch (e) {}
      setMuteLabel(); if (!muted) beep();
    });
    $('#plSearch').addEventListener('input', function (e) { state.plFilter = e.target.value.trim(); renderPlayers(); });
    $('#plTable').addEventListener('click', function (e) {
      var b = e.target.closest ? e.target.closest('.vp') : null;
      if (b) openPlayer(b.dataset.user);
    });
    $('#kpis').addEventListener('click', function (e) {
      var k = e.target.closest ? e.target.closest('.clk') : null;
      if (k) openKpi(k.dataset.k);
    });
    $('#srcTable').addEventListener('click', function (e) {
      var b = e.target.closest ? e.target.closest('.vd') : null;
      if (b) openDetails(b.dataset.ip);
    });
    $('#modal').addEventListener('click', function (e) { if (e.target === $('#modal')) closeModal(); });
    document.addEventListener('keydown', function (e) { if (e.key === 'Escape') closeModal(); });
    $('#heatRange').addEventListener('change', refreshHeat);
    $('#heat').addEventListener('mousemove', function (e) { if (e.target.classList && e.target.classList.contains('hc')) heatHover(e); else hideTip(); });
    $('#heat').addEventListener('mouseleave', hideTip);
    $('#perf').addEventListener('mousemove', perfHover);
    $('#perf').addEventListener('mouseleave', hideTip);
    /* sidebar = views: Dashboard shows everything, any other item shows just that section, full size */
    var VIEWS = { players: '#players', flags: '#flags', live: '#live', incidents: '#incidents', heatmap: '#heatmap', perf: '#perfCard', behaviour: '#behaviour', health: '#health', audit: '#audit' };
    function setView(v) {
      if (!VIEWS[v]) v = 'top';
      document.body.dataset.view = v;
      $$('.vshow').forEach(function (x) { x.classList.remove('vshow'); });
      if (v !== 'top') $(VIEWS[v]).classList.add('vshow');
      $$('.sidebar a').forEach(function (a) { a.classList.toggle('on', a.getAttribute('href') === '#' + v); });
      $('.head h1').textContent = v === 'top' ? 'Dashboard' : $('.sidebar a.on').textContent.trim();
      window.scrollTo(0, 0);
      setTimeout(function () { window.dispatchEvent(new Event('resize')); }, 30);   /* redraw canvases that were hidden */
      if (state.chart) setTimeout(function () { drawPerf(state.chart.series); }, 60);
    }
    $$('.sidebar a').forEach(function (a) {
      a.addEventListener('click', function (e) {
        e.preventDefault();
        var v = a.getAttribute('href').slice(1);
        try { history.replaceState(null, '', '#' + v); } catch (er) {}
        setView(v);
      });
    });
    setView((location.hash || '').slice(1));
    window.addEventListener('resize', function () { if (state.chart) drawPerf(state.chart.series); });
    /* timers first, so a failure in the first load can never stop auto-refresh */
    setInterval(function () { if (!document.hidden) safe(refresh); }, STATS_MS);
    setInterval(function () { if (!document.hidden) safe(refreshFast); }, PLAYERS_MS);
    setInterval(function () { if (!document.hidden) safe(refreshHeat); }, 120000);
    document.addEventListener('visibilitychange', function () { if (!document.hidden) safe(refresh); });
    safe(refresh); safe(refreshHeat);
  }

  if (document.readyState !== 'loading') init();
  else document.addEventListener('DOMContentLoaded', init);
})();
