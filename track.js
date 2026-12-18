/* ARACHNID telemetry: injected into every CTFd page by nginx.
   Sends clicks and a heartbeat (username, team, page, clicked element label) to /track. It never reads or sends form input. */
(function () {
  if (window.__arachnid) return;
  window.__arachnid = 1;
  var I = window.init || {};
  function clean(s) {
    return (s || '').toString().trim().slice(0, 60)
      .replace(/\s+/g, '+').replace(/[^A-Za-z0-9_.\-\/#:>|+]/g, '_');
  }
  function send(q) { try { fetch('/track?' + q, { keepalive: true, cache: 'no-store' }); } catch (err) {} }

  document.addEventListener('click', function (e) {
    var el = e.target.closest ? e.target.closest('a, button, input[type=button], input[type=submit], [role=button], .challenge-button, [data-toggle]') : null;
    if (!el) return;
    var what = el.tagName.toLowerCase() + (el.id ? '#' + el.id : '');
    var label = (el.tagName === 'INPUT') ? (el.value || el.name || '') : (el.innerText || el.getAttribute('aria-label') || '');
    if (el.getAttribute('href')) label += ' -> ' + el.getAttribute('href');
    send('k=c&u=' + clean(I.userName || 'anon') + '&tm=' + clean(I.teamName) +
         '&p=' + clean(location.pathname) + '&e=' + clean(what + ' | ' + label));
  }, true);

  function beat() {
    if (document.hidden || !I.userName) return;     /* only while the tab is visible and someone is logged in */
    send('k=h&u=' + clean(I.userName) + '&tm=' + clean(I.teamName) + '&p=' + clean(location.pathname));
  }
  setInterval(beat, 30000);
  beat();
})();
