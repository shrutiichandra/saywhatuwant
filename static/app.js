/* Page behaviour. Kept in an external file because the CSP forbids inline scripts. */
(function () {
  'use strict';
  var S = window.SWUW;
  var marker = document.querySelector('[data-page]');
  var page = marker ? marker.getAttribute('data-page') : '';
  var uid = marker ? marker.getAttribute('data-uid') : '';
  var $ = function (id) { return document.getElementById(id); };

  function showError(msg) {
    var el = $('err');
    if (!el) return;
    el.textContent = msg || '';
    el.style.display = msg ? 'block' : 'none';
  }
  function busy(btn, on, label) {
    if (!btn) return;
    if (on) { btn.dataset.label = btn.textContent; btn.textContent = label || 'Working…'; btn.disabled = true; }
    else { btn.textContent = btn.dataset.label || btn.textContent; btn.disabled = false; }
  }
  function go(url) { window.location.replace(url); }

  /** GET /api/keys: the keys object, or null when encryption has not been set up yet. */
  async function getKeys() {
    var res = await fetch('/api/keys', { credentials: 'same-origin', headers: { Accept: 'application/json' } });
    if (res.redirected || res.status === 401) { go('/login'); return new Promise(function () {}); }
    if (res.status === 404) return null;
    if (!res.ok) throw new Error('Could not load your keys.');
    return res.json();
  }
  async function postJson(url, body) {
    return fetch(url, {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body)
    });
  }

  // ---- all pages ----
  document.addEventListener('click', function (e) {
    var c = e.target.closest('[data-confirm]');
    if (c && !window.confirm(c.getAttribute('data-confirm'))) { e.preventDefault(); e.stopPropagation(); }
  }, true);

  // Logging out (or opening login/register) forgets the in-browser key.
  document.addEventListener('submit', function (e) {
    var f = e.target;
    if (f.hasAttribute && f.hasAttribute('data-logout')) {
      e.preventDefault();
      S.clearKey().then(function () { f.submit(); });
    }
  });
  if (page === 'login' || page === 'register') S.clearKey();

  // ---- unlock ----
  async function initUnlock() {
    if (await S.loadKey(uid)) return go('/me');
    var keys = await getKeys();
    if (keys === null) return go('/setup-encryption');
    $('unlock-form').style.display = 'flex';
    $('passphrase').focus();
    $('unlock-form').addEventListener('submit', async function (e) {
      e.preventDefault();
      showError('');
      var btn = e.target.querySelector('button[type=submit]');
      busy(btn, true, 'Unlocking…');
      try {
        var dek = await S.unlock(keys, $('passphrase').value);
        await S.saveKey(uid, dek);
        go('/me');
      } catch (err) {
        showError("That passphrase didn't work. Please try again.");
        busy(btn, false);
      }
    });
  }

  // ---- first-time setup ----
  async function initSetup() {
    var existing = await getKeys();
    if (existing !== null) return go('/unlock');
    var form = $('setup-form');
    form.addEventListener('submit', async function (e) {
      e.preventDefault();
      showError('');
      var p1 = $('passphrase').value, p2 = $('passphrase2').value;
      if (p1.length < S.MIN_PASSPHRASE) return showError('Your passphrase must be at least ' + S.MIN_PASSPHRASE + ' characters.');
      if (p1 !== p2) return showError("The passphrases don't match.");
      var btn = form.querySelector('button[type=submit]');
      busy(btn, true, 'Creating your keys…');
      try {
        var res = await S.setup(p1);
        var r = await postJson('/api/keys', res.payload);
        if (r.status === 409) return go('/unlock');
        if (!r.ok) throw new Error('save failed');
        await S.saveKey(uid, res.dek);
        form.style.display = 'none';
        $('recovery-text').textContent = res.recoveryKey;
        $('recovery-panel').style.display = 'block';
        window.onbeforeunload = function () { return 'Save your recovery key first.'; };
        $('download-key').addEventListener('click', function () {
          var a = document.createElement('a');
          a.href = URL.createObjectURL(new Blob(['SayWhatUWant recovery key\n\n' + res.recoveryKey + '\n'], { type: 'text/plain' }));
          a.download = 'saywhatuwant-recovery-key.txt';
          a.click();
          setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
        });
        $('saved').addEventListener('change', function () { $('continue').disabled = !$('saved').checked; });
        $('continue').addEventListener('click', function () { window.onbeforeunload = null; go('/me'); });
      } catch (err) {
        showError('Something went wrong setting up encryption. Please try again.');
        busy(btn, false);
      }
    });
  }

  // ---- recover with recovery key ----
  async function initRecover() {
    var keys = await getKeys();
    if (keys === null) return go('/setup-encryption');
    $('recover-form').addEventListener('submit', async function (e) {
      e.preventDefault();
      showError('');
      var p1 = $('passphrase').value, p2 = $('passphrase2').value;
      if (p1.length < S.MIN_PASSPHRASE) return showError('Your new passphrase must be at least ' + S.MIN_PASSPHRASE + ' characters.');
      if (p1 !== p2) return showError("The passphrases don't match.");
      var btn = e.target.querySelector('button[type=submit]');
      busy(btn, true, 'Recovering…');
      try {
        var res = await S.recover(keys, $('recovery-key').value, p1);
        var r = await postJson('/api/keys/rewrap', res.payload);
        if (!r.ok) throw new Error('save failed');
        await S.saveKey(uid, res.dek);
        go('/me');
      } catch (err) {
        showError("That recovery key didn't work. Check it and try again.");
        busy(btn, false);
      }
    });
  }

  // ---- write ----
  async function initWrite() {
    $('today').textContent = new Date().toLocaleDateString(undefined, { weekday: 'long', month: 'long', day: 'numeric' });
    if (!(await S.loadKey(uid))) return go('/unlock');
    var form = $('write-form');
    form.addEventListener('submit', async function (e) {
      e.preventDefault();
      var key = await S.loadKey(uid);
      if (!key) return go('/unlock');
      var ta = $('content');
      var text = ta.value.trim();
      if (!text) return;
      $('ciphertext').value = await S.encryptText(key, text);
      // Make sure the plaintext is never part of the request.
      ta.removeAttribute('name');
      ta.value = '';
      form.submit();
    });
  }

  // ---- journal ----
  var WORD_LIMIT = 150;
  function formatStamp(ms) {
    var d = new Date(ms);
    return d.toLocaleDateString('en-US', { weekday: 'short' }) + ', ' +
      d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' }) + ' ' + d.getFullYear() + ' ' +
      d.toLocaleTimeString('en-US', { hour: 'numeric', minute: '2-digit' });
  }
  function renderEntry(el) {
    var text = el.dataset.content;
    if (text === undefined) text = 'Decrypting…';
    var words = text.split(/\s+/);
    var truncated = words.length > WORD_LIMIT;
    var short = truncated ? words.slice(0, WORD_LIMIT).join(' ') + '…' : text;
    var box = document.createElement('div');
    box.className = 'entry-content';
    box.textContent = short;                 // textContent: decrypted text is never parsed as HTML
    el.appendChild(box);
    if (truncated) {
      var more = document.createElement('span');
      more.className = 'show-more';
      more.textContent = 'show more…';
      var open = false;
      more.addEventListener('click', function (ev) {
        ev.stopPropagation();
        open = !open;
        box.textContent = open ? text : short;
        more.textContent = open ? 'show less' : 'show more…';
      });
      el.appendChild(more);
    }
    el.dataset.rendered = '1';
  }

  async function initJournal() {
    document.querySelectorAll('.pill-date[data-ts]').forEach(function (el) {
      el.textContent = formatStamp(parseInt(el.getAttribute('data-ts'), 10));
    });
    document.addEventListener('click', function (e) {
      var pill = e.target.closest('.journal-pill');
      if (!pill || e.target.closest('form')) return;
      var el = $('entry-' + pill.getAttribute('data-toggle'));
      if (el.style.display === 'none') {
        if (!el.dataset.rendered) renderEntry(el);
        el.style.display = 'block';
      } else {
        el.style.display = 'none';
      }
    });

    var entries = Array.prototype.slice.call(document.querySelectorAll('.journal-entry'));
    if (!entries.length) return;
    var key = await S.loadKey(uid);
    if (!key) return go('/unlock');

    for (var i = 0; i < entries.length; i++) {
      var el = entries[i];
      try { el.dataset.content = await S.decryptText(key, el.dataset.ct); }
      catch (err) { el.dataset.content = '⚠ This entry could not be decrypted with your current key.'; }
      if (el.dataset.rendered) { el.textContent = ''; delete el.dataset.rendered; renderEntry(el); }
    }
  }

  var inits = { unlock: initUnlock, setup: initSetup, recover: initRecover, write: initWrite, me: initJournal };
  if (inits[page]) inits[page]().catch(function () { showError('Something went wrong. Please reload the page.'); });
})();
