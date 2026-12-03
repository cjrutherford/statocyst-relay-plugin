(function () {
  'use strict';
  var body = document.body;
  var mode = body.getAttribute('data-mode');
  var base = body.getAttribute('data-base');
  var $ = function (id) { return document.getElementById(id); };
  var audio = $('audio'), btn = $('play'), seek = $('seek'), cur = $('cur'), dur = $('dur'), msg = $('msg'), art = $('art');
  var started = false, dragging = false, live = false, polling = false;

  art.addEventListener('error', function () { art.className = 'none'; });

  function fmt(t) {
    if (!isFinite(t) || t < 0) { t = 0; }
    var m = Math.floor(t / 60), s = Math.floor(t % 60);
    return m + ':' + (s < 10 ? '0' : '') + s;
  }
  function setLabel() { btn.textContent = audio.paused ? (started ? 'Play' : (mode === 'tap' ? 'Tap to play' : 'Play')) : 'Pause'; btn.setAttribute('aria-label', audio.paused ? 'Play' : 'Pause'); }
  function startAudio() {
    started = true;
    body.classList.add('played');
    if (!audio.src) { audio.src = base + '/stream'; live = true; pollSeekable(); }
    var p = audio.play();
    if (p && p.catch) { p.catch(function () { msg.textContent = 'Tap play to start.'; setLabel(); }); }
  }

  // While the server is still transcoding, /stream is a live 200 without ranges: it plays at once but cannot seek past what has
  // arrived. Poll until the complete cache file exists, then reload the stream (now with Range support) at the same position.
  function pollSeekable() {
    if (polling) { return; }
    polling = true;
    var tries = 0;
    (function tick() {
      if (!live || ++tries > 900) { polling = false; return; }
      fetch(base + '/status', { credentials: 'same-origin', cache: 'no-store' })
        .then(function (r) { return r.ok ? r.json() : { seekable: false }; })
        .then(function (j) {
          if (j.seekable) { polling = false; swapToCached(); } else { setTimeout(tick, 2000); }
        })
        .catch(function () { setTimeout(tick, 4000); });
    })();
  }
  function swapToCached() {
    live = false;
    if (audio.ended) { return; }
    var t = audio.currentTime || 0, wasPlaying = !audio.paused || !!audio.error;
    audio.addEventListener('loadedmetadata', function once() {
      audio.removeEventListener('loadedmetadata', once);
      if (t > 0) { audio.currentTime = t; }
      if (wasPlaying) { var p = audio.play(); if (p && p.catch) { p.catch(function () { setLabel(); }); } }
    });
    msg.textContent = '';
    audio.src = base + '/stream';
  }
  function setOpen(r) {
    var u = r.headers.get('X-Statocyst-Open');
    if (u && u.indexOf('statocyst://') === 0) { var a = $('open'); a.href = u; a.hidden = false; }
  }

  btn.addEventListener('click', function () {
    if (mode === 'tap' && !started) {
      btn.disabled = true;
      msg.textContent = 'Starting...';
      fetch(base + '/play', { method: 'POST', credentials: 'same-origin', headers: { 'X-Statocyst-Share': '1' } })
        .then(function (r) {
          if (!r.ok) { throw new Error('used'); }
          mode = 'player';
          setOpen(r);
          msg.textContent = '';
          btn.disabled = false;
          startAudio();
        })
        .catch(function () {
          btn.disabled = true;
          msg.textContent = 'This link has been used or has expired.';
        });
      return;
    }
    if (!started) { startAudio(); return; }
    if (audio.paused) { audio.play(); } else { audio.pause(); }
  });

  audio.addEventListener('play', setLabel);
  audio.addEventListener('pause', setLabel);
  audio.addEventListener('ended', function () { audio.currentTime = 0; setLabel(); });
  audio.addEventListener('error', function () { msg.textContent = live ? 'Preparing the track...' : 'Could not play this track.'; });
  audio.addEventListener('loadedmetadata', function () { dur.textContent = isFinite(audio.duration) ? fmt(audio.duration) : ''; });
  audio.addEventListener('timeupdate', function () {
    cur.textContent = fmt(audio.currentTime);
    if (!dragging && isFinite(audio.duration) && audio.duration) { seek.value = String(Math.round(audio.currentTime / audio.duration * 1000)); }
  });
  seek.addEventListener('input', function () { dragging = true; if (isFinite(audio.duration) && audio.duration) { cur.textContent = fmt(seek.value / 1000 * audio.duration); } });
  seek.addEventListener('change', function () {
    dragging = false;
    if (!started) { startAudio(); }
    if (isFinite(audio.duration) && audio.duration) { audio.currentTime = seek.value / 1000 * audio.duration; }
  });
  setLabel();
})();
