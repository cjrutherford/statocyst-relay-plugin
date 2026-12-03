(function () {
  'use strict';
  var body = document.body;
  var mode = body.getAttribute('data-mode');
  var base = body.getAttribute('data-base');
  var $ = function (id) { return document.getElementById(id); };
  var audio = $('audio'), btn = $('play'), seek = $('seek'), cur = $('cur'), dur = $('dur'), msg = $('msg'), art = $('art');
  var started = false, dragging = false;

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
    if (!audio.src) { audio.src = base + '/stream'; }
    var p = audio.play();
    if (p && p.catch) { p.catch(function () { msg.textContent = 'Tap play to start.'; setLabel(); }); }
  }

  btn.addEventListener('click', function () {
    if (mode === 'tap' && !started) {
      btn.disabled = true;
      msg.textContent = 'Starting...';
      fetch(base + '/play', { method: 'POST', credentials: 'same-origin', headers: { 'X-Statocyst-Share': '1' } })
        .then(function (r) {
          if (!r.ok) { throw new Error('used'); }
          mode = 'player';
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
  audio.addEventListener('error', function () { msg.textContent = 'Could not play this track.'; });
  audio.addEventListener('loadedmetadata', function () { dur.textContent = fmt(audio.duration); });
  audio.addEventListener('timeupdate', function () {
    cur.textContent = fmt(audio.currentTime);
    if (!dragging && audio.duration) { seek.value = String(Math.round(audio.currentTime / audio.duration * 1000)); }
  });
  seek.addEventListener('input', function () { dragging = true; if (audio.duration) { cur.textContent = fmt(seek.value / 1000 * audio.duration); } });
  seek.addEventListener('change', function () {
    dragging = false;
    if (!started) { startAudio(); }
    if (audio.duration) { audio.currentTime = seek.value / 1000 * audio.duration; }
  });
  setLabel();
})();
