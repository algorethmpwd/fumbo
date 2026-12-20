
(function(){try{if(localStorage.getItem('fumbo-theme')==='light')document.body.classList.add('light');}catch(e){}
var p=document.body.getAttribute('data-page');
document.querySelectorAll('header nav a[data-nav]').forEach(function(a){if(a.getAttribute('data-nav')===p){a.classList.add('active');a.setAttribute('aria-current','page');}});
var b=document.getElementById('themebtn'); if(b&&document.body.classList.contains('light'))b.textContent='Dark wipe';
})();

document.querySelectorAll('button.copy').forEach(function(b){
  b.addEventListener('click',function(){
    navigator.clipboard.writeText(b.getAttribute('data-copy')).then(function(){
      b.textContent='Copied'; setTimeout(function(){b.textContent='Copy';},1500);
    });
  });
});


(function(){
  var reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  // Terminal typing runs with or without GSAP; reduced motion shows it full.
  var lines = ['$ fumbo serve --scope example.com','Proxy 127.0.0.1:8080  UI http://127.0.0.1:8090','Scope enforced before any socket opens.','$ fumbo update check','current 0.8.4  latest 0.8.4  update_available=false'];
  var term = document.getElementById('termbody');
  if (!term) {}
  else if (reduced) { term.textContent = lines.join('\n'); }
  else {
    var li = 0, ci = 0, out = '';
    (function type(){
      if (li >= lines.length) return;
      var line = lines[li];
      if (ci <= line.length) { term.textContent = out + line.slice(0, ci) + '_'; ci++; setTimeout(type, 18); }
      else { out += line + '\n'; li++; ci = 0; setTimeout(type, 260); }
    })();
  }
  if (reduced || typeof gsap === 'undefined') return; // CDN blocked: site stays fully usable
  gsap.registerPlugin(ScrollTrigger);
  gsap.utils.toArray('.shapes i').forEach(function(el){
    gsap.to(el, {y: parseFloat(el.getAttribute('data-speed')) * 320, ease: 'none',
      scrollTrigger: {trigger: document.body, start: 'top top', end: 'bottom bottom', scrub: 1.2}});
  });
  gsap.from('.combo', {scale: .4, rotation: -30, opacity: 0, duration: 1, ease: 'back.out(1.6)', delay: .35});
  gsap.from('.hero-in', {y: 26, opacity: 0, duration: .8, stagger: .12, ease: 'power3.out'});
  gsap.utils.toArray('h2, .card, table, img.shot').forEach(function(el){
    gsap.from(el, {y: 24, opacity: 0, duration: .7, ease: 'power2.out',
      scrollTrigger: {trigger: el, start: 'top 88%'}});
  });
  document.querySelectorAll('.count:not(.odometer)').forEach(function(el){
    var target = parseInt(el.getAttribute('data-n'), 10), obj = {n: 0};
    gsap.to(obj, {n: target, duration: 1.2, ease: 'power2.out',
      scrollTrigger: {trigger: el, start: 'top 90%'},
      onUpdate: function(){ el.textContent = Math.round(obj.n); }});
  });
  var track = document.getElementById('marquee');
  if (track) { track.innerHTML += track.innerHTML;
  gsap.to(track, {xPercent: -50, duration: 28, repeat: -1, ease: 'none'}); }
  document.querySelectorAll('img.shot').forEach(function(img){
    img.addEventListener('mousemove', function(e){
      var r = img.getBoundingClientRect();
      gsap.to(img, {rotateY: ((e.clientX - r.left) / r.width - .5) * 4,
        rotateX: -((e.clientY - r.top) / r.height - .5) * 4,
        transformPerspective: 900, duration: .4});
    });
    img.addEventListener('mouseleave', function(){ gsap.to(img, {rotateX: 0, rotateY: 0, duration: .5}); });
  });
  // 1 Dark mode wipe
  var themeBtn = document.getElementById('themebtn');
  if (themeBtn) themeBtn.addEventListener('click', function(){
    var light = !document.body.classList.contains('light');
    var wipe = document.getElementById('wipe');
    wipe.style.background = light ? '#f4f5f6' : '#14171a';
    gsap.fromTo(wipe, {clipPath: 'circle(0px at calc(100% - 70px) 26px)'},
      {clipPath: 'circle(150vmax at calc(100% - 70px) 26px)', duration: .8, ease: 'power2.inOut',
       onComplete: function(){ document.body.classList.toggle('light', light); try{localStorage.setItem('fumbo-theme',light?'light':'dark');}catch(e){}
         themeBtn.textContent = light ? 'Dark wipe' : 'Light wipe';
         gsap.set(wipe, {clipPath: 'circle(0px at calc(100% - 70px) 26px)'}); }});
  });
  // 2 Number odometer wheels
  document.querySelectorAll('.odometer').forEach(function(el){
    var target = parseInt(el.getAttribute('data-n'), 10);
    var wheel = document.createElement('span'); wheel.className = 'wheel';
    for (var i = 0; i <= target; i++) { var d = document.createElement('span'); d.textContent = i; wheel.appendChild(d); }
    el.textContent = ''; el.appendChild(wheel);
    gsap.fromTo(wheel, {yPercent: 0}, {yPercent: -100 * target / (target + 1), duration: 1.4, ease: 'power3.out',
      scrollTrigger: {trigger: el, start: 'top 92%'}});
  });
  // 3 Text decode
  document.querySelectorAll('.decode').forEach(function(el){
    var final = el.getAttribute('data-text'), chars = '!<>-_\/[]{}=+*^?#01', frame = 0;
    var iv = setInterval(function(){
      frame++;
      el.textContent = final.split('').map(function(c, i){
        return i < frame / 2 ? c : (c === ' ' ? ' ' : chars[Math.floor(Math.random() * chars.length)]);
      }).join('');
      if (frame / 2 >= final.length) { el.textContent = final; clearInterval(iv); }
    }, 34);
  });
  // 4 Drag lift
  document.querySelectorAll('.draglift').forEach(function(img){
    var sx = 0, sy = 0, dragging = false;
    img.addEventListener('pointerdown', function(e){ dragging = true; sx = e.clientX; sy = e.clientY; img.classList.add('lifted'); img.setPointerCapture(e.pointerId); });
    img.addEventListener('pointermove', function(e){ if (!dragging) return;
      gsap.to(img, {x: (e.clientX - sx) * .35, y: (e.clientY - sy) * .35 - 10, scale: 1.02, duration: .25}); });
    ['pointerup','pointercancel'].forEach(function(ev){ img.addEventListener(ev, function(){
      dragging = false; img.classList.remove('lifted');
      gsap.to(img, {x: 0, y: 0, scale: 1, duration: .6, ease: 'elastic.out(1,.55)'}); }); });
  });
  // 5 Avatar fan-out (tool chips)
  document.querySelectorAll('#fan span').forEach(function(chip, i, all){
    chip.style.setProperty('--r', ((i - (all.length - 1) / 2) * 5) + 'deg');
    chip.style.zIndex = i;
  });
  gsap.from('#fan span', {y: 34, opacity: 0, rotation: -14, stagger: .06, duration: .7, ease: 'back.out(1.7)',
    scrollTrigger: {trigger: '#fan', start: 'top 90%'}});
  document.querySelectorAll('.magnetic').forEach(function(btn){
    btn.addEventListener('mousemove', function(e){
      var r = btn.getBoundingClientRect();
      gsap.to(btn, {x: (e.clientX - r.left - r.width / 2) * .18,
        y: (e.clientY - r.top - r.height / 2) * .28, duration: .3});
    });
    btn.addEventListener('mouseleave', function(){ gsap.to(btn, {x: 0, y: 0, duration: .45, ease: 'elastic.out(1,.5)'}); });
  });
})();

(function(){
  // Highlight the download button for the visitor's OS.
  var ua = (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || navigator.userAgent || '';
  var os = /win/i.test(ua) ? 'windows' : /mac/i.test(ua) ? 'macos' : /linux|x11/i.test(ua) ? 'linux' : '';
  if (!os) return;
  document.querySelectorAll('.dl-btn[data-os="' + os + '"]').forEach(function(btn){
    btn.classList.add('recommended');
    var badge = document.createElement('span');
    badge.className = 'dl-badge'; badge.textContent = 'For your OS';
    btn.appendChild(badge);
  });
})();
