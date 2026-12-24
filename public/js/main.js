/* eslint-env browser */
/*
 * Donato front-end: motion, scroll scenes and small interactive widgets.
 * Plain JS, no dependencies. Every feature checks for its markup first,
 * so this one file is safe to load on every page.
 */
(() => {
  const doc = document;
  const root = doc.documentElement;
  const reduceQuery = window.matchMedia('(prefers-reduced-motion: reduce)');
  const fineQuery = window.matchMedia('(pointer: fine)');
  const isReduced = () => reduceQuery.matches;

  const $ = (sel, ctx = doc) => ctx.querySelector(sel);
  const $$ = (sel, ctx = doc) => Array.from(ctx.querySelectorAll(sel));
  const clamp = (v, min, max) => Math.min(max, Math.max(min, v));
  const lerp = (a, b, t) => a + (b - a) * t;
  const wait = (ms) => new Promise((resolve) => { setTimeout(resolve, ms); });
  const debounce = (fn, ms) => {
    let t = 0;
    return (...args) => {
      clearTimeout(t);
      t = setTimeout(() => fn(...args), ms);
    };
  };
  const supportsLinear = window.CSS && CSS.supports && CSS.supports('animation-timing-function', 'linear(0, 1)');
  const SPRING = supportsLinear
    ? 'linear(0, .009, .035 2.1%, .141, .281 6.7%, .723 12.9%, .938 16.7%, 1.017, 1.077, 1.121, 1.149 24.3%, 1.159, 1.163, 1.161, 1.154 29.9%, 1.129 32.8%, 1.051 39.6%, 1.017 43.1%, .991, .977 51%, .974 53.8%, .975 57.1%, .997 69.8%, 1.003 76.9%, 1.004 83.8%, 1)'
    : 'cubic-bezier(.34, 1.56, .64, 1)';
  const fontsReady = doc.fonts && doc.fonts.ready
    ? Promise.race([doc.fonts.ready, wait(1000)])
    : Promise.resolve();

  // call fn whenever any of the elements changes size (and once right away)
  const onResize = (els, fn, ms = 80) => {
    const run = debounce(fn, ms);
    if ('ResizeObserver' in window) {
      const ro = new ResizeObserver(run);
      els.filter(Boolean).forEach((el) => ro.observe(el));
    }
    window.addEventListener('resize', run);
    fn();
  };

  root.classList.add('motion-ready');

  // ---------------------------------------------------------------------------
  // One shared animation loop. Callbacks get (seconds, deltaSeconds) and
  // return false to unsubscribe.
  // ---------------------------------------------------------------------------
  const ticks = new Set();
  let rafId = 0;
  let lastFrame = 0;
  const frame = (now) => {
    const dt = Math.min(0.064, (now - lastFrame) / 1000);
    lastFrame = now;
    ticks.forEach((fn) => {
      if (fn(now / 1000, dt) === false) ticks.delete(fn);
    });
    rafId = ticks.size ? requestAnimationFrame(frame) : 0;
  };
  const addTick = (fn) => {
    ticks.add(fn);
    if (!rafId) {
      lastFrame = performance.now();
      rafId = requestAnimationFrame(frame);
    }
  };

  // pointer shared by the mascots and the hero disc
  const pointer = {
    x: window.innerWidth / 2, y: window.innerHeight * 0.3, override: null
  };
  window.addEventListener('pointermove', (e) => {
    pointer.x = e.clientX;
    pointer.y = e.clientY;
  }, { passive: true });

  // ---------------------------------------------------------------------------
  // Toasts (flash messages)
  // ---------------------------------------------------------------------------
  function initToasts() {
    $$('[data-toast]').forEach((toast) => {
      let remaining = (parseFloat(toast.dataset.life) || 6) * 1000 + 900;
      let started = 0;
      let timer = 0;
      const dismiss = () => {
        if (toast.classList.contains('is-leaving')) return;
        clearTimeout(timer);
        toast.classList.add('is-leaving');
        const remove = () => {
          const stack = toast.parentElement;
          toast.remove();
          if (stack && !stack.children.length) stack.remove();
        };
        toast.addEventListener('animationend', remove, { once: true });
        setTimeout(remove, 700);
      };
      const start = () => {
        started = Date.now();
        timer = setTimeout(dismiss, remaining);
      };
      const pause = () => {
        clearTimeout(timer);
        remaining = Math.max(1200, remaining - (Date.now() - started));
      };
      toast.addEventListener('mouseenter', pause);
      toast.addEventListener('mouseleave', start);
      toast.addEventListener('focusin', pause);
      const close = $('[data-toast-close]', toast);
      if (close) close.addEventListener('click', dismiss);
      start();
    });
  }

  // ---------------------------------------------------------------------------
  // Header: hide on scroll down, nav indicator, account menu, mobile menu
  // ---------------------------------------------------------------------------
  function initHeader() {
    const header = $('[data-header]');
    if (!header) return;

    let lastY = window.scrollY;
    let queued = false;
    const onScroll = () => {
      if (queued) return;
      queued = true;
      requestAnimationFrame(() => {
        const y = window.scrollY;
        header.classList.toggle('is-scrolled', y > 24);
        if (y > lastY + 6 && y > 260) header.classList.add('is-hidden');
        else if (y < lastY - 6 || y < 140) header.classList.remove('is-hidden');
        lastY = y;
        queued = false;
      });
    };
    window.addEventListener('scroll', onScroll, { passive: true });
    onScroll();
    header.addEventListener('focusin', () => header.classList.remove('is-hidden'));

    // sliding pill behind the hovered nav link
    const list = $('[data-nav]', header);
    if (list) {
      const indicator = $('.site-nav__indicator', list);
      const links = $$('.site-nav__link', list);
      const active = links.find((a) => a.classList.contains('is-active')) || null;
      const moveTo = (link) => {
        links.forEach((a) => a.classList.toggle('is-lit', a === link));
        if (!link) {
          indicator.classList.remove('is-visible');
          return;
        }
        const lr = link.getBoundingClientRect();
        const pr = list.getBoundingClientRect();
        indicator.style.setProperty('--x', `${lr.left - pr.left}px`);
        indicator.style.setProperty('--w', `${lr.width}px`);
        indicator.classList.add('is-visible');
      };
      list.classList.add('has-indicator');
      let placed = false;
      onResize([list].concat(links), () => {
        // first placement should not slide in from the left edge
        if (!placed) indicator.style.transition = 'none';
        moveTo(active);
        if (!placed && list.offsetWidth) {
          indicator.getBoundingClientRect();
          indicator.style.transition = '';
          placed = true;
        }
      }, 40);
      links.forEach((a) => {
        a.addEventListener('mouseenter', () => moveTo(a));
        a.addEventListener('focus', () => moveTo(a));
      });
      list.addEventListener('mouseleave', () => moveTo(active));
      list.addEventListener('focusout', (e) => { if (!list.contains(e.relatedTarget)) moveTo(active); });
    }

    // account dropdown
    $$('[data-menu]').forEach((menu) => {
      const btn = $('[data-menu-button]', menu);
      const panel = $('[data-menu-panel]', menu);
      const isOpen = () => btn.getAttribute('aria-expanded') === 'true';
      const setOpen = (open) => {
        btn.setAttribute('aria-expanded', String(open));
        panel.classList.toggle('is-open', open);
      };
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        setOpen(!isOpen());
        if (isOpen() && e.detail === 0) {
          const first = $('a', panel);
          if (first) setTimeout(() => first.focus(), 50);
        }
      });
      doc.addEventListener('click', (e) => { if (!menu.contains(e.target)) setOpen(false); });
      menu.addEventListener('keydown', (e) => {
        if (e.key === 'Escape' && isOpen()) {
          setOpen(false);
          btn.focus();
        }
      });
      menu.addEventListener('focusout', (e) => { if (!menu.contains(e.relatedTarget)) setOpen(false); });
    });

    // full-screen mobile menu that grows out of the toggle button
    const toggle = $('[data-menu-toggle]');
    const mobile = $('[data-mobile-menu]');
    if (toggle && mobile) {
      const setOpen = (open) => {
        const r = toggle.getBoundingClientRect();
        mobile.style.setProperty('--ox', `${r.left + r.width / 2}px`);
        mobile.style.setProperty('--oy', `${r.top + r.height / 2}px`);
        toggle.setAttribute('aria-expanded', String(open));
        toggle.setAttribute('aria-label', open ? 'Close menu' : 'Open menu');
        mobile.classList.toggle('is-open', open);
        mobile.setAttribute('aria-hidden', String(!open));
        if (open) mobile.removeAttribute('inert');
        else mobile.setAttribute('inert', '');
        header.classList.toggle('is-menu-open', open);
        doc.body.style.overflow = open ? 'hidden' : '';
      };
      toggle.addEventListener('click', () => setOpen(toggle.getAttribute('aria-expanded') !== 'true'));
      mobile.addEventListener('click', (e) => { if (e.target.closest('a')) setOpen(false); });
      doc.addEventListener('keydown', (e) => {
        if (e.key === 'Escape' && mobile.classList.contains('is-open')) {
          setOpen(false);
          toggle.focus();
        }
      });
      window.matchMedia('(min-width: 901px)').addEventListener('change', (e) => { if (e.matches) setOpen(false); });
    }
  }

  // ---------------------------------------------------------------------------
  // Reveal on scroll + word-split headlines
  // ---------------------------------------------------------------------------
  function splitWords(el) {
    if (el.dataset.splitDone) return;
    const words = el.textContent.trim().split(/\s+/);
    el.textContent = '';
    words.forEach((word, i) => {
      const outer = doc.createElement('span');
      const inner = doc.createElement('span');
      outer.className = 'split-word';
      inner.className = 'split-inner';
      inner.style.setProperty('--w', i);
      inner.textContent = word;
      outer.appendChild(inner);
      el.appendChild(outer);
      if (i < words.length - 1) el.appendChild(doc.createTextNode(' '));
    });
    el.dataset.splitDone = '1';
  }

  function initReveal() {
    $$('[data-split]').forEach(splitWords);
    const els = $$('[data-reveal], [data-split], .ring, [data-count]');
    if (!('IntersectionObserver' in window) || isReduced()) {
      els.forEach((el) => el.classList.add('is-in', 'is-done'));
      return;
    }
    const io = new IntersectionObserver((entries) => {
      entries.forEach((entry) => {
        if (!entry.isIntersecting) return;
        const el = entry.target;
        io.unobserve(el);
        el.classList.add('is-in');
        const delay = (parseFloat(getComputedStyle(el).transitionDelay) || 0) * 1000;
        setTimeout(() => el.classList.add('is-done'), 1300 + delay);
        if (el.dataset.count !== undefined) el.dispatchEvent(new CustomEvent('dn:count'));
      });
    }, { rootMargin: '0px 0px -8% 0px', threshold: 0.12 });
    els.forEach((el) => io.observe(el));
  }

  // numbers that count up when they appear
  function initCounters() {
    $$('[data-count]').forEach((el) => {
      const target = parseFloat(el.dataset.count) || 0;
      const run = () => {
        if (isReduced() || target === 0) {
          el.textContent = String(target);
          return;
        }
        const start = performance.now();
        const dur = 1200;
        addTick(() => {
          const t = clamp((performance.now() - start) / dur, 0, 1);
          const eased = 1 - (1 - t) ** 4;
          el.textContent = String(Math.round(target * eased));
          return t < 1;
        });
      };
      el.textContent = '0';
      el.addEventListener('dn:count', run, { once: true });
      if (el.classList.contains('is-in')) run();
    });
  }

  // ---------------------------------------------------------------------------
  // Scroll scenes: each [data-scene] gets a smoothed --p from 0 to 1
  // ---------------------------------------------------------------------------
  const scenes = [];
  const registerScene = (el, opts = {}) => {
    const scene = {
      el, p: 0, target: 0, last: -1, active: false, ease: 0.14, ...opts
    };
    scenes.push(scene);
    return scene;
  };

  const defaultProgress = (el) => {
    const r = el.getBoundingClientRect();
    const vh = window.innerHeight;
    const total = r.height - vh;
    if (total > 1) return clamp(-r.top / total, 0, 1);
    return clamp((vh - r.top) / (vh + r.height), 0, 1);
  };

  function initScenes() {
    if (!scenes.length) return;
    let running = false;
    const step = (t, dt) => {
      let busy = false;
      scenes.forEach((s) => {
        if (s.active) s.target = (s.progress || defaultProgress)(s.el);
        const k = isReduced() ? 1 : 1 - (1 - s.ease) ** (dt * 60);
        const next = lerp(s.p, s.target, k);
        s.p = Math.abs(next - s.target) < 0.0004 ? s.target : next;
        if (s.p !== s.target || s.active) busy = true;
        if (s.p !== s.last) {
          s.el.style.setProperty('--p', s.p.toFixed(4));
          if (s.update) s.update(s.p);
          s.last = s.p;
        }
      });
      if (!busy) running = false;
      return busy;
    };
    const kick = () => {
      if (running) return;
      running = true;
      addTick(step);
    };
    const io = new IntersectionObserver((entries) => {
      entries.forEach((entry) => {
        const s = scenes.find((x) => x.el === entry.target);
        if (!s) return;
        s.active = entry.isIntersecting;
        if (!s.active) s.target = (s.progress || defaultProgress)(s.el);
        kick();
      });
    }, { rootMargin: '25% 0px 25% 0px' });
    scenes.forEach((s) => io.observe(s.el));
    window.addEventListener('scroll', kick, { passive: true });
    window.addEventListener('resize', kick);
  }

  // types rail: pinned horizontal scroll on wide screens
  function initRail() {
    const section = $('[data-scene="rail"]');
    if (!section) return;
    const track = $('[data-rail-track]', section);
    const count = $('[data-rail-count]', section);
    const panels = $$('[data-panel]', section).map((el) => ({ el, left: 0, width: 0 }));
    const narrow = window.matchMedia('(max-width: 900px)');
    let dist = 0;
    let enabled = false;

    const measure = () => {
      enabled = !narrow.matches && !isReduced();
      if (!enabled) {
        section.style.height = '';
        section.style.removeProperty('--dist');
        panels.forEach((p) => p.el.style.removeProperty('--lp'));
        return;
      }
      dist = Math.max(0, track.scrollWidth - window.innerWidth);
      section.style.setProperty('--dist', `${dist}px`);
      section.style.height = `${dist + window.innerHeight}px`;
      panels.forEach((p) => {
        p.left = p.el.offsetLeft;
        p.width = p.el.offsetWidth;
      });
    };
    onResize([track], measure, 120);
    narrow.addEventListener('change', measure);

    registerScene(section, {
      ease: 0.12,
      update: (p) => {
        if (!enabled) return;
        const x = p * dist;
        const vw = window.innerWidth;
        let current = 0;
        panels.forEach((panel, i) => {
          const offset = panel.left + panel.width / 2 - x - vw / 2;
          panel.el.style.setProperty('--lp', clamp(offset / vw, -1.2, 1.2).toFixed(3));
          if (panel.left - x < vw * 0.55) current = i + 1;
        });
        if (count) count.textContent = `${String(current).padStart(2, '0')} / 08`;
      }
    });
  }

  function initSimpleScenes() {
    $$('[data-scene="macro"], [data-scene="manifesto"]').forEach((el) => registerScene(el, { ease: 0.12 }));
    const footer = $('[data-scene="footer"]');
    if (footer) {
      registerScene(footer, {
        ease: 0.1,
        progress: (el) => {
          const r = el.getBoundingClientRect();
          return clamp((window.innerHeight - r.top) / r.height, 0, 1);
        }
      });
      const word = $('.site-footer__word', footer);
      if (word) {
        const scene = scenes[scenes.length - 1];
        const prev = scene.update;
        scene.update = (p) => {
          word.style.setProperty('--p', p.toFixed(3));
          if (prev) prev(p);
        };
      }
    }
  }

  // ---------------------------------------------------------------------------
  // Marquee tapes speed up with scroll velocity
  // ---------------------------------------------------------------------------
  function initMarquees() {
    const tapes = $$('[data-marquee]');
    if (!tapes.length || isReduced() || !('IntersectionObserver' in window)) return;
    let visible = false;
    let running = false;
    let lastY = window.scrollY;
    let boost = 0;
    const anims = () => tapes
      .map((tape) => $('.tape__track', tape))
      .map((track) => (track.getAnimations ? track.getAnimations()[0] : null))
      .filter(Boolean);
    let list = [];
    const step = (t, dt) => {
      const y = window.scrollY;
      const velocity = Math.abs(y - lastY) / Math.max(dt, 0.001);
      lastY = y;
      boost = lerp(boost, clamp(velocity / 700, 0, 5), 0.1);
      if (!list.length) list = anims();
      list.forEach((a) => { a.playbackRate = 1 + boost; });
      if (!visible && boost < 0.01) {
        running = false;
        return false;
      }
      return true;
    };
    const io = new IntersectionObserver((entries) => {
      visible = entries.some((e) => e.isIntersecting);
      if (visible && !running) {
        running = true;
        lastY = window.scrollY;
        addTick(step);
      }
    });
    tapes.forEach((tape) => io.observe(tape));
  }

  // ---------------------------------------------------------------------------
  // Bindu: eyes follow the pointer, pokes make him jump and throw hearts
  // ---------------------------------------------------------------------------
  function hop(svg, height = 54) {
    const jump = $('.bindu-jump', svg);
    if (!jump || !jump.animate || isReduced()) return;
    jump.animate([
      { transform: 'translateY(0) scale(1, 1)' },
      { transform: 'translateY(0) scale(1.14, .84)', offset: 0.16 },
      { transform: `translateY(-${height}px) scale(.9, 1.12)`, offset: 0.46 },
      { transform: 'translateY(0) scale(1.16, .84)', offset: 0.76 },
      { transform: 'translateY(0) scale(.97, 1.04)', offset: 0.88 },
      { transform: 'translateY(0) scale(1, 1)' }
    ], { duration: 780, easing: 'cubic-bezier(.3, .7, .4, 1)' });
  }

  function spawnHearts(host, e) {
    const rect = host.getBoundingClientRect();
    const fromPointer = e && e.clientX;
    const x0 = fromPointer ? e.clientX - rect.left : rect.width / 2;
    const y0 = fromPointer ? e.clientY - rect.top : rect.height * 0.35;
    for (let i = 0; i < 5; i++) {
      const heart = doc.createElement('span');
      heart.className = 'heart-pop';
      heart.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><use href="#i-heart"></use></svg>';
      heart.style.left = `${x0 + (Math.random() - 0.5) * 50}px`;
      heart.style.top = `${y0}px`;
      heart.style.setProperty('--x', `${(Math.random() - 0.5) * 160}px`);
      heart.style.setProperty('--r', `${(Math.random() - 0.5) * 60}deg`);
      heart.style.animationDelay = `${i * 70}ms`;
      host.appendChild(heart);
      setTimeout(() => heart.remove(), 1600);
    }
  }

  function initMascots() {
    const items = $$('[data-bindu]').map((svg) => ({
      svg, pupils: $$('[data-pupil]', svg), visible: false, x: 0, y: 0
    }));
    if (!items.length) return;

    if (!isReduced() && 'IntersectionObserver' in window) {
      let running = false;
      const step = () => {
        let any = false;
        items.forEach((it) => {
          if (!it.visible || it.svg.classList.contains('bindu--lost')) return;
          any = true;
          const r = it.svg.getBoundingClientRect();
          const target = pointer.override || pointer;
          const dx = target.x - (r.left + r.width * 0.5);
          const dy = target.y - (r.top + r.height * 0.54);
          const dist = Math.hypot(dx, dy) || 1;
          const reach = Math.min(1, dist / 240);
          it.x = lerp(it.x, (dx / dist) * 6.5 * reach, 0.18);
          it.y = lerp(it.y, (dy / dist) * 5.5 * reach, 0.18);
          const tf = `translate(${it.x.toFixed(2)} ${it.y.toFixed(2)})`;
          it.pupils.forEach((p) => p.setAttribute('transform', tf));
        });
        if (!any) running = false;
        return any;
      };
      const io = new IntersectionObserver((entries) => {
        entries.forEach((entry) => {
          const it = items.find((x) => x.svg === entry.target);
          if (it) it.visible = entry.isIntersecting;
        });
        if (!running && items.some((it) => it.visible)) {
          running = true;
          addTick(step);
        }
      });
      items.forEach((it) => io.observe(it.svg));
    }

    // occasional extra blink so they never feel mechanical
    setInterval(() => {
      const it = items[Math.floor(Math.random() * items.length)];
      if (!it || !it.visible) return;
      it.svg.classList.add('is-blinking');
      setTimeout(() => it.svg.classList.remove('is-blinking'), 260);
    }, 2600);

    const lines = ['Poke me', 'Again!', 'Hehe', 'That tickles', 'Okay okay', 'Now go donate'];
    $$('[data-mascot]').forEach((btn) => {
      const svg = $('[data-bindu]', btn);
      const hint = btn.parentElement ? $('.hero__hint', btn.parentElement) : null;
      let pokes = 0;
      btn.addEventListener('click', (e) => {
        pokes += 1;
        hop(svg);
        svg.classList.add('is-surprised');
        setTimeout(() => svg.classList.remove('is-surprised'), 520);
        spawnHearts(btn, e);
        if (hint) {
          hint.textContent = lines[Math.min(pokes, lines.length - 1)];
          if (hint.animate && !isReduced()) {
            hint.animate([{ transform: 'rotate(8deg) scale(.6)' }, { transform: 'rotate(8deg) scale(1)' }], { duration: 600, easing: SPRING });
          }
        }
      });
    });
  }

  // ---------------------------------------------------------------------------
  // Home hero: first-visit intro, entrance, and the beating disc
  // ---------------------------------------------------------------------------
  function initHero() {
    const hero = $('[data-hero]');
    if (!hero) return;
    const intro = $('[data-intro]');
    const enter = () => hero.classList.add('is-entered');
    const finishIntro = () => {
      root.classList.remove('intro-on');
      if (intro) intro.remove();
      enter();
    };

    if (!root.classList.contains('intro-on') || !intro || !intro.animate) {
      root.classList.remove('intro-on');
      if (intro) intro.remove();
      fontsReady.then(() => requestAnimationFrame(enter));
      return;
    }

    try { window.sessionStorage.setItem('dn-intro', '1'); } catch (e) { /* storage blocked */ }
    const safety = setTimeout(finishIntro, 4200);
    const drop = $('.intro__drop', intro);
    const splash = $('.intro__splash', intro);
    fontsReady
      .then(() => drop.animate([
        { transform: 'translate3d(0, -70vh, 0) scale(.86, 1.16)' },
        { transform: 'translate3d(0, 0, 0) scale(.9, 1.12)' }
      ], { duration: 560, easing: 'cubic-bezier(.55, 0, .9, .4)', fill: 'forwards' }).finished)
      .then(() => {
        drop.animate([
          { transform: 'scale(.9, 1.12)' },
          { transform: 'scale(1.7, .45)', offset: 0.35 },
          { transform: 'scale(0, 0)' }
        ], { duration: 420, easing: 'ease-out', fill: 'forwards' });
        return splash.animate([
          { clipPath: 'circle(0% at 50% 50%)' },
          { clipPath: 'circle(75% at 50% 50%)' }
        ], { duration: 720, easing: 'cubic-bezier(.7, 0, .2, 1)', fill: 'forwards' }).finished;
      })
      .then(() => {
        enter();
        return intro.animate([{ opacity: 1 }, { opacity: 0 }], { duration: 520, easing: 'ease-out', fill: 'forwards' }).finished;
      })
      .then(() => {
        clearTimeout(safety);
        finishIntro();
      })
      .catch(() => {
        clearTimeout(safety);
        finishIntro();
      });
  }

  function initDisc() {
    const canvas = $('[data-disc]');
    if (!canvas || !canvas.getContext) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    root.classList.add('has-canvas');

    const hero = canvas.closest('[data-hero]');
    const stage = canvas.parentElement;
    const mascot = $('[data-mascot]', stage);
    const bpmEl = $('[data-bpm]', hero);
    const SLICES = 46;
    const PERIOD = 60 / 72;
    const state = {
      w: 0, h: 0, dpr: 1, cx: 0, cy: 0, r: 0, grow: 0, energy: 0, py: -9999, visible: true
    };

    const heartbeat = (t) => {
      const ph = (t % PERIOD) / PERIOD;
      const bump = (c, width) => Math.max(0, 1 - Math.abs(ph - c) / width);
      return Math.max(bump(0.06, 0.07), 0.6 * bump(0.25, 0.07));
    };
    const backOut = (x) => 1 + 2.70158 * (x - 1) ** 3 + 1.70158 * (x - 1) ** 2;

    const draw = (t) => {
      const {
        w, h, dpr, cx, cy
      } = state;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, w, h);
      const still = isReduced();
      const beat = still ? 0 : heartbeat(t);
      const r = state.r * (still ? 1 : backOut(clamp(state.grow, 0, 1))) * (1 + beat * 0.02);
      if (r <= 1) return;
      const sliceH = (2 * r) / SLICES;
      ctx.fillStyle = '#DB3024';
      for (let i = 0; i < SLICES; i++) {
        const y0 = cy - r + i * sliceH;
        const yc = y0 + sliceH / 2;
        const half = Math.sqrt(Math.max(0, r * r - (yc - cy) ** 2));
        if (half > 0.5) {
          const f = i / SLICES;
          const thick = f > 0.58 ? sliceH * (1 - 0.8 * ((f - 0.58) / 0.42)) : sliceH + 0.6;
          let dx = 0;
          if (!still) {
            const idle = Math.sin(t * 1.8 + i * 0.55) * (0.8 + f * 4.5);
            const near = Math.exp(-((yc - state.py) ** 2) / (2 * 42 * 42));
            dx = idle + Math.sin(t * 10 + i * 0.9) * state.energy * 30 * near;
          }
          ctx.fillRect(cx - half + dx, y0, half * 2, Math.max(1, thick));
        }
      }
    };

    const resize = () => {
      const w = stage.clientWidth;
      const h = stage.clientHeight;
      state.dpr = Math.min(window.devicePixelRatio || 1, 2);
      state.w = w;
      state.h = h;
      canvas.width = Math.round(w * state.dpr);
      canvas.height = Math.round(h * state.dpr);
      canvas.style.width = `${w}px`;
      canvas.style.height = `${h}px`;
      const mw = mascot ? mascot.offsetWidth : w * 0.3;
      const mh = mascot ? mascot.offsetHeight : h * 0.5;
      state.cx = mascot ? mascot.offsetLeft : w / 2;
      state.cy = mascot ? mascot.offsetTop + mh * 0.55 : h * 0.6;
      state.r = Math.min(mw * 0.55, h * 0.44, w * 0.47);
      draw(performance.now() / 1000);
    };
    onResize([stage, mascot], resize, 60);

    let lastMove = { x: 0, y: 0, t: 0 };
    hero.addEventListener('pointermove', (e) => {
      const r = stage.getBoundingClientRect();
      const now = performance.now();
      const travelled = Math.hypot(e.clientX - lastMove.x, e.clientY - lastMove.y);
      const speed = travelled / Math.max(1, now - lastMove.t);
      lastMove = { x: e.clientX, y: e.clientY, t: now };
      state.py = e.clientY - r.top;
      state.energy = clamp(state.energy + speed * 0.06, 0, 1);
    }, { passive: true });

    if (isReduced()) {
      state.grow = 1;
      draw(0);
      return;
    }

    let bpm = 72;
    let nextBpm = 0;
    let running = false;
    const step = (t, dt) => {
      if (!state.visible) {
        running = false;
        return false;
      }
      if (hero.classList.contains('is-entered')) state.grow = Math.min(1, state.grow + dt / 1.1);
      state.energy *= 0.95 ** (dt * 60);
      draw(t);
      if (bpmEl && t > nextBpm) {
        nextBpm = t + 2.5 + Math.random() * 2;
        bpm = clamp(bpm + Math.round((Math.random() - 0.5) * 4), 68, 78);
        bpmEl.textContent = String(bpm);
      }
      return true;
    };
    const start = () => {
      if (running) return;
      running = true;
      addTick(step);
    };
    if ('IntersectionObserver' in window) {
      new IntersectionObserver((entries) => {
        state.visible = entries[0].isIntersecting;
        if (state.visible) start();
      }).observe(hero);
    }
    start();
  }

  // ---------------------------------------------------------------------------
  // Blood type compatibility checker
  // ---------------------------------------------------------------------------
  function initMatch() {
    const box = $('[data-match]');
    const dataEl = $('#bloodTypesData');
    if (!box || !dataEl) return;
    let types = [];
    try { types = JSON.parse(dataEl.textContent); } catch (e) { return; }
    const byId = {};
    types.forEach((t) => { byId[t.id] = t; });

    const picker = $('.match__picker', box);
    const picks = $$('.match__pick', box);
    const give = $$('[data-match-give] .match__chip', box);
    const take = $$('[data-match-take] .match__chip', box);
    const badge = $('[data-match-badge]', box);
    const title = $('[data-match-title]', box);
    const sub = $('[data-match-sub]', box);
    const giveCount = $('[data-match-give-count]', box);
    const takeCount = $('[data-match-take-count]', box);

    const select = (id) => {
      const t = byId[id];
      if (!t) return;
      picks.forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.id === id)));
      badge.dataset.type = t.slug;
      badge.textContent = t.label;
      if (badge.animate && !isReduced()) {
        badge.animate([
          { transform: 'scale(.55) rotate(-14deg)' },
          { transform: 'scale(1) rotate(0deg)' }
        ], { duration: 700, easing: SPRING });
      }
      title.textContent = `${t.label} · ${t.kicker}`;
      sub.textContent = `Gives to ${t.givesTo.length} of 8 types. Takes from ${t.receivesFrom.length}.`;
      give.forEach((chip) => chip.classList.toggle('is-on', t.givesTo.includes(chip.dataset.id)));
      take.forEach((chip) => chip.classList.toggle('is-on', t.receivesFrom.includes(chip.dataset.id)));
      giveCount.textContent = `${t.givesTo.length} / 8`;
      takeCount.textContent = `${t.receivesFrom.length} / 8`;
    };

    picks.forEach((b) => b.addEventListener('click', () => select(b.dataset.id)));
    picker.addEventListener('keydown', (e) => {
      const i = picks.indexOf(doc.activeElement);
      if (i === -1) return;
      const keys = {
        ArrowRight: 1, ArrowDown: 4, ArrowLeft: -1, ArrowUp: -4
      };
      if (!(e.key in keys)) return;
      e.preventDefault();
      const next = picks[(i + keys[e.key] + picks.length) % picks.length];
      next.focus();
      select(next.dataset.id);
    });
  }

  // ---------------------------------------------------------------------------
  // "Can I give today?" check with a countdown to the next eligible date
  // ---------------------------------------------------------------------------
  function initEligibility() {
    const form = $('[data-elig-form]');
    if (!form) return;
    const result = $('[data-elig-result]');
    const titleEl = $('[data-elig-title]');
    const textEl = $('[data-elig-text]');
    const countdown = $('[data-countdown]');
    const cd = { d: $('[data-cd-d]'), h: $('[data-cd-h]'), m: $('[data-cd-m]') };
    const mascot = $('.elig__mascot [data-bindu]');
    const names = ['age', 'weight', 'well', 'ink'];
    const reasons = {
      age: 'Whole-blood donors need to be between 18 and 65.',
      weight: 'You need to weigh at least 45 kg.',
      well: 'Wait until you feel completely well.',
      ink: 'Wait 12 months after a new tattoo or piercing.'
    };
    const DAY = 86400000;
    let timer = 0;
    let nextDate = null;
    let lastState = 'idle';
    const pad = (n) => String(n).padStart(2, '0');
    const answer = (name) => {
      const el = form.querySelector(`input[name="${name}"]:checked`);
      return el ? el.value : null;
    };

    const tickCountdown = () => {
      if (!nextDate) return;
      const ms = Math.max(0, nextDate.getTime() - Date.now());
      cd.d.textContent = pad(Math.floor(ms / DAY));
      cd.h.textContent = pad(Math.floor((ms % DAY) / 3600000));
      cd.m.textContent = pad(Math.floor((ms % 3600000) / 60000));
      if (ms === 0) form.dispatchEvent(new Event('change'));
    };

    const update = () => {
      const answers = names.map(answer);
      const noes = names.filter((n, i) => answers[i] === 'no');
      const answered = answers.filter(Boolean).length;
      const gap = parseInt(answer('gap') || '90', 10);
      const lastValue = form.elements.last ? form.elements.last.value : '';
      clearInterval(timer);
      nextDate = null;
      countdown.hidden = true;

      let state = 'idle';
      let title = 'Answer the four questions.';
      let text = 'Bindu is waiting to see how it goes.';
      if (noes.length) {
        state = 'no';
        title = 'Not today, and that is okay.';
        text = noes.map((n) => reasons[n]).join(' ');
      } else if (answered === names.length) {
        const last = lastValue ? new Date(`${lastValue}T00:00:00`) : null;
        const hasLast = last && !Number.isNaN(last.getTime());
        const next = hasLast ? new Date(last.getTime() + gap * DAY) : null;
        if (next && next.getTime() > Date.now()) {
          state = 'wait';
          title = `Ready again on ${next.toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' })}.`;
          text = `There is a ${gap}-day gap between whole-blood donations. Your red cells are still topping up.`;
          nextDate = next;
          countdown.hidden = false;
          tickCountdown();
          timer = setInterval(tickCountdown, 20000);
        } else {
          state = 'ok';
          title = 'Looks like you can give.';
          text = 'Eat a proper meal, drink water and carry an ID. The bank checks your haemoglobin first.';
        }
      } else if (answered) {
        title = `${answered} of 4 answered.`;
        text = 'Keep going, almost there.';
      }

      result.dataset.state = state;
      titleEl.textContent = title;
      textEl.textContent = text;
      if (mascot) {
        mascot.classList.toggle('is-sad', state === 'no');
        mascot.classList.toggle('is-happy', state === 'ok');
        if (state === 'ok' && lastState !== 'ok') hop(mascot, 40);
      }
      lastState = state;
    };

    form.addEventListener('change', update);
    form.addEventListener('input', update);
    form.addEventListener('submit', (e) => e.preventDefault());
    update();
  }

  // ---------------------------------------------------------------------------
  // Donors page: distance chips + search
  // ---------------------------------------------------------------------------
  function initDonorFilters() {
    const grid = $('[data-donor-grid]');
    if (!grid) return;
    const cards = $$('[data-donor]', grid);
    const search = $('[data-donor-search]');
    const chips = $$('[data-distance]');
    const empty = $('[data-no-results]');
    const count = $('[data-donor-count]');
    let maxKm = Infinity;

    const apply = () => {
      const q = (search ? search.value : '').trim().toLowerCase();
      let shown = 0;
      cards.forEach((card) => {
        const km = card.dataset.km === '' ? null : parseFloat(card.dataset.km);
        const nearEnough = maxKm === Infinity || (km !== null && km <= maxKm);
        const matches = !q || card.dataset.search.includes(q);
        card.hidden = !(nearEnough && matches);
        if (!card.hidden) shown += 1;
      });
      if (empty) empty.classList.toggle('is-visible', shown === 0);
      if (count) count.textContent = `${shown} ${shown === 1 ? 'donor' : 'donors'}`;
    };

    chips.forEach((chip) => chip.addEventListener('click', () => {
      chips.forEach((c) => c.setAttribute('aria-pressed', String(c === chip)));
      maxKm = chip.dataset.distance === 'any' ? Infinity : parseFloat(chip.dataset.distance);
      apply();
    }));
    if (search) search.addEventListener('input', apply);
  }

  // ---------------------------------------------------------------------------
  // Password fields: show/hide, strength meter, confirm match
  // ---------------------------------------------------------------------------
  function initPasswords() {
    $$('[data-pw-toggle]').forEach((btn) => {
      const input = doc.getElementById(btn.getAttribute('aria-controls'));
      if (!input) return;
      btn.addEventListener('click', () => {
        const show = input.type === 'password';
        input.type = show ? 'text' : 'password';
        btn.setAttribute('aria-pressed', String(show));
        btn.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
        input.focus();
        doc.dispatchEvent(new CustomEvent('dn:pw-visibility', { detail: { show } }));
      });
    });

    const words = ['', 'Too easy', 'Okay', 'Good', 'Strong'];
    const score = (v) => {
      if (!v) return 0;
      if (v.length < 8) return 1;
      let s = 1;
      if (v.length >= 12) s += 1;
      if (/[a-z]/.test(v) && /[A-Z]/.test(v)) s += 1;
      if (/\d/.test(v) && /[^A-Za-z0-9]/.test(v)) s += 1;
      return Math.min(4, s);
    };
    $$('[data-pw-meter]').forEach((meter) => {
      const input = doc.getElementById(meter.dataset.pwMeter);
      const label = meter.nextElementSibling;
      if (!input) return;
      input.addEventListener('input', () => {
        const s = score(input.value);
        meter.dataset.score = String(s);
        if (label) label.textContent = words[s];
      });
    });

    $$('[data-pw-match]').forEach((hint) => {
      const a = doc.getElementById(hint.dataset.pwMatch);
      const b = doc.getElementById(hint.dataset.pwConfirm);
      if (!a || !b) return;
      const check = () => {
        if (!b.value) {
          hint.className = 'match-hint';
          hint.textContent = '';
          return;
        }
        const ok = a.value === b.value;
        hint.className = `match-hint ${ok ? 'is-ok' : 'is-bad'}`;
        hint.textContent = ok ? 'Passwords match' : 'Not matching yet';
        b.setAttribute('aria-invalid', String(!ok));
      };
      a.addEventListener('input', check);
      b.addEventListener('input', check);
    });
  }

  // login / signup mascot: covers his eyes while you type a password
  function initAuthMascot() {
    const svg = $('[data-auth-mascot]');
    if (!svg) return;
    const passwords = $$('input[type="password"]');
    const toggles = $$('[data-pw-toggle]');
    const email = $('input[type="email"]');
    const bubble = $('[data-auth-bubble]');
    let visible = false;
    let said = 'default';
    const say = (key) => {
      if (!bubble || said === key) return;
      said = key;
      bubble.textContent = bubble.dataset[key] || bubble.dataset.default;
      if (bubble.animate && !isReduced()) {
        bubble.animate([
          { transform: 'rotate(-4deg) scale(.85)' },
          { transform: 'rotate(-4deg) scale(1)' }
        ], { duration: 500, easing: SPRING });
      }
    };
    const sync = () => {
      const el = doc.activeElement;
      const onPassword = passwords.includes(el) || toggles.includes(el);
      svg.classList.toggle('is-covering', onPassword);
      svg.classList.toggle('is-peeking', onPassword && visible);
      let line = 'default';
      if (onPassword) line = visible ? 'peek' : 'cover';
      say(line);
    };
    doc.addEventListener('focusin', sync);
    doc.addEventListener('focusout', () => setTimeout(sync, 0));
    doc.addEventListener('dn:pw-visibility', (e) => {
      visible = e.detail.show;
      sync();
    });
    if (email) {
      const look = () => {
        const r = email.getBoundingClientRect();
        // roughly where the caret is, so Bindu reads along as the address is typed
        const caretX = r.left + 24 + Math.min(email.value.length, 34) * 9;
        pointer.override = { x: caretX, y: r.top + r.height };
      };
      email.addEventListener('focus', look);
      email.addEventListener('input', look);
      email.addEventListener('blur', () => { pointer.override = null; });
    }
  }

  // ---------------------------------------------------------------------------
  // Small things: card tilt, scroll spy, back to top
  // ---------------------------------------------------------------------------
  function initTilt() {
    if (!fineQuery.matches || isReduced()) return;
    $$('[data-tilt]').forEach((card) => {
      const sheen = $('.donor-pass__sheen', card);
      card.addEventListener('pointermove', (e) => {
        const r = card.getBoundingClientRect();
        const px = (e.clientX - r.left) / r.width - 0.5;
        const py = (e.clientY - r.top) / r.height - 0.5;
        card.style.setProperty('--ry', `${(px * 14).toFixed(2)}deg`);
        card.style.setProperty('--rx', `${(-py * 12).toFixed(2)}deg`);
        if (sheen) sheen.style.setProperty('--sx', `${(px * 150).toFixed(1)}%`);
      });
      card.addEventListener('pointerleave', () => {
        card.style.setProperty('--rx', '0deg');
        card.style.setProperty('--ry', '0deg');
        if (sheen) sheen.style.setProperty('--sx', '-70%');
      });
    });
  }

  function initScrollSpy() {
    const nav = $('[data-spy]');
    if (!nav || !('IntersectionObserver' in window)) return;
    const links = $$('a[href^="#"]', nav);
    const sections = links.map((a) => doc.getElementById(a.getAttribute('href').slice(1))).filter(Boolean);
    const io = new IntersectionObserver((entries) => {
      entries.forEach((entry) => {
        if (!entry.isIntersecting) return;
        links.forEach((a) => a.classList.toggle('is-current', a.getAttribute('href') === `#${entry.target.id}`));
      });
    }, { rootMargin: '-35% 0px -55% 0px' });
    sections.forEach((s) => io.observe(s));
  }

  function initToTop() {
    $$('[data-to-top]').forEach((btn) => btn.addEventListener('click', () => {
      window.scrollTo({ top: 0, behavior: isReduced() ? 'auto' : 'smooth' });
      const skip = $('#main');
      if (skip) skip.focus({ preventScroll: true });
    }));
  }

  // confirm dialogs for destructive forms
  function initConfirm() {
    $$('form[data-confirm]').forEach((form) => {
      form.addEventListener('submit', (e) => {
        // eslint-disable-next-line no-alert
        if (!window.confirm(form.dataset.confirm)) e.preventDefault();
      });
    });
  }

  [
    initToasts,
    initHeader,
    initReveal,
    initCounters,
    initHero,
    initDisc,
    initMascots,
    initMarquees,
    initRail,
    initSimpleScenes,
    initScenes,
    initMatch,
    initEligibility,
    initDonorFilters,
    initPasswords,
    initAuthMascot,
    initTilt,
    initScrollSpy,
    initToTop,
    initConfirm
  ].forEach((init) => {
    try {
      init();
    } catch (err) {
      console.error(`[donato] ${init.name} failed`, err);
    }
  });

  // expose a couple of helpers for page scripts (chat)
  window.Donato = { hop, spawnHearts, SPRING };
})();
