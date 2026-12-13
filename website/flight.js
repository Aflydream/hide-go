// One continuous flight across the sky, then a more distant pass over the valley.
// Each silhouette has its own wing phase, glide interval and bank angle.
(() => {
  const sky = document.querySelector('.flock');
  const dialog = document.querySelector('.reader');
  const still = matchMedia('(prefers-reduced-motion: reduce)');
  const birds = [
    // Position within the formation, wingspan, seconds between beats
    [0, 0, 26, .63], [-39, 21, 19, .54], [43, -15, 15, .49],
    [-81, 6, 21, .58], [14, 32, 13, .45], [74, -9, 11, .48],
  ].map(([dx, dy, span, period], i) => {
    const path = document.createElementNS(sky.namespaceURI, 'path');
    path.setAttribute('opacity', .42 + span / 74);
    sky.append(path);
    return { dx, dy, span, period, path, phase: i * 1.87 };
  });
  const { sin, cos, PI } = Math;
  const turn = 2 * PI;
  let width, height, gap, valley, compact, titleEdge, spread;
  let elapsed = 0, previous = 0, frame;

  function silhouette(phase, effort) {
    // The wrist starts each stroke before the tip. Fold the primaries on the upstroke.
    const wrist = -2 + effort * (1.5 - 3.1 * sin(phase));
    const tip = -3.4 + effort * (3 - 6.3 * sin(phase - .57));
    const reach = 12 - effort * (1.5 + 1.6 * cos(phase));
    return `M0 .4 Q-4 ${wrist - 2} ${-reach} ${tip}
      Q-5 ${wrist - .3} -1.1 1.5 L-1.8 2.6 1.1 1.9 2.1 .4 3 .1 1.4 -.5
      Q5 ${wrist - .7} ${reach} ${tip - .65} Q5 ${wrist - 2.2} 0 -.2Z`;
  }

  function draw(time) {
    const duration = compact ? 23 : 38;
    const cycle = time / duration + .245;
    const returning = Math.floor(cycle) % 2;
    const progress = (cycle % 1) * 1.4 - .2;
    const scale = Math.min(1.25, Math.max(.57, width / 1350)) * (returning ? .68 : 1);
    for (const bird of birds) {
      const { dx, dy, span, period, path, phase } = bird;
      const s = progress + (dx + 9 * sin(.43 * time + phase)) * scale / width;
      const x = width * (returning ? 1 - s : s);
      // Level out above the entire wordmark, including its outer letters.
      const rise = Math.max(0, Math.min(1, (Math.abs(s - .5) - titleEdge) / (.46 - titleEdge)));
      const clear = compact ? .022 : .19;
      const arc = (1 - cos(PI * rise)) / 2;
      const y = returning ? valley + .052 * height * sin(turn * s + .8)
        : gap + arc * height * clear;
      const rhythm = sin(time * 1.45 + phase) * .8 + cos(time * .9 + phase);
      const effort = Math.max(0, Math.min(1, .3 + rhythm));
      const beat = turn * time / period + phase;
      const lift = 6 * sin(time * .79 + phase) + 1.6 * effort * sin(beat - .8);
      const depth = scale * span / 24 * (1 + .09 * sin(time * .37 + phase));
      const bank = 7 * sin(time * .83 + phase) + 11 * sin(turn * (s - .5));
      path.setAttribute('transform', `translate(${x} ${y + scale * spread * (lift + dy * (compact ? .52 : .76))}) scale(${returning ? -depth : depth} ${depth}) rotate(${bank})`);
      path.setAttribute('d', silhouette(beat, effort));
    }
  }

  function measure() {
    width = sky.clientWidth;
    height = sky.clientHeight;
    compact = width < 940 || width < height;
    const hero = document.querySelector('h1');
    const top = document.querySelector('header').offsetHeight;
    const clearance = hero.offsetTop - top;
    titleEdge = Math.min(.43, (hero.offsetWidth / 2 + 18) / width);
    spread = Math.min(1, clearance / 110);
    gap = top + clearance * .48;
    valley = Math.max(height * .63, document.querySelector('.actions').offsetTop + 134);
    draw(elapsed);
  }
  function tick(now) {
    frame = requestAnimationFrame(tick);
    if (now - previous < 1000 / 40) return;
    elapsed += Math.min(64, now - previous) / 1000;
    previous = now;
    draw(elapsed);
  }
  function update() {
    cancelAnimationFrame(frame);
    if (still.matches) draw(0);
    else if (!document.hidden && !dialog.open && document.documentElement.dataset.scene !== 'night') {
      previous = performance.now();
      frame = requestAnimationFrame(tick);
    }
  }
  new ResizeObserver(measure).observe(sky);
  new MutationObserver(update).observe(dialog, { attributes: true, attributeFilter: ['open'] });
  document.addEventListener('scenechange', update);
  document.addEventListener('visibilitychange', update);
  still.addEventListener('change', update);
  measure();
  update();
})();
