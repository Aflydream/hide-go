// GitHub Pages publishes a point-in-time copy. Revalidate just the open document
// on GitHub so a slow network or a rate limit never empties a reading session.
(() => {
  const repo = 'Aflydream/hide-go';
  const files = { docs: ['README_CN.md', 'README.md'], changelog: ['CHANGELOG.zh-CN.md', 'CHANGELOG.md'] };
  const reader = document.querySelector('.reader');
  const find = selector => reader.querySelector(selector);
  const article = find('article');
  const scroll = find('.reader-scroll');
  const toc = find('.toc');
  const picker = find('.toc-mobile');
  const status = find('[role=status]');
  const reload = find('.reload');
  const text = (cn, en) => document.documentElement.lang === 'en' ? en : cn;
  const cache = new Map();
  let key, file, activeRequest, timer, updatedAt = 0, headings = [], rendered;

  function jump(index) {
    const heading = headings[index];
    if (!heading) return;
    scroll.scrollTop = index === 0 ? 0 : heading.offsetTop - 28;
    scroll.focus({ preventScroll: true });
    highlight();
  }
  function highlight() {
    if (!headings.length) return;
    let index = 0;
    headings.forEach((heading, i) => {
      if (heading.offsetTop <= scroll.scrollTop + 64) index = i;
    });
    if (scroll.scrollTop + scroll.clientHeight >= scroll.scrollHeight - 2) index = headings.length - 1;
    if (!toc.children[index] || toc.children[index].hasAttribute('aria-current')) return;
    toc.querySelector('[aria-current]')?.removeAttribute('aria-current');
    const button = toc.children[index];
    button.setAttribute('aria-current', 'location');
    if (button.offsetTop < toc.scrollTop || button.offsetTop + button.offsetHeight > toc.scrollTop + toc.clientHeight) {
      toc.scrollTop = button.offsetTop - toc.clientHeight / 2;
    }
    picker.selectedIndex = index;
  }
  function outline() {
    toc.replaceChildren();
    picker.replaceChildren();
    headings = [...article.querySelectorAll('h2')];
    if (key === 'docs') headings.unshift(find('#reader-title'));
    headings.forEach((heading, i) => {
      const label = heading.id === 'reader-title' ? text('概览', 'Overview') : heading.textContent;
      const button = document.createElement('button');
      button.textContent = label;
      button.addEventListener('click', () => jump(i));
      toc.append(button);
      picker.add(new Option(label, String(i)));
    });
    highlight();
  }
  picker.addEventListener('change', () => jump(picker.selectedIndex));
  scroll.addEventListener('scroll', highlight, { passive: true });

  // Present the README's four-step flow as a readable list even on narrow screens.
  function renderFlow(block) {
    const steps = [...block.textContent.matchAll(/-->\|"([^"]+)"\|/g)];
    if (!steps.length) return;
    const list = document.createElement('ol');
    list.className = 'flow';
    for (const [, label] of steps) {
      const item = document.createElement('li');
      item.textContent = label.replace(/^\d+\.\s*/, '');
      list.append(item);
    }
    block.parentElement.replaceWith(list);
  }
  function render(markdown) {
    if (rendered === markdown) return;
    const position = scroll.scrollTop;
    let source = markdown.replace(/\r\n?/g, '\n');
    if (key === 'changelog') {
      // The reader already supplies the title and language switch.
      const firstVersion = source.search(/^##[ \t]+/m);
      if (firstVersion >= 0) source = source.slice(firstVersion);
    } else {
      source = source.replace(/^\s*<div align="center">[\s\S]*?<\/div>\s*---\s*/, '');
    }
    const fragment = DOMPurify.sanitize(marked.parse(source), {
      RETURN_DOM_FRAGMENT: true,
      ALLOWED_TAGS: ['p','h1','h2','h3','h4','h5','h6','em','i','strong','b','del','br','hr','ul','ol','li',
        'a','table','thead','tbody','tr','td','th','pre','code','blockquote','details','summary','kbd','s'],
      ALLOWED_ATTR: ['href','class','start'], ALLOW_DATA_ATTR: false, ALLOW_ARIA_ATTR: false,
    });
    fragment.querySelectorAll('pre code.language-mermaid').forEach(renderFlow);
    fragment.querySelectorAll('[class]:not(.flow)').forEach(el => el.removeAttribute('class'));
    fragment.querySelectorAll('a').forEach(link => {
      const href = link.getAttribute('href') || '';
      if (!href || href.startsWith('#')) return;
      let url;
      try { url = new URL(href, `https://github.com/${repo}/blob/main/`); } catch { link.removeAttribute('href'); return; }
      if (url.protocol !== 'https:' && url.protocol !== 'http:') { link.removeAttribute('href'); return; }
      link.href = url.href;
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
    });
    fragment.querySelectorAll('table').forEach(table => {
      const wrapper = document.createElement('div');
      wrapper.className = 'table-scroll';
      wrapper.tabIndex = 0;
      table.replaceWith(wrapper);
      wrapper.append(table);
    });
    if (key === 'changelog') {
      fragment.querySelectorAll('h2').forEach(heading => {
        const parts = heading.textContent.match(/^\[(.+?)\]\s*-\s*(\d{4}-\d{2}-\d{2})$/);
        if (!parts) return;
        const date = document.createElement('time');
        date.dateTime = date.textContent = parts[2];
        heading.replaceChildren(`v${parts[1]} `, date);
      });
    }
    article.replaceChildren(fragment);
    rendered = markdown;
    scroll.scrollTop = position;
    outline();
  }

  async function read(url, signal, headers) {
    const response = await fetch(url, { cache: 'no-cache', signal, headers, referrerPolicy: 'no-referrer' });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const value = await response.text();
    if (!/^## /m.test(value) || /^\s*<!doctype html/i.test(value)) throw new Error('Invalid Markdown');
    return value;
  }
  async function sync() {
    if (!reader.open || document.hidden || activeRequest) return;
    const request = new AbortController();
    activeRequest = request;
    const { signal } = request;
    const limit = setTimeout(() => request.abort(), 9000);
    updatedAt = Date.now();
    reload.disabled = true;
    status.textContent = text('正在同步 GitHub…', 'Syncing with GitHub…');
    if (!rendered) {
      read(`content/${file}`, signal).then(snapshot => {
        if (!rendered && activeRequest === request) render(snapshot);
      }).catch(() => { /* Local previews may not include the Pages snapshot. */ });
    }
    try {
      const url = `https://api.github.com/repos/${repo}/contents/${file}?ref=main`;
      const markdown = await read(url, signal, { Accept: 'application/vnd.github.raw+json' });
      if (activeRequest !== request) return;
      render(markdown);
      cache.set(file, markdown);
      status.textContent = text('已同步 GitHub', 'Synced with GitHub');
    } catch {
      if (activeRequest !== request) return;
      if (!rendered) {
        try {
          const copy = await read(`content/${file}`, AbortSignal.timeout(4000));
          if (activeRequest !== request) return;
          render(copy);
        } catch { /* Provide the direct source and retry action below. */ }
      }
      if (activeRequest !== request) return;
      status.textContent = rendered ? text('正在显示本地副本', 'Showing saved copy') : text('未能加载，请重试', 'Unable to load. Retry');
    } finally {
      clearTimeout(limit);
      if (activeRequest === request) {
        activeRequest = null;
        reload.disabled = false;
      }
    }
  }

  function stop() {
    clearInterval(timer);
    activeRequest?.abort();
    activeRequest = null;
  }
  function route() {
    stop();
    const name = location.hash.slice(1);
    if (!Object.hasOwn(files, name)) {
      if (reader.open) reader.close();
      return;
    }
    key = name;
    file = files[key][Number(document.documentElement.lang === 'en')];
    reader.dataset.page = key;
    find('#reader-title').textContent = key === 'docs' ? text('使用文档', 'Documentation') : text('更新日志', 'Changelog');
    find('.toc-title').textContent = picker.ariaLabel = key === 'docs' ? text('目录', 'Contents') : text('版本', 'Versions');
    find('.reader-close').ariaLabel = text('关闭', 'Close');
    reload.ariaLabel = text('重新同步', 'Sync again');
    find('.source').href = `https://github.com/${repo}/blob/main/${file}`;
    reader.querySelectorAll('.reader-tabs a').forEach(a => {
      if (a.hash === location.hash) a.setAttribute('aria-current', 'page');
      else a.removeAttribute('aria-current');
    });
    rendered = undefined;
    article.replaceChildren();
    scroll.scrollTop = toc.scrollTop = 0;
    if (!reader.open) reader.showModal();
    outline();
    if (cache.has(file)) render(cache.get(file));
    sync();
    timer = setInterval(sync, 90000);
  }
  find('.reader-language').onclick = () => document.querySelector('.language').click();
  reload.onclick = sync;
  find('.reader-close').onclick = () => reader.close();
  reader.addEventListener('click', event => {
    if (event.target === reader) reader.close();
  });
  reader.addEventListener('close', () => {
    if (reader.open) return;
    stop();
    if (Object.hasOwn(files, location.hash.slice(1))) history.replaceState(null, '', location.pathname + location.search);
    const opener = document.querySelector(`#nav a[href="#${key}"]`);
    (opener?.offsetWidth ? opener : document.querySelector('.mobile')).focus({ preventScroll: true });
  });
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden && Date.now() - updatedAt > 30000) sync();
  });
  document.addEventListener('languagechange', route);
  window.addEventListener('hashchange', route);
  route();
})();
