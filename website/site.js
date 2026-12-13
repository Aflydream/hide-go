const $ = selector => document.querySelector(selector);
const root = document.documentElement;
const language = $('.language');
const primary = $('.primary');
const choose = $('.choose');
const mobile = $('.mobile');
const scenes = [...document.querySelectorAll('.scenes button')];
const reduced = matchMedia('(prefers-reduced-motion: reduce)');
const translations = [...document.querySelectorAll('[data-en]')];
const title = document.title;
const device = navigator.userAgentData?.platform || navigator.platform;
const isMobile = /Android|iPhone|iPad|iPod/.test(navigator.userAgent) ||
  (device === 'MacIntel' && navigator.maxTouchPoints > 1);
const osIndex = isMobile ? -1 : [/Win/i, /Mac/i, /Linux/i].findIndex(pattern => pattern.test(device));
const installer = $('#platforms').children[osIndex];

function preference(key, value) {
  try {
    const name = `hide-go-site-${key}`;
    if (value === undefined) return localStorage.getItem(name);
    localStorage.setItem(name, value);
  } catch { /* Private browsing may restrict local storage. */ }
}

// The ridges and mist move at different depths; type and controls stay fixed.
const landscape = $('.landscape');
const canPan = matchMedia('(hover: hover) and (pointer: fine)');
let panFrame;
function pan(x, y) {
  if (!canPan.matches || reduced.matches || document.querySelector('dialog[open]')) return;
  cancelAnimationFrame(panFrame);
  panFrame = requestAnimationFrame(() => {
    landscape.style.setProperty('--pan-x', `${x * 5}px`);
    landscape.style.setProperty('--pan-y', `${y * 4}px`);
  });
}
window.addEventListener('pointermove', e => pan(1 - 2 * e.clientX / innerWidth, 1 - 2 * e.clientY / innerHeight));
root.addEventListener('pointerleave', () => pan(0, 0));

function setScene(name) {
  const selected = scenes.find(button => button.dataset.scene === name) || scenes[0];
  root.dataset.scene = selected.dataset.scene;
  document.dispatchEvent(new Event('scenechange'));
  scenes.forEach(button => button.setAttribute('aria-pressed', button === selected));
}
scenes.forEach(button => button.addEventListener('click', () => {
  setScene(button.dataset.scene);
  preference('scene', button.dataset.scene);
}));
setScene(preference('scene'));

translations.forEach(el => { el.dataset.zh = el.textContent; });
function setLanguage(en) {
  root.lang = en ? 'en' : 'zh-CN';
  document.title = en ? 'Hide-Go — A local privacy firewall for AI coding' : title;
  translations.forEach(el => { el.textContent = en ? el.dataset.en : el.dataset.zh; });
  language.ariaLabel = en ? '切换至中文' : 'Switch to English';
  mobile.ariaLabel = en ? 'Menu' : '菜单';
  choose.ariaLabel = en ? 'Choose platform' : '选择操作系统';
  $('.scenes').ariaLabel = en ? 'Landscape' : '山景';
  const names = en ? ['Mist', 'Sunset', 'Moonlight'] : ['晨雾', '日落', '月夜'];
  scenes.forEach((button, i) => { button.ariaLabel = names[i]; });
  if (installer) {
    const os = ['Windows', 'macOS', 'Linux'][osIndex];
    primary.href = installer.href;
    primary.replaceChildren(installer.firstElementChild.cloneNode(true), en ? `Get for ${os}` : `下载 ${os} 版`);
  } else {
    primary.lastChild.textContent = en ? 'Download' : '下载桌面版';
  }
  document.dispatchEvent(new Event('languagechange'));
}
setLanguage(preference('lang') === 'en');
language.addEventListener('click', () => {
  setLanguage(root.lang !== 'en');
  preference('lang', root.lang);
});

function showMenu(button, open) {
  if (button.getAttribute('aria-expanded') === String(open)) return;
  button.setAttribute('aria-expanded', open);
  if (button === choose) $('#platforms').hidden = !open;
  else {
    $('#nav').classList.toggle('open', open);
    button.querySelector('use').setAttribute('href', open ? '#close' : '#menu');
  }
}
for (const button of [choose, mobile]) {
  const panel = document.getElementById(button.getAttribute('aria-controls'));
  button.addEventListener('click', () => {
    const open = button.getAttribute('aria-expanded') !== 'true';
    showMenu(button, open);
    if (open) panel.querySelector('a').focus({ preventScroll: true });
  });
  document.addEventListener('click', event => {
    if (!event.composedPath().includes(button)) showMenu(button, false);
  });
  document.addEventListener('focusin', event => {
    if (!panel.contains(event.target) && !button.contains(event.target)) showMenu(button, false);
  });
  document.addEventListener('keydown', event => {
    if (event.key === 'Escape' && button.getAttribute('aria-expanded') === 'true') {
      showMenu(button, false);
      button.focus({ preventScroll: true });
    }
  });
}
