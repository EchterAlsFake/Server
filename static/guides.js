(() => {
  const guide = document.querySelector('.video-guide');
  if (!guide) return;

  const filter = guide.querySelector('.guide-filter');
  const search = filter.querySelector('input');
  const entries = [...guide.querySelectorAll('.guide-directory li')];
  const status = guide.querySelector('#directory-status');
  function filterGuides() {
    const term = search.value.trim().toLowerCase();
    let matches = 0;
    for (const entry of entries) {
      entry.hidden = !`${entry.textContent} ${entry.dataset.topics}`.toLowerCase().includes(term);
      if (!entry.hidden) matches++;
    }
    status.textContent = !term ? '' : matches ? `${matches} of ${entries.length} guides` :
      'No matches. Try a website name or clear the filter to see every guide.';
  }
  filter.hidden = false;
  search.addEventListener('input', filterGuides);
  window.addEventListener('pageshow', filterGuides);

  const choices = [...guide.querySelectorAll('.guide-device-tab')];
  const panels = [...guide.querySelectorAll('[data-guide-platform]')];
  const ua = navigator.userAgent;
  const isiOS = /iPhone|iPad|iPod/i.test(ua) ||
    (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
  const detected = isiOS ? 'ios' : /Android/i.test(ua) ? 'android' : 'desktop';

  function activate(platform) {
    for (const panel of panels) {
      panel.hidden = platform !== 'all' && panel.dataset.guidePlatform !== platform;
    }
    for (const choice of choices) {
      if (choice.dataset.platform === platform) choice.setAttribute('aria-current', 'true');
      else choice.removeAttribute('aria-current');
    }
  }

  function restore() {
    const id = location.hash.slice(1);
    const target = document.getElementById(id);
    const platform = target?.closest('[data-guide-platform]')?.dataset.guidePlatform;
    const aliases = {ios: 'ios', desktop: 'desktop', all: 'all', 'all-platforms': 'all',
      'mobile-downloads': isiOS ? 'ios' : 'android'};
    const selected = choices.find(choice => choice.hasAttribute('aria-current'));
    activate(platform || aliases[id] || history.state?.guidePlatform ||
      (id && selected?.dataset.platform) || detected);
  }

  function choose(link) {
    const platform = link.dataset.platform;
    activate(platform);
    if (location.hash !== link.hash) {
      history.pushState({...history.state, guidePlatform: platform}, '', link.hash);
    }
  }

  choices.forEach((choice, index) => {
    choice.addEventListener('click', event => {
      if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
      event.preventDefault();
      choose(choice);
    });
    choice.addEventListener('keydown', event => {
      const previous = (index + choices.length - 1) % choices.length;
      const following = (index + 1) % choices.length;
      const next = {ArrowLeft: previous, ArrowUp: previous, ArrowRight: following,
        ArrowDown: following, Home: 0, End: choices.length - 1}[event.key];
      if (next === undefined) return;
      event.preventDefault();
      choices[next].focus();
      choose(choices[next]);
    });
  });
  restore();
  window.addEventListener('hashchange', restore);
  window.addEventListener('popstate', restore);

  const viewer = document.querySelector('.guide-viewer');
  if (!viewer?.showModal) return;
  const enlarged = viewer.querySelector('img');
  const zoom = viewer.querySelector('.guide-zoom');
  const scrollArea = viewer.querySelector('.guide-viewer-image');
  let opener;
  guide.addEventListener('click', event => {
    const link = event.target.closest('.guide-image-link');
    if (!link || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    opener = link;
    const preview = link.querySelector('img');
    enlarged.src = link.href;
    enlarged.alt = preview.alt;
    enlarged.width = Number(preview.getAttribute('width'));
    enlarged.height = Number(preview.getAttribute('height'));
    zoom.setAttribute('aria-pressed', 'false');
    scrollArea.classList.remove('actual-size');
    viewer.showModal();
    scrollArea.scrollTo(0, 0);
  });
  zoom.addEventListener('click', () => {
    const actual = scrollArea.classList.toggle('actual-size');
    zoom.setAttribute('aria-pressed', String(actual));
  });
  viewer.addEventListener('close', () => opener?.focus({preventScroll: true}));
  viewer.addEventListener('click', event => {
    if (event.target === viewer) viewer.close();
  });
})();
