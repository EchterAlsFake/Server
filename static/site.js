const websiteLocale = document.documentElement.dataset.websiteLanguage || 'en';
const websiteMessages = JSON.parse(document.getElementById('website-messages')?.textContent || '{}');
const websiteText = (message, values = {}) => (websiteMessages[message] ?? message)
  .replace(/%\((\w+)\)s/g, (token, name) => values[name] ?? token);
const websitePath = path => websiteLocale === 'en' ? path : `/${websiteLocale}${path}`;

/* Local interactions only: no third-party requests or browser storage tracking. */
(() => {
  const root = document.documentElement;
  const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)');
  const reducedData = window.matchMedia('(prefers-reduced-data: reduce)');
  const phoneScreen = window.matchMedia('(max-width: 600px)');
  const touchScreen = window.matchMedia('(pointer: coarse)');
  const content = document.querySelector('#site-content');
  const overlay = document.querySelector('#age-overlay');
  const ageForm = document.querySelector('#age-form');
  let videoReady = false;
  let videoVisible = false;
  let userPaused = false;
  let automaticPause = false;
  const video = document.querySelector('#product-video');

  function loadVideo() {
    if (!video || videoReady || root.matches('.age-pending')) return;
    video.querySelectorAll('source[data-src]').forEach(source => {
      source.src = source.dataset.src;
    });
    video.load();
    videoReady = true;
  }
  function syncVideo() {
    if (!video || root.matches('.age-pending')) return;
    const autoplay = !reducedMotion.matches && !reducedData.matches && !phoneScreen.matches && !touchScreen.matches && !navigator.connection?.saveData;
    if (videoVisible && autoplay) loadVideo();
    if (videoVisible && !document.hidden && autoplay && !userPaused) {
      video.play().catch(() => { /* Native Play control remains available. */ });
    } else if ((!videoVisible || document.hidden || reducedMotion.matches) && !video.paused) {
      automaticPause = true;
      video.pause();
    }
  }
  const chapters = document.querySelector('.tour-chapters');
  if (video && chapters) {
    chapters.hidden = false;
    chapters.querySelectorAll('[data-tour-time]').forEach(button => {
      button.addEventListener('click', () => {
        loadVideo();
        const seek = () => {
          video.currentTime = Number(button.dataset.tourTime);
          if (!reducedMotion.matches) video.play().catch(() => {});
        };
        if (video.readyState >= 1) seek();
        else video.addEventListener('loadedmetadata', seek, {once: true});
      });
    });
    video.addEventListener('timeupdate', () => {
      const buttons = [...chapters.querySelectorAll('[data-tour-time]')];
      const active = buttons.filter(button => Number(button.dataset.tourTime) <= video.currentTime).at(-1);
      buttons.forEach(button => {
        if (button === active) button.setAttribute('aria-current', 'true');
        else button.removeAttribute('aria-current');
      });
    });
  }
  if (video) {
    new IntersectionObserver(entries => {
      videoVisible = entries[0].isIntersecting;
      syncVideo();
    }, {threshold: 0.15}).observe(video);
    video.addEventListener('pause', () => {
      if (automaticPause) automaticPause = false;
      else userPaused = true;
    });
    video.addEventListener('play', () => { userPaused = false; });
    // Load on interaction too, including when reduced motion disables autoplay.
    video.addEventListener('pointerdown', loadVideo);
    video.addEventListener('focus', loadVideo);
    document.addEventListener('visibilitychange', syncVideo);
    reducedMotion.addEventListener('change', syncVideo);
    reducedData.addEventListener('change', syncVideo);
    phoneScreen.addEventListener('change', syncVideo);
  }

  if (overlay && ageForm) {
    const dialog = overlay.querySelector('[role="dialog"]');
    const error = document.querySelector('#age-error');
    dialog.focus({preventScroll: true});
    overlay.addEventListener('keydown', event => {
      if (event.key === 'Escape') event.preventDefault();
      if (event.key !== 'Tab') return;
      const elements = [...dialog.querySelectorAll('a[href], button:not(:disabled), input:not([type="hidden"]), summary')]
        .filter(element => element.matches('summary') || !element.closest('details:not([open])'));
      const first = elements[0], last = elements[elements.length - 1];
      if (event.shiftKey && (document.activeElement === first || document.activeElement === dialog)) {
        event.preventDefault(); last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault(); first.focus();
      }
    });
    ageForm.addEventListener('submit', async event => {
      event.preventDefault();
      if (!ageForm.reportValidity()) return;
      const submit = ageForm.querySelector('button');
      submit.disabled = true;
      error.hidden = true;
      try {
        const response = await fetch(ageForm.action, {
          method: 'POST', body: new FormData(ageForm),
          credentials: 'same-origin', headers: {'Accept': 'application/json'}
        });
        if (!response.ok) throw new Error(websiteText("Confirmation could not be saved. Please reload and try again."));
        const result = await response.json();
        if (!result.confirmed) throw new Error(result.error || websiteText("Please confirm your age to continue."));
        root.classList.remove('age-pending');
        content.removeAttribute('inert');
        content.removeAttribute('aria-hidden');
        overlay.remove();
        document.querySelector('#main-content').focus({preventScroll: true});
        // Honor anchors that were opened while the dialog held the page still.
        if (location.hash) document.getElementById(location.hash.slice(1))?.scrollIntoView();
        syncVideo();
      } catch (failure) {
        error.textContent = failure.message;
        error.hidden = false;
        submit.disabled = false;
      }
    });
  }

  const dropdowns = document.querySelectorAll('.utility-dropdown');
  for (const dropdown of dropdowns) {
    dropdown.addEventListener('keydown', event => {
      if (event.key === 'Escape' && dropdown.open) {
        dropdown.open = false;
        dropdown.querySelector('summary').focus();
      }
    });
    dropdown.addEventListener('focusout', event => {
      if (!dropdown.contains(event.relatedTarget)) dropdown.open = false;
    });
  }
  document.addEventListener('click', event => {
    for (const dropdown of dropdowns) {
      if (dropdown.open && !dropdown.contains(event.target)) dropdown.open = false;
    }
  });

  const menu = document.querySelector('.site-menu');
  const desktop = window.matchMedia('(min-width: 1250px)');
  function syncMenu() {
    if (!menu) return;
    menu.open = desktop.matches;
    menu.querySelector('summary').tabIndex = desktop.matches ? -1 : 0;
  }
  syncMenu();
  desktop.addEventListener('change', syncMenu);
  menu?.addEventListener('keydown', event => {
    if (event.key === 'Escape' && !desktop.matches) {
      menu.open = false; menu.querySelector('summary').focus();
    }
  });
  menu?.querySelectorAll('a').forEach(link => link.addEventListener('click', () => {
    if (!desktop.matches) menu.open = false;
  }));
})();

/* Label only an already requested button navigation. No beacon or browser storage. */
(() => {
  function markNavigation(event) {
    if (!event.isTrusted || event.defaultPrevented || navigator.globalPrivacyControl ||
        navigator.doNotTrack === '1' || (event.type === 'auxclick' && event.button !== 1)) return;
    const link = event.target.closest?.('a.btn, a[data-metric="download_click"]');
    if (!link || !link.href) return;
    const destination = new URL(link.href);
    const local = destination.origin === location.origin;
    const path = destination.pathname.replace(/^\/(en|de|es|fr|nl|pt-br|hi|bn|zh-hans)(?=\/)/, '');
    let code;
    if (local && /^\/download\/?$/.test(path)) code = 'download-page';
    else if (local && /^\/porn_fetch\/?$/.test(path)) code = 'premium-page';
    else if ((local || destination.origin === 'https://downloads.pornfetch.to') &&
             /^\/(downloads|standalone)\//.test(path)) code = 'installer';
    else return;
    const original = link.getAttribute('href');
    const originalFallback = link.dataset.vpsUrl;
    destination.searchParams.set('pf_action', code);
    link.href = destination.href;
    if (originalFallback) {
      const fallback = new URL(originalFallback, location.href);
      if (fallback.origin === location.origin || fallback.origin === 'https://downloads.pornfetch.to') {
        fallback.searchParams.set('pf_action', code);
        link.dataset.vpsUrl = fallback.href;
      }
    }
    setTimeout(() => {
      link.setAttribute('href', original);
      if (originalFallback) link.dataset.vpsUrl = originalFallback;
    }, 0);
  }
  document.addEventListener('click', markNavigation, true);
  document.addEventListener('auxclick', markNavigation, true);
})();
