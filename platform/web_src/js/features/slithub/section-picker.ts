import {registerGlobalInitFunc} from '../../modules/observer.ts';

// The "Settings sections" button opens and closes the settings menu below 768 px (contract X16c 4.2).
export function initSlithubSectionPicker() {
  registerGlobalInitFunc('initSlithubSectionPicker', (btn: HTMLElement) => {
    btn.addEventListener('click', () => {
      const nav = document.querySelector(`#${btn.getAttribute('aria-controls')}`);
      const open = btn.getAttribute('aria-expanded') !== 'true';
      btn.setAttribute('aria-expanded', String(open));
      nav?.classList.toggle('slithub-nav-open', open);
    });
  });
}
