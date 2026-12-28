import {registerGlobalEventFunc} from '../../modules/observer.ts';

// "Hide comments" in the diff options menu hides every conversation of the page; client side only, not remembered (BR-CR-02-005).
export function initSlithubDiffComments() {
  registerGlobalEventFunc('click', 'slithubToggleDiffComments', (el: HTMLElement) => {
    const hidden = document.querySelector('#diff-file-boxes')?.classList.toggle('slithub-comments-hidden');
    el.textContent = el.getAttribute(hidden ? 'data-show-text' : 'data-hide-text');
  });
}
