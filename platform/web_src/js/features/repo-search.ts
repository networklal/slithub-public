import {registerGlobalInitFunc} from '../modules/observer.ts';
import {addDelegatedEventListener, queryElems} from '../utils/dom.ts';

export function initRepositorySearch() {
  registerGlobalInitFunc('initRepositorySearch', (form: HTMLFormElement) => {
    // a chosen sort replaces the sort: words of the search text, which would win over it // slithub: BR-SEARCH-01-020
    addDelegatedEventListener(form, 'change', 'input[name="sort"]', () => { // slithub: BR-SEARCH-01-020
      const q = form.querySelector<HTMLInputElement>('input[name="q"]'); // slithub: BR-SEARCH-01-020
      if (q) q.value = q.value.split(/\s+/).filter((w) => !/^sort:./i.test(w)).join(' '); // slithub: BR-SEARCH-01-020
    }); // slithub: BR-SEARCH-01-020
    addDelegatedEventListener(form, 'change', 'input[type="radio"]', () => form.submit());
    form.querySelector('.repo-search-filter-reset')!.addEventListener('click', () => {
      queryElems(form, 'input[type="radio"]', (el: HTMLInputElement) => el.checked = false);
      form.submit();
    });
  });
}
