import {registerGlobalInitFunc} from '../../modules/observer.ts';

// Grouping of the to-do list by repository (BR-SEARCH-04-029, contract W18-SEARCH0405 4.4).
// The choice is kept in localStorage; only this script sets data-slithub-ready on the toggle.

const storageKey = 'slithub.todo.group';

function items(table: HTMLElement): HTMLElement[] {
  return Array.from(table.querySelectorAll<HTMLElement>('.notifications-item'));
}

export function applyTodoGrouping(table: HTMLElement, grouped: boolean) {
  const list = items(table);
  // the first call numbers the rows in their server order, so ungrouping can restore it
  list.forEach((el, i) => { if (!el.hasAttribute('data-slithub-idx')) el.setAttribute('data-slithub-idx', String(i)); });
  const ordered = [...list].sort((a, b) => Number(a.getAttribute('data-slithub-idx')) - Number(b.getAttribute('data-slithub-idx')));
  for (const g of table.querySelectorAll('.slithub-todo-group')) g.remove();
  if (!grouped) {
    table.append(...ordered);
    return;
  }
  const groups = new Map<string, HTMLElement>();
  for (const el of ordered) {
    const repo = el.getAttribute('data-repo') ?? '';
    let box = groups.get(repo);
    if (!box) {
      box = document.createElement('div');
      box.className = 'slithub-todo-group';
      box.setAttribute('data-repo', repo);
      const h = document.createElement('h4');
      h.className = 'tw-px-4 tw-py-2 tw-m-0';
      h.textContent = repo;
      box.append(h);
      groups.set(repo, box);
      table.append(box);
    }
    box.append(el);
  }
}

function stored(): boolean {
  try {
    return localStorage.getItem(storageKey) === 'true';
  } catch {
    return false;
  }
}

export function initSlithubTodoGroup() {
  registerGlobalInitFunc('initSlithubTodoGroup', (btn: HTMLElement) => {
    const table = document.querySelector<HTMLElement>('#notification_table');
    if (!table) return;
    const set = (grouped: boolean) => {
      btn.setAttribute('aria-pressed', String(grouped));
      applyTodoGrouping(table, grouped);
    };
    set(stored());
    btn.addEventListener('click', () => {
      const grouped = btn.getAttribute('aria-pressed') !== 'true';
      try {
        localStorage.setItem(storageKey, String(grouped));
      } catch { /* storage blocked: the choice lasts for this page only */ }
      set(grouped);
    });
    btn.setAttribute('data-slithub-ready', 'true');
  });
}
