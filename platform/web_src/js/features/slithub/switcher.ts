import {registerGlobalInitFunc} from '../../modules/observer.ts';
import {GET} from '../../modules/fetch.ts';

// The top-bar project switcher and jump menu (BR-SEARCH-04-001, contract W18-SEARCH0405 4.1).
// Visits are kept in the browser per user; names come only from GET /-/switcher, which filters by permission.

type Entry = {id: number; full_name: string; link: string};
type Answer = {frequent: Entry[]; starred: Entry[]; yours: Entry[]; search: string};
type Visits = Record<string, {count: number; last: number}>;

const maxVisits = 50;
const maxIds = 10;
const debounceMs = 200;

function loadVisits(key: string): Visits {
  try {
    return JSON.parse(localStorage.getItem(key) || '{}') as Visits;
  } catch {
    return {};
  }
}

function recordVisit(key: string, repoId: string) {
  const visits = loadVisits(key);
  const old = visits[repoId];
  visits[repoId] = {count: (old?.count ?? 0) + 1, last: Date.now()};
  const ids = Object.keys(visits);
  if (ids.length > maxVisits) {
    ids.sort((a, b) => visits[a].last - visits[b].last);
    for (const id of ids.slice(0, ids.length - maxVisits)) delete visits[id];
  }
  try {
    localStorage.setItem(key, JSON.stringify(visits));
  } catch { /* storage full or blocked: the menu works without history */ }
}

function rankedIds(key: string): string[] {
  const visits = loadVisits(key);
  return Object.keys(visits)
    .sort((a, b) => visits[b].count - visits[a].count || visits[b].last - visits[a].last)
    .slice(0, maxIds);
}

function renderSection(name: string, heading: string, entries: Entry[]): HTMLElement | null {
  if (!entries.length) return null;
  const section = document.createElement('section');
  section.setAttribute('data-section', name);
  const h = document.createElement('h4');
  h.className = 'tw-my-1';
  h.textContent = heading;
  const ul = document.createElement('ul');
  ul.className = 'tw-list-none tw-p-0 tw-m-0';
  for (const e of entries) {
    const li = document.createElement('li');
    const a = document.createElement('a');
    a.href = e.link;
    a.textContent = e.full_name;
    a.className = 'tw-block tw-py-1';
    li.append(a);
    ul.append(li);
  }
  section.append(h, ul);
  return section;
}

export function initSlithubSwitcher() {
  registerGlobalInitFunc('initSlithubSwitcher', (btn: HTMLElement) => {
    const panel = document.querySelector<HTMLElement>(`#${btn.getAttribute('aria-controls')}`)!;
    const visitKey = `slithub.switcher.${btn.getAttribute('data-uid')}`;
    const repoId = btn.getAttribute('data-repo-id');
    if (repoId) recordVisit(visitKey, repoId);

    let input: HTMLInputElement | null = null;
    let results: HTMLElement | null = null;
    let timer = 0;

    const setOpen = (open: boolean) => {
      btn.setAttribute('aria-expanded', String(open));
      panel.hidden = !open;
      panel.classList.toggle('tw-hidden', !open);
    };

    const render = (q: string, answer: Answer) => {
      results!.replaceChildren(...[
        renderSection('frequent', btn.getAttribute('data-l-frequent')!, answer.frequent),
        renderSection('starred', btn.getAttribute('data-l-starred')!, answer.starred),
        renderSection('yours', btn.getAttribute('data-l-yours')!, answer.yours),
      ].filter((s): s is HTMLElement => s !== null));
      if (answer.search) {
        const section = document.createElement('section');
        section.setAttribute('data-section', 'search');
        const a = document.createElement('a');
        a.href = answer.search;
        a.className = 'tw-block tw-py-1';
        a.textContent = btn.getAttribute('data-l-search')!.replace('%s', q);
        section.append(a);
        results!.append(section);
      }
      panel.setAttribute('data-q', q); // the render sentinel the tests wait for
    };

    const load = async () => {
      const q = input!.value;
      const params = new URLSearchParams({q, ids: rankedIds(visitKey).join(',')});
      let answer: Answer;
      try {
        const resp = await GET(`${window.config.appSubUrl}/-/switcher?${params}`);
        if (!resp.ok) return;
        answer = await resp.json() as Answer;
      } catch {
        return;
      }
      if (q !== input!.value) return; // a stale answer never overwrites a newer one
      render(q, answer);
    };

    const build = () => {
      input = document.createElement('input');
      input.type = 'text';
      input.className = 'tw-w-full tw-mb-2';
      input.autocomplete = 'off';
      input.setAttribute('aria-label', btn.getAttribute('data-l-filter')!);
      input.placeholder = btn.getAttribute('data-l-filter')!;
      input.addEventListener('input', () => {
        window.clearTimeout(timer);
        timer = window.setTimeout(load, debounceMs);
      });
      results = document.createElement('div');
      panel.append(input, results);
    };

    btn.addEventListener('click', () => {
      const open = btn.getAttribute('aria-expanded') !== 'true';
      if (open && !input) build();
      setOpen(open);
      if (open) {
        input!.focus();
        load();
      }
    });
    panel.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        setOpen(false);
        btn.focus();
      }
    });
    document.addEventListener('click', (e) => {
      if (btn.getAttribute('aria-expanded') === 'true' && !btn.contains(e.target as Node) && !panel.contains(e.target as Node)) setOpen(false);
    });
  });
}
