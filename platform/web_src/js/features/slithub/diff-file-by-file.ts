import type {DiffTreeEntry} from '../../modules/diff-file.ts';

// In one-file mode only one file box is on the page, so a click in the file tree on another file loads that file
// (BR-CR-02-005). Returns true when it started that navigation; false leaves the base tree navigation alone.
export function slithubFileByFileNavigate(hash: string, go: (url: URL) => void = (url) => window.location.assign(url)): boolean {
  if (document.querySelector('#slithub-file-by-file')?.getAttribute('data-on') !== 'true') return false;
  const nameHash = hash.replace(/^#diff-/, '');
  if (document.getElementById(`diff-${nameHash}`)) return false; // the file is on the page: the base scroll does it
  const find = (item: DiffTreeEntry): DiffTreeEntry | undefined => item.NameHash === nameHash ? item : item.Children?.map(find).find(Boolean);
  const root = window.config.pageData.DiffFileTree?.TreeRoot;
  const file = root && find(root);
  if (!file) return false;
  const url = new URL(window.location.href);
  url.searchParams.set('skip-to', file.FullName);
  url.hash = hash;
  go(url);
  return true;
}
