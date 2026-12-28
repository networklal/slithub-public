import {slithubFileByFileNavigate} from './diff-file-by-file.ts';

const entry = (FullName: string, NameHash: string, Children: any = null) => ({FullName, NameHash, Children});

function setup(on: string | null) {
  document.body.innerHTML = on === null ? '' : `<span id="slithub-file-by-file" data-on="${on}"></span>`;
  window.config.pageData.DiffFileTree = {TreeRoot: entry('', '', [entry('dir', 'd0', [entry('dir/b.txt', 'bbb')]), entry('a.txt', 'aaa')])} as any;
}

test('mode off or marker absent: no navigation, base tree behaviour stays', () => {
  const go = vi.fn();
  for (const on of ['false', null]) {
    setup(on);
    expect(slithubFileByFileNavigate('#diff-aaa', go)).toBe(false);
  }
  expect(go).not.toHaveBeenCalled();
});

test('mode on: a known file hash sets skip-to to the file full name, also in a folder', () => {
  setup('true');
  const go = vi.fn();
  expect(slithubFileByFileNavigate('#diff-bbb', go)).toBe(true);
  const url: URL = go.mock.calls[0][0];
  expect(url.searchParams.get('skip-to')).toBe('dir/b.txt');
  expect(url.hash).toBe('#diff-bbb');
});

test('mode on: an unknown hash returns false', () => {
  setup('true');
  const go = vi.fn();
  expect(slithubFileByFileNavigate('#diff-zzz', go)).toBe(false);
  expect(go).not.toHaveBeenCalled();
});

test('mode on: a file box on the page is left to the base scroll', () => {
  setup('true');
  document.body.insertAdjacentHTML('beforeend', '<div id="diff-aaa"></div>');
  const go = vi.fn();
  expect(slithubFileByFileNavigate('#diff-aaa', go)).toBe(false);
  expect(go).not.toHaveBeenCalled();
});
