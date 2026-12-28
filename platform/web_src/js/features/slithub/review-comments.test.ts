import {orderRange, selectedLines, suggestionBlock} from './review-comments.ts';

test('the range of two line numbers in either order', () => {
  expect(orderRange(3, 5)).toEqual([3, 5]);
  expect(orderRange(5, 3)).toEqual([3, 5]);
  expect(orderRange(4, 4)).toEqual([4, 4]);
});

function table(rows: string): HTMLElement {
  const t = document.createElement('table');
  t.innerHTML = `<tbody>${rows}</tbody>`;
  return t;
}
const code = (text: string) => `<td class="lines-code"><code class="code-inner">${text}</code></td>`;
const num = (side: string, n: number) => `<td class="lines-num lines-num-${side}" data-line-num="${n}"></td>`;

test('the new text is taken in the unified and in the split view; a missing line gives none', () => {
  const unified = table(`<tr>${num('old', 1)}${num('new', 1)}<td class="lines-escape"></td>${code('one\r\n')}</tr>`);
  expect(selectedLines(unified, 1, 1)).toEqual(['one']);
  const split = table(`<tr>${num('old', 1)}${code('old')}${num('new', 1)}<td class="lines-escape"></td>${code('new')}</tr>`);
  expect(selectedLines(split, 1, 1)).toEqual(['new']);
  expect(selectedLines(split, 1, 2)).toBeNull();
});

test('the fence is one backtick longer than any run that starts a line', () => {
  expect(suggestionBlock(['a', 'b'])).toBe('```suggestion\na\nb\n```');
  expect(suggestionBlock(['```', '  ````'])).toBe('`````suggestion\n```\n  ````\n`````');
});
