import {reviewShortcutUrl} from './review-shortcut.ts';

function press(init: KeyboardEventInit, target: HTMLElement = document.body) {
  let url: string | null = null;
  target.addEventListener('keydown', (e) => { url = reviewShortcutUrl(e); }, {once: true});
  target.dispatchEvent(new KeyboardEvent('keydown', {bubbles: true, cancelable: true, ...init}));
  return url;
}

test('Shift+R on the body gives the review-requested list', () => {
  expect(press({key: 'R', shiftKey: true})).toBe(`${window.config.appSubUrl}/pulls?type=review_requested`);
});

test('typing in a field, a modifier or a prevented default does nothing', () => {
  const input = document.body.appendChild(document.createElement('input'));
  expect(press({key: 'R', shiftKey: true}, input)).toBeNull();
  expect(press({key: 'R', shiftKey: true, ctrlKey: true})).toBeNull();
  expect(press({key: 'r'})).toBeNull();
  const t = document.body;
  let url: string | null = 'unset';
  t.addEventListener('keydown', (e) => { e.preventDefault(); url = reviewShortcutUrl(e); }, {once: true});
  t.dispatchEvent(new KeyboardEvent('keydown', {key: 'R', shiftKey: true, cancelable: true}));
  expect(url).toBeNull();
  input.remove();
});
