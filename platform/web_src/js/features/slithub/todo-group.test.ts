import {applyTodoGrouping} from './todo-group.ts';

function table(repos: string[]): HTMLElement {
  const t = document.createElement('div');
  t.innerHTML = repos.map((r, i) => `<div class="notifications-item" data-repo="${r}" id="n${i}"></div>`).join('');
  return t;
}

test('grouping collects the rows of one repository and ungrouping restores the order', () => {
  const t = table(['a/x', 'b/y', 'a/x']);
  applyTodoGrouping(t, true);
  expect(t.querySelectorAll('.slithub-todo-group').length).toBe(2);
  expect(t.querySelectorAll('.slithub-todo-group[data-repo="a/x"] .notifications-item').length).toBe(2);
  applyTodoGrouping(t, false);
  expect(t.querySelectorAll('.slithub-todo-group').length).toBe(0);
  expect(Array.from(t.querySelectorAll('.notifications-item')).map((e) => e.id)).toEqual(['n0', 'n1', 'n2']);
});
