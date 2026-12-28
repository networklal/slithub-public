// Line ranges and file comments of code reviews (contract W18-CR03a D5, D6).
import {GET} from '../../modules/fetch.ts';
import {registerGlobalInitFunc} from '../../modules/observer.ts';
import {showErrorToast} from '../../modules/toast.ts';
import {errorMessage} from '../../modules/errors.ts';
import {addDelegatedEventListener, createElementFromHTML} from '../../utils/dom.ts';
import {initComboMarkdownEditor} from '../comp/ComboMarkdownEditor.ts';

type Side = 'left' | 'right';

export function orderRange(a: number, b: number): [number, number] {
  return a <= b ? [a, b] : [b, a];
}

const numberCell = (side: Side) => side === 'left' ? 'td.lines-num-old' : 'td.lines-num-new';
const field = (form: Element, name: string) => form.querySelector<HTMLInputElement>(`input[name="${name}"]`)!;
const formSide = (form: Element): Side => field(form, 'side').value === 'previous' ? 'left' : 'right';

/** Shows the range of the two inputs; the upstream "line" field carries its last line. */
function showRange(range: HTMLElement) {
  const from = Number(range.querySelector<HTMLInputElement>('.slithub-range-start')!.value);
  const to = Number(range.querySelector<HTMLInputElement>('.slithub-range-end')!.value);
  if (!(from > 0 && to > 0)) return;
  const [start, end] = orderRange(from, to);
  const text = start === end ?
    range.getAttribute('data-text-single')!.replace('%d', String(end)) :
    range.getAttribute('data-text-range')!.replace('%d', String(start)).replace('%d', String(end));
  range.querySelector('.slithub-range-label')!.textContent = text;
  const form = range.closest('form')!;
  field(form, 'line').value = String(end);
  const table = form.closest('table.chroma');
  if (!table) return;
  clearHighlight(table);
  for (const cell of table.querySelectorAll(numberCell(formSide(form)))) {
    const n = Number(cell.getAttribute('data-line-num'));
    if (start !== end && n >= start && n <= end) cell.closest('tr')!.classList.add('slithub-range-selected');
  }
}

/** The text of the new lines start to end as the diff shows them; null when one is not in the page. */
export function selectedLines(table: ParentNode, start: number, end: number): string[] | null {
  const lines: string[] = [];
  for (let n = start; n <= end; n++) {
    // in the split view the row's first code cell is the old side: take the one that follows the new line number
    let cell = table.querySelector(`td.lines-num-new[data-line-num="${n}"]`);
    while (cell && !cell.matches('td.lines-code')) cell = cell.nextElementSibling;
    if (!cell) return null;
    lines.push((cell.querySelector('code.code-inner')?.textContent ?? '').replace(/\r?\n$|\r$/, ''));
  }
  return lines;
}

/** A suggestion block whose fence is longer than any backtick run that starts a line. */
export function suggestionBlock(lines: string[]): string {
  const longest = Math.max(2, ...lines.map((line) => /^ *(`*)/.exec(line)![1].length));
  const fence = '`'.repeat(longest + 1);
  return [`${fence}suggestion`, ...lines, fence].join('\n');
}

function clearHighlight(table: Element | null) {
  for (const row of table?.querySelectorAll('tr.slithub-range-selected') ?? []) row.classList.remove('slithub-range-selected');
}

function insertSuggestion(button: HTMLElement) {
  const form = button.closest('form')!;
  const range = form.querySelector<HTMLElement>('.slithub-range')!;
  const [start, end] = orderRange(
    Number(range.querySelector<HTMLInputElement>('.slithub-range-start')!.value),
    Number(range.querySelector<HTMLInputElement>('.slithub-range-end')!.value),
  );
  const lines = selectedLines(form.closest('table.chroma')!, start, end);
  range.querySelector('.slithub-suggest-hint')!.textContent = lines ? '' : range.getAttribute('data-text-expand');
  if (!lines) return;
  const textarea = form.querySelector('textarea')!;
  const before = textarea.value.slice(0, textarea.selectionStart);
  const after = textarea.value.slice(textarea.selectionEnd);
  const block = `${before && !before.endsWith('\n') ? '\n' : ''}${suggestionBlock(lines)}${after && !after.startsWith('\n') ? '\n' : ''}`;
  textarea.setRangeText(block, textarea.selectionStart, textarea.selectionEnd, 'end');
  textarea.dispatchEvent(new Event('input', {bubbles: true}));
  textarea.focus();
}

function setRange(range: HTMLElement, a: number, b: number) {
  const [start, end] = orderRange(a, b);
  range.querySelector<HTMLInputElement>('.slithub-range-start')!.value = String(start);
  range.querySelector<HTMLInputElement>('.slithub-range-end')!.value = String(end);
  showRange(range);
}

export function initSlithubReviewComments() {
  // a drag from a "+" button to another row: applied when the form of the pressed row is inserted
  let drag: {button: HTMLElement, side: Side} | null = null;
  let pending: {row: Element, side: Side, to: number} | null = null;

  registerGlobalInitFunc<HTMLElement>('initSlithubReviewRange', (range) => {
    const form = range.closest('form')!;
    const line = Number(field(form, 'line').value);
    if (!line) return;
    range.setAttribute('data-open-line', String(line));
    // a suggestion replaces lines of the new version only
    if (formSide(form) === 'left') form.querySelector('.slithub-suggest')?.remove();
    const row = form.closest('tr')?.previousElementSibling;
    const dragged = pending && pending.row === row && pending.side === formSide(form) ? pending.to : line;
    if (dragged !== line) pending = null;
    setRange(range, line, dragged);
    range.addEventListener('input', () => showRange(range));
    range.addEventListener('change', () => { // "From" above "To" is swapped once typing ends
      const from = Number(range.querySelector<HTMLInputElement>('.slithub-range-start')!.value);
      const to = Number(range.querySelector<HTMLInputElement>('.slithub-range-end')!.value);
      setRange(range, from > 0 ? from : line, to > 0 ? to : line); // an emptied input means the line opened on
    });
  });

  document.addEventListener('click', (e) => {
    if (!e.shiftKey) return;
    const cell = (e.target as Element).closest('td.lines-num-new, td.lines-num-old');
    const n = Number(cell?.getAttribute('data-line-num'));
    if (!cell || !n) return;
    const side: Side = cell.matches('.lines-num-old') ? 'left' : 'right';
    const ranges = cell.closest('table.chroma')?.querySelectorAll<HTMLElement>('.slithub-range') ?? [];
    const range = Array.from(ranges).findLast((r) => formSide(r.closest('form')!) === side);
    if (!range) return;
    e.preventDefault();
    e.stopPropagation();
    setRange(range, Number(range.getAttribute('data-open-line')), n);
  }, true);

  addDelegatedEventListener(document, 'pointerdown', '.add-code-comment', (button, e) => {
    e.preventDefault(); // no text selection while dragging
    drag = {button, side: button.getAttribute('data-side') === 'left' ? 'left' : 'right'};
  });
  document.addEventListener('pointerup', (e) => {
    if (!drag) return;
    const {button, side} = drag;
    drag = null;
    const from = button.closest('tr')!;
    const to = (e.target as Element).closest?.('tr');
    if (!to || to === from || to.closest('table') !== from.closest('table')) return;
    const n = Number(to.querySelector(numberCell(side))?.getAttribute('data-line-num'));
    if (!n) return;
    const open = from.nextElementSibling?.matches('tr.add-comment') ?
      from.nextElementSibling.querySelector<HTMLElement>(`.add-comment-${side} .slithub-range`) : null;
    if (open) {
      setRange(open, Number(open.getAttribute('data-open-line')), n);
      return;
    }
    pending = {row: from, side, to: n};
    button.click();
  });

  // the highlight ends with its form; capture phase: the upstream handlers remove the form
  for (const [type, selector] of [['click', '.cancel-code-comment'], ['submit', 'form:has(.slithub-range)']]) {
    document.addEventListener(type, (e) => {
      const el = (e.target as Element).closest(selector);
      if (el) clearHighlight(el.closest('table.chroma'));
    }, true);
  }

  addDelegatedEventListener(document, 'click', '.slithub-suggest', (button) => insertSuggestion(button));
  addDelegatedEventListener(document, 'click', '.slithub-suggestion-apply', (button) => {
    const commit = button.closest('.slithub-suggestion')!.querySelector('form.slithub-suggestion-commit')!;
    commit.classList.remove('tw-hidden');
    commit.querySelector<HTMLInputElement>('input[name="message"]')!.focus();
  });

  addDelegatedEventListener(document, 'click', '.slithub-file-comment', async (button) => {
    const container = button.closest('.diff-file-box')!.querySelector<HTMLElement>('.slithub-file-comments')!;
    const open = container.querySelector('form[action$="/files/reviews/comments"]:not(:has(input[name="reply"]))');
    if (open) {
      open.querySelector('textarea')?.focus();
      return;
    }
    if (button.classList.contains('is-loading')) return;
    button.classList.add('is-loading');
    try {
      const response = await GET(button.getAttribute('data-new-comment-url')!);
      if (!response.ok) throw new Error(response.statusText);
      const holder = createElementFromHTML(await response.text());
      const form = holder.querySelector('form')!;
      const existing = container.querySelector(':scope > .conversation-holder');
      if (existing) {
        existing.append(...holder.children);
      } else {
        container.append(holder);
      }
      field(form, 'line').value = '0';
      field(form, 'side').value = 'proposed';
      field(form, 'path').value = button.getAttribute('data-path')!;
      for (const el of form.querySelectorAll('.slithub-range, .slithub-suggest')) el.remove();
      const editor = await initComboMarkdownEditor(form.querySelector<HTMLElement>('.combo-markdown-editor')!);
      editor.focus();
    } catch (error) {
      showErrorToast(errorMessage(error));
    } finally {
      button.classList.remove('is-loading');
    }
  });
}
