import {registerGlobalInitFunc} from '../../modules/observer.ts';

export type Segment = {text: string, conflict: boolean, ours: string, theirs: string};
export type Side = 'ours' | 'theirs' | null;

// the same rule as gitconflict.HasMarkerLine
export function hasMarkerLine(text: string): boolean {
  return /^(<{7}|>{7})( |\r|$)/m.test(text);
}

// the file with a side chosen for every block
export function compose(segments: Segment[], sides: Side[]): string {
  let block = 0;
  return segments.map((s) => {
    if (!s.conflict) return s.text;
    return sides[block++] === 'theirs' ? s.theirs : s.ours;
  }).join('');
}

// the text of the editor: chosen blocks as text, open blocks with markers, every marker at a line start
export function editorText(segments: Segment[], sides: Side[], source: string, target: string): string {
  const lineEnd = (s: string) => (s && !s.endsWith('\n') ? `${s}\n` : s);
  let block = 0;
  return segments.map((s) => {
    if (!s.conflict) return s.text;
    const side = sides[block++];
    if (side) return s[side];
    return `<<<<<<< ${source}\n${lineEnd(s.ours)}=======\n${lineEnd(s.theirs)}>>>>>>> ${target}\n`;
  }).join('');
}

export function base64Utf8(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}

function initFile(form: HTMLFormElement, file: HTMLElement, update: () => void) {
  const segments: Segment[] = JSON.parse(file.getAttribute('data-segments')!);
  const sides: Side[] = segments.filter((s) => s.conflict).map(() => null);
  const status = file.querySelector('.slithub-conflict-status')!;
  const view = file.querySelector('.slithub-conflict-view')!;
  const editor = file.querySelector('.slithub-conflict-editor')!;
  const textarea = file.querySelector('textarea')!;
  const markersLeft = file.querySelector('.slithub-conflict-markers-left')!;
  const content = file.querySelector<HTMLInputElement>('input[name=content]')!;

  // text is null while the file is unresolved
  const setState = (label: string, text: string | null) => {
    status.textContent = label;
    content.value = text === null ? '' : base64Utf8(text);
    file.toggleAttribute('data-resolved', text !== null);
    update();
  };

  for (const [index, block] of Array.from(file.querySelectorAll('.slithub-conflict-block')).entries()) {
    for (const button of block.querySelectorAll('button[data-side]')) {
      button.addEventListener('click', () => {
        const side = button.getAttribute('data-side') as 'ours' | 'theirs';
        sides[index] = side;
        const label = document.createElement('strong');
        label.textContent = form.getAttribute(`data-text-chose-${side}`);
        const chosen = document.createElement('pre');
        chosen.className = 'slithub-conflict-chosen';
        chosen.textContent = segments.filter((s) => s.conflict)[index][side];
        block.replaceChildren(label, chosen);
        const left = sides.filter((s) => !s).length;
        if (left) {
          setState(form.getAttribute('data-text-left')!.replace('%d', String(left)), null);
        } else {
          setState(form.getAttribute('data-text-done')!, compose(segments, sides));
        }
      });
    }
  }

  const editing = () => {
    markersLeft.classList.add('tw-hidden');
    setState(form.getAttribute('data-text-editing')!, null);
  };
  file.querySelector('.slithub-conflict-edit')!.addEventListener('click', () => {
    if (!editor.classList.contains('tw-hidden')) return; // keep what was typed
    textarea.value = editorText(segments, sides, form.getAttribute('data-source-branch')!, form.getAttribute('data-target-branch')!);
    view.classList.add('tw-hidden');
    editor.classList.remove('tw-hidden');
    editing();
  });
  textarea.addEventListener('input', editing);
  file.querySelector('.slithub-conflict-mark')!.addEventListener('click', () => {
    if (hasMarkerLine(textarea.value)) {
      markersLeft.classList.remove('tw-hidden');
      return;
    }
    markersLeft.classList.add('tw-hidden');
    setState(form.getAttribute('data-text-done')!, textarea.value);
  });
}

export function initSlithubConflictResolver() {
  registerGlobalInitFunc('initSlithubConflictResolver', (form: HTMLFormElement) => {
    const files = Array.from(form.querySelectorAll<HTMLElement>('.slithub-conflict-file'));
    const commit = form.querySelector<HTMLButtonElement>('.slithub-conflict-commit')!;
    const update = () => {
      commit.disabled = !files.every((file) => file.hasAttribute('data-resolved'));
    };
    for (const file of files) initFile(form, file, update);
  });
}
