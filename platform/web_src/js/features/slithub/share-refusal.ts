import {isElemVisible} from '../../utils/dom.ts';

const refusalDialogs = new WeakMap<HTMLElement, HTMLElement>();

function getRefusalDialog(target: HTMLElement, dimmer: HTMLElement | null): HTMLElement | undefined {
  const dialog = refusalDialogs.get(target);
  return dimmer?.isConnected && dimmer.matches('.ui.dimmer.active') &&
    dimmer.querySelector(':scope > .modal.active') === dialog ? dialog : undefined;
}

function focusRefusalSubmit(e: MouseEvent): void {
  const close = e.currentTarget as HTMLElement;
  const dimmer = close.closest('.toastify')?.parentElement ?? null;
  getRefusalDialog(close, dimmer)?.querySelector<HTMLElement>('button[type="submit"]')?.focus();
}

// Fomantic does not keep Tab inside a dialog. The refusal toast lies beside the dialog in the dimmer, so one cycle
// covers both. Only the two ends are handled, the order between them is the browser's.
function keepTabInDialog(e: KeyboardEvent): void {
  if (e.key !== 'Tab') return;
  const dimmer = e.currentTarget as HTMLElement;
  const dialog = getRefusalDialog(dimmer, dimmer);
  if (!dialog) return;

  const stops = [...dimmer.querySelectorAll<HTMLElement>('a[href], button, input, select, textarea, [tabindex]')].filter((el) => {
    const toast = el.closest('.toastify');
    if (toast ? !toast.classList.contains('on') : !dialog.contains(el)) return false;
    // Tab goes to the checked radio of a group only
    if (el instanceof HTMLInputElement && el.type === 'radio' && !el.checked &&
      dialog.querySelector(`input[type="radio"][name="${CSS.escape(el.name)}"]:checked`)) return false;
    return el.tabIndex >= 0 && !el.matches(':disabled') && isElemVisible(el);
  });
  const [end, other] = e.shiftKey ? [stops[0], stops.at(-1)] : [stops.at(-1), stops[0]];
  if (document.activeElement !== end) return;
  e.preventDefault();
  other!.focus();
}

// BR-ORG-02-027: the refusal toast sits outside the open dialog, so focus moves to it. It is found by its own message
// (the duplicate key of toast.ts), so a repeat, which only counts up, or an older refusal of another kind is not mixed up.
// Dismissing it removes the focused button, so focus goes back to the submit button of the dialog that stays open.
export function focusShareRefusal(errorMessage: string): void {
  if (!errorMessage.includes('data-slithub-refusal')) return;
  const parent = document.querySelector<HTMLElement>('.ui.dimmer.active') ?? document.body;
  const toast = parent.querySelector(`:scope > .toastify.on[data-toast-unique-key="${CSS.escape(`error-${errorMessage}`)}"]`);
  toast?.querySelector<HTMLElement>('[data-slithub-resolve], .toast-close')?.focus();
  const dialog = parent.querySelector<HTMLElement>(':scope > .modal.active');
  const close = toast?.querySelector<HTMLElement>('.toast-close');
  if (!dialog || !close) return;
  refusalDialogs.set(parent, dialog);
  refusalDialogs.set(close, dialog);
  // Stable callbacks let addEventListener deduplicate repeated refusals.
  parent.addEventListener('keydown', keepTabInDialog);
  close.addEventListener('click', focusRefusalSubmit);
}

// BR-ORG-02-027: a toast stays in the page while it fades out. From the start of the hide, by Dismiss, by the next
// request or by closing the dialog, no control of a refusal can take focus. Other toasts are left alone (A-276).
export function retireShareRefusal(toast: Element): void {
  if (toast.querySelector('[data-slithub-refusal]')) (toast as HTMLElement).inert = true;
}

// BR-ORG-02-027: a refused plain form loads a full page. Its message takes the focus, named by its own text, so a screen
// reader reads it and Tab goes on to its link. The sanitizer of the message drops data attributes and keeps the id.
export function focusFlashShareRefusal(): void {
  const refusal = document.querySelector('.flash-message #slithub-share-refusal');
  const message = refusal?.closest<HTMLElement>('.flash-message');
  if (!refusal || !message) return;
  message.setAttribute('role', 'group');
  message.setAttribute('aria-labelledby', refusal.id);
  message.tabIndex = -1;
  message.focus();
}
