import {userEvent} from 'vitest/browser';
import {hideToastsAll, showErrorToast} from '../../modules/toast.ts';
import {focusFlashShareRefusal, focusShareRefusal} from './share-refusal.ts';

const refusal = (name: string) => `<strong data-slithub-refusal>${name}</strong> <a data-slithub-resolve href="#${name}">${name}</a>`;

test('the toast close button has a name', () => {
  const toast = showErrorToast('named', {duration: -1})!;
  expect(toast.toastElement!.querySelector('.toast-close')!.getAttribute('aria-label')).toBe('Dismiss');
});

test('focus goes to the refusal just answered, also when it repeats', () => {
  for (const name of ['one', 'two', 'one']) {
    showErrorToast(refusal(name), {useHtmlBody: true, duration: -1});
    focusShareRefusal(refusal(name));
    expect(document.activeElement!.getAttribute('href')).toBe(`#${name}`);
  }
});

test('dismissing the refusal returns focus to the submit button of the open dialog, and only the refusal does', () => {
  document.body.innerHTML = '<div class="ui dimmer active"><div class="ui modal active"><form><button type="button">No</button><button type="submit">Yes</button></form></div></div>';
  const submit = document.querySelector<HTMLButtonElement>('[type="submit"]')!;
  const dismiss = (toast: ReturnType<typeof showErrorToast>) => {
    const close = toast!.toastElement!.querySelector<HTMLButtonElement>('.toast-close')!;
    close.focus();
    close.click();
  };

  dismiss(showErrorToast('another error', {duration: -1}));
  expect(document.activeElement).not.toBe(submit);

  const toast = showErrorToast(refusal('dialog'), {useHtmlBody: true, duration: -1});
  focusShareRefusal(refusal('dialog'));
  focusShareRefusal(refusal('dialog'));
  dismiss(toast);
  expect(document.activeElement).toBe(submit);
  document.body.replaceChildren();
});

test.each(['before', 'after'])('Tab and Shift+Tab stay in the dialog with its refusal toast %s the dialog, before and after Dismiss', (order) => {
  document.body.innerHTML = '<div class="ui dimmer active"><div class="ui modal active"><form>' +
    '<input type="radio" name="v" value="1"><input type="radio" name="v" value="2" checked><input class="tw-hidden">' +
    '<button type="button">No</button><button type="submit">Yes</button></form></div></div>';
  const q = (selector: string) => document.querySelector<HTMLElement>(selector)!;
  const press = (from: HTMLElement, shiftKey = false) => {
    from.focus();
    const event = new KeyboardEvent('keydown', {key: 'Tab', shiftKey, bubbles: true, cancelable: true});
    from.dispatchEvent(event);
    return event.defaultPrevented;
  };
  const toast = showErrorToast(refusal('cycle'), {useHtmlBody: true, duration: -1})!.toastElement!;
  const dimmer = q('.ui.dimmer.active'), dialog = q('.ui.modal.active');
  // Toastify prepends by default. Move the same toast to exercise the other DOM order.
  if (order === 'after') dialog.after(toast);
  expect(dimmer.firstElementChild).toBe(order === 'before' ? toast : dialog);
  expect(dimmer.lastElementChild).toBe(order === 'before' ? dialog : toast);
  focusShareRefusal(refusal('cycle'));
  const first = q('[value="2"]'), submit = q('[type="submit"]');
  const link = toast.querySelector<HTMLElement>('[data-slithub-resolve]')!;
  const close = toast.querySelector<HTMLElement>('.toast-close')!;

  if (order === 'before') {
    expect(press(close)).toBe(false); // native Tab goes into the dialog
    expect(press(first, true)).toBe(false); // native Shift+Tab goes to Dismiss
    expect(press(submit)).toBe(true);
    expect(document.activeElement).toBe(link);
    expect(press(link, true)).toBe(true);
    expect(document.activeElement).toBe(submit);
  } else {
    expect(press(submit)).toBe(false); // native Tab goes on to the toast
    expect(press(close)).toBe(true);
    expect(document.activeElement).toBe(first);
    expect(press(first, true)).toBe(true);
    expect(document.activeElement).toBe(close);
  }

  close.focus();
  close.click(); // the toast fades out and is no stop any more
  expect(document.activeElement).toBe(submit);
  expect(press(submit)).toBe(true);
  expect(document.activeElement).toBe(first);
  expect(press(first, true)).toBe(true);
  expect(document.activeElement).toBe(submit);
  document.body.replaceChildren();
});

test('an immediate repeat and a keyboard dismissal leave no stop in the refusal that fades out', async () => {
  document.body.innerHTML = '<div class="ui dimmer active"><div class="ui modal active"><form>' +
    '<input name="confirm"><button type="submit">Yes</button></form></div></div>';
  const name = document.querySelector<HTMLElement>('input')!, submit = document.querySelector<HTMLElement>('[type="submit"]')!;
  const refuse = () => {
    const toast = showErrorToast(refusal('again'), {useHtmlBody: true, duration: -1})!.toastElement as HTMLElement;
    focusShareRefusal(refusal('again'));
    return {toast, link: toast.querySelector<HTMLElement>('a')!, close: toast.querySelector<HTMLElement>('.toast-close')!};
  };
  const expectNoStop = ({toast, link, close}: ReturnType<typeof refuse>) => {
    expect(toast.inert).toBe(true);
    const focused = document.activeElement;
    for (const el of [link, close]) {
      el.focus();
      expect(document.activeElement).toBe(focused);
    }
  };
  const expectCycle = async (stops: HTMLElement[]) => {
    for (const shift of [false, true]) {
      stops[0].focus();
      for (const next of shift ? [...stops].reverse() : [...stops.slice(1), stops[0]]) {
        await userEvent.tab({shift});
        expect(document.activeElement).toBe(next);
      }
    }
  };

  const stale = refuse();
  submit.focus();
  hideToastsAll(); // the next request starts
  expect(stale.toast.isConnected).toBe(true); // it still fades out
  expectNoStop(stale);
  const repeat = refuse();
  expect(document.activeElement).toBe(repeat.link);
  await expectCycle([repeat.link, repeat.close, name, submit]);

  let current = repeat;
  for (const key of ['{Enter}', ' ']) {
    current.close.focus();
    await userEvent.keyboard(key);
    expect(document.activeElement).toBe(submit);
    expectNoStop(current);
    await expectCycle([name, submit]);
    current = refuse();
  }
  document.body.replaceChildren();
});

test('only a refusal is taken out of reach when it hides', () => {
  const other = showErrorToast('another error', {duration: -1})!.toastElement as HTMLElement;
  const stale = showErrorToast(refusal('hide'), {useHtmlBody: true, duration: -1})!.toastElement as HTMLElement;
  expect([other.inert, stale.inert]).toEqual([false, false]);
  hideToastsAll();
  expect([other.inert, stale.inert]).toEqual([false, true]);
});

test('the refusal on a full page takes the focus with its own text as name, another message does not', () => {
  document.body.innerHTML = '<div class="ui negative message flash-message flash-error"><div>another error</div></div>';
  const message = document.querySelector<HTMLElement>('.flash-message')!;
  focusFlashShareRefusal();
  expect(document.activeElement).toBe(document.body);
  expect(message.hasAttribute('tabindex')).toBe(false);

  // what the sanitizer leaves of the message (TestShareRefusedFlash)
  message.innerHTML = '<div><span id="slithub-share-refusal"><strong>Refused</strong><br><a href="/groups" rel="nofollow">Open</a></span></div>';
  focusFlashShareRefusal();
  expect(document.activeElement).toBe(message);
  expect(message.getAttribute('role')).toBe('group');
  expect(message.getAttribute('aria-labelledby')).toBe('slithub-share-refusal');
  document.body.replaceChildren();
});
