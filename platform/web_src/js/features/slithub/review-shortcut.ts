// Shift+R opens the review-requested list (BR-CR-03-018). Ignored while typing and with Ctrl, Alt or Meta (WCAG 2.1.4).
export function reviewShortcutUrl(e: KeyboardEvent): string | null {
  if (e.key !== 'R' || !e.shiftKey || e.ctrlKey || e.altKey || e.metaKey || e.defaultPrevented) return null;
  const t = e.target as HTMLElement | null;
  if (t && (t.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(t.tagName))) return null;
  return `${window.config.appSubUrl}/pulls?type=review_requested`;
}

export function initSlithubReviewShortcut() {
  document.addEventListener('keydown', (e) => {
    const url = reviewShortcutUrl(e);
    if (url) window.location.href = url;
  });
}
