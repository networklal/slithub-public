// slithub: BR-IAM-02-006
// After a refused save of an authentication source: the message becomes an alert, describes the fields it names and
// gets the focus (contract S45b D15). The rule texts start with the field name.
export function announceAuthRefusal(): void {
  const message = document.querySelector<HTMLElement>('.flash-message.flash-error');
  if (!message) return;
  message.id = 'slithub-auth-error';
  message.setAttribute('role', 'alert');
  message.tabIndex = -1;

  const text = (message.textContent ?? '').trim();
  const rule = /^(tls_\w+|timeout): rule (\w+)/.exec(text);
  const names = rule ? [rule[1] === 'timeout' ? 'ldap_timeout' : rule[1]] : [];
  if (rule?.[2] === 'order') names.push('tls_max_version');
  // both pair errors name the certificate and the key together, whichever field the message starts with
  if (rule?.[2] === 'pair') names.push(rule[1] === 'tls_client_key_file' ? 'tls_client_cert_file' : 'tls_client_key_file');
  const fields = [
    ...names.flatMap((name) => Array.from(document.querySelectorAll(`form [name="${name}"]`))),
    ...document.querySelectorAll('form .field.error input:not([type="hidden"])'),
  ];
  for (const field of fields) {
    field.setAttribute('aria-describedby', message.id);
    field.setAttribute('aria-invalid', 'true');
  }
  message.focus();
}
