import {base64Utf8, compose, editorText, hasMarkerLine} from './conflict-resolver.ts';
import type {Segment} from './conflict-resolver.ts';

const text = (t: string): Segment => ({text: t, conflict: false, ours: '', theirs: ''});
const block = (ours: string, theirs: string): Segment => ({text: '', conflict: true, ours, theirs});

test('compose takes the chosen side of each block', () => {
  const segments = [text('a\n'), block('o1\n', 't1\n'), text('m\n'), block('o2\n', 't2\n')];
  expect(compose(segments, ['ours', 'ours'])).toBe('a\no1\nm\no2\n');
  expect(compose(segments, ['theirs', 'theirs'])).toBe('a\nt1\nm\nt2\n');
  expect(compose(segments, ['ours', 'theirs'])).toBe('a\no1\nm\nt2\n');
});

test('editor text writes open blocks with markers at line starts', () => {
  const segments = [text('a\n'), block('o', 't')];
  expect(editorText(segments, [null], 'feat', 'main')).toBe('a\n<<<<<<< feat\no\n=======\nt\n>>>>>>> main\n');
  expect(compose(segments, ['theirs'])).toBe('a\nt');
  expect(editorText(segments, ['ours'], 'feat', 'main')).toBe('a\no');
});

test('marker lines', () => {
  for (const s of ['<<<<<<<', 'a\n<<<<<<< x', '>>>>>>>\r\n']) expect(hasMarkerLine(s)).toBe(true);
  for (const s of ['<<<<<<<<', ' <<<<<<<', '=======']) expect(hasMarkerLine(s)).toBe(false);
});

test('base64 of UTF-8 text', () => {
  const s = 'héllo\r\n€ 𝄞\n'.repeat(10000);
  expect(base64Utf8(s)).toBe(Buffer.from(s, 'utf8').toString('base64'));
});
