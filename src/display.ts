/**
 * Text for the approval prompt. Invisible and direction-changing characters, and line breaks
 * that did not come from the guard, are shown as escapes so a person sees what is really there.
 */
const escape = (ch: string): string =>
  Array.from({ length: ch.length }, (_, i) => `\\u${ch.charCodeAt(i).toString(16).padStart(4, '0')}`).join('');

/** For a value that must stay on one line: a name or a reason. */
export const oneLine = (text: string): string => text.replace(/[\p{C}\u2028\u2029]/gu, escape);

/** For pretty-printed JSON, where "\n" separates lines and every newline inside a string is already escaped. */
export const visibleJson = (value: unknown): string =>
  JSON.stringify(value, null, 2).replace(/[^\P{C}\n]|[\u2028\u2029]/gu, escape);
