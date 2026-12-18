// OSC 52: programs like Claude Code copy by printing ESC ] 52 ; <targets> ; <base64> BEL.
// Copy only: a "?" query (read the clipboard back) is refused, since any program in a session
// could use it to read the user's clipboard.
export const MAX_BYTES = 1 << 20;

export function parseOsc52(data) {
  const i = typeof data === 'string' ? data.indexOf(';') : -1;
  if (i < 0) return { kind: 'invalid' };
  const payload = data.slice(i + 1);
  if (payload === '?') return { kind: 'query' };
  if (payload === '') return { kind: 'clear' };
  if (payload.length > Math.ceil(MAX_BYTES / 3) * 4) return { kind: 'too-large' };
  let bin;
  try {
    bin = atob(payload);
  } catch {
    return { kind: 'invalid' };
  }
  const text = new TextDecoder().decode(Uint8Array.from(bin, c => c.charCodeAt(0)));
  return { kind: 'copy', text };
}

// Writes the text when the pane is the one the user is working in. If the browser refuses
// (no recent click or key press), hands the text to `fallback` so the page can offer a button.
export async function handleOsc52(data, { focused, fallback = () => {}, clipboard = navigator.clipboard } = {}) {
  const r = parseOsc52(data);
  if (r.kind !== 'copy' || !focused) return r.kind === 'copy' ? 'ignored-unfocused' : r.kind;
  try {
    await clipboard.writeText(r.text);
    return 'copied';
  } catch {
    fallback(r.text);
    return 'fallback';
  }
}
