// Text from the Macs is shown exactly as it is, never as HTML. Characters that are invisible, or that change
// the direction of the text around them, are shown as codes, so they can't hide or reorder what an admin
// approves. Look-alike letters from other alphabets aren't caught.
const HIDDEN = /(?![\n\t ])[\p{Cc}\p{Cf}\p{Zs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\u2800\u115f\u1160\u3164\uffa0]/gu;

export function visible(text) {
  return String(text ?? '').replace(HIDDEN, c => `⟨U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}⟩`);
}

export function hasHidden(text) {
  return String(text ?? '').search(HIDDEN) >= 0;
}
