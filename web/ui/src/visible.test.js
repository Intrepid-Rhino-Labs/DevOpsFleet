import { describe, expect, it } from 'vitest';
import { hasHidden, visible } from './visible.js';

describe('visible', () => {
  it('shows hidden and direction-changing characters as codes', () => {
    expect(visible('rm -rf /tmp/x‮#gpj.exe')).toBe('rm -rf /tmp/x⟨U+202E⟩#gpj.exe');
    expect(visible('a​b c﻿d⁦e')).toBe('a⟨U+200B⟩b⟨U+00A0⟩c⟨U+FEFF⟩d⟨U+2066⟩e');
    expect(visible('tag\u{e0041}')).toBe('tag⟨U+E0041⟩');
    expect(visible('bell\u0007')).toBe('bell⟨U+0007⟩');
    expect(visible('a\u034fb\u2800c\u3164d')).toBe('a⟨U+034F⟩b⟨U+2800⟩c⟨U+3164⟩d');
  });

  it('leaves ordinary text alone, including new lines and tabs', () => {
    const plain = 'restrict,command="/usr/bin/python3 -I ~/offload/entry.py" ssh-ed25519 AAAA\n\tnext <b>&amp;';
    expect(visible(plain)).toBe(plain);
    expect(hasHidden(plain)).toBe(false);
    expect(hasHidden('x‮y')).toBe(true);
    expect(visible(null)).toBe('');
  });
});
