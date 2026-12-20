import { describe, expect, it } from 'vitest';
import { newer, updateLine } from './updateLine.js';

const mac = extra => ({ id: 'a', online: true, version: '0.2.9', latest: '0.2.9', update_waiting: '', update_request: null, ...extra });

describe('newer', () => {
  it('compares each part as a number', () => {
    expect(newer('0.2.10', '0.2.9')).toBe(true);
    expect(newer('0.10.0', '0.9.99')).toBe(true);
    expect(newer('0.2.9', '0.2.9')).toBe(false);
    expect(newer('0.2.8', '0.2.9')).toBe(false);
    expect(newer('latest', '0.2.9')).toBe(false);
    expect(newer(null, '0.2.9')).toBe(false);
  });
});

describe('updateLine', () => {
  it('a current Mac shows its version only', () => {
    expect(updateLine(mac())).toEqual({ text: 'Fleet 0.2.9', tone: 'muted', offer: null });
  });
  it('a Mac behind the release offers it, unless offline', () => {
    expect(updateLine(mac({ latest: '0.2.10' })).offer).toBe('0.2.10');
    expect(updateLine(mac({ latest: '0.2.10', online: false })).offer).toBe(null);
    expect(updateLine(mac({ latest: null })).offer).toBe(null);
  });
  it('an old agent says to update on the Mac', () => {
    expect(updateLine(mac({ version: null })).text).toBe('Fleet 0.2.8 or older: update it on the Mac');
    expect(updateLine(mac({ version: null, online: false }))).toBe(null);
    expect(updateLine({ id: 'a', online: true, may: [] })).toBe(null); // not told, so nothing is claimed
  });
  it("says when the relay asked by itself", () => {
    const req = { id: 'r', version: '0.2.10', by: 'relay (auto update)', result: null };
    expect(updateLine(mac({ latest: '0.2.10', update_request: req })).text).toBe('Fleet 0.2.9 · updating to 0.2.10 by itself…');
    expect(updateLine(mac({ latest: '0.2.10', update_request: { ...req, result: { ok: false, message: 'no' } } })).text)
      .toBe('Fleet 0.2.9 · update to 0.2.10 by itself failed: no');
    expect(updateLine(mac({ latest: '0.2.10', update_request: { ...req, by: 'Ada' } })).text).toBe('Fleet 0.2.9 · updating to 0.2.10…');
  });
  it('follows a request through', () => {
    const req = { id: 'r', version: '0.2.10', result: null };
    expect(updateLine(mac({ latest: '0.2.10', update_request: req }))).toEqual(
      { text: 'Fleet 0.2.9 · updating to 0.2.10…', tone: 'warn', offer: null });
    const failed = { ...req, result: { ok: false, message: 'macOS didn\'t accept the release\'s notarization' } };
    expect(updateLine(mac({ latest: '0.2.10', update_request: failed }))).toEqual(
      { text: 'Fleet 0.2.9 · update to 0.2.10 failed: macOS didn\'t accept the release\'s notarization', tone: 'danger', offer: '0.2.10' });
    expect(updateLine(mac({ latest: '0.2.10', update_request: { ...req, result: { ok: true, message: '' } } })).text)
      .toBe('Fleet 0.2.9 · 0.2.10 installed, starting…');
    const waiting = 'Fleet 0.2.10 starts once its terminal sessions end';
    expect(updateLine(mac({ latest: '0.2.10', update_request: req, update_waiting: waiting }))).toEqual(
      { text: `Fleet 0.2.9 · ${waiting}`, tone: 'warn', offer: null });
  });
});

describe('an installed update waiting to start', () => {
  const waiting = extra => mac({ version: '0.2.10', latest: '0.2.11', update_installed: '0.2.11', update_blocked_by: ['sessions'],
    sessions: [{ id: 'a' }, { id: 'b' }], ...extra });
  it('says what it waits on and offers to end the sessions', () => {
    expect(updateLine(waiting())).toEqual({
      text: 'Fleet 0.2.11 installed · still running 0.2.10 until its 2 terminal sessions end', tone: 'warn', offer: null, endSessions: 2 });
    expect(updateLine(waiting({ sessions: [{ id: 'a' }] })).text).toBe('Fleet 0.2.11 installed · still running 0.2.10 until its 1 terminal session ends');
  });
  it('offers nothing it can\'t end', () => {
    const l = updateLine(waiting({ update_blocked_by: ['sessions', 'leases'] }));
    expect(l.text).toBe('Fleet 0.2.11 installed · still running 0.2.10 until its 2 terminal sessions end and its slot leases end');
    expect(l.endSessions).toBe(0);
    expect(updateLine(waiting({ update_blocked_by: ['setup'], sessions: [] })).endSessions).toBe(0);
    expect(updateLine(waiting({ online: false })).endSessions).toBe(0);
  });
  it('says it is restarting once nothing holds it', () => {
    expect(updateLine(waiting({ update_blocked_by: [], sessions: [] })).text).toBe('Fleet 0.2.11 installed · restarting…');
  });
  it('is just the version once the new agent runs', () => {
    expect(updateLine(waiting({ version: '0.2.11', update_blocked_by: [] })).text).toBe('Fleet 0.2.11');
  });
});
