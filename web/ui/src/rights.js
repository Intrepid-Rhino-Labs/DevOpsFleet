import { visible } from './visible.js';

// Who may do what, as the relay says with each Mac: its owner decides, and being an admin opens nothing. The relay
// checks every request again; this only keeps the dashboard from offering what would be refused. A relay from before
// owners says nothing of it, and then everything is offered, as it was.

export const may = (m, use) => !m.may || m.may.includes(use);
export const mayAny = m => !m.may || m.may.length > 0;

// A Mac that shares Fleet Terminal's own terminals with its owner, and nothing else.
export const onlyTerminals = m => m.mode === 'terminals';

// Whether m can be used at all by the person looking.
export const usable = m => mayAny(m) || (onlyTerminals(m) && m.mine === true);

// Who updates a Mac and removes it: its owner, and admins.
export const manages = (m, isAdmin) => isAdmin || m.mine === true;

// Whether a role may add Macs.
export const addsMacs = role => ['owner', 'admin', 'contributor'].includes(role);

export const ownerName = m => (m.owner ? visible(m.owner.name) : '');

// Whom to ask for access to a Mac.
export const askWhom = m => (m.owner ? `Ask ${ownerName(m)}, who owns it` : 'It has no owner: an admin has to remove it and add it again');

// The permissions, as its owner sees them.
export const USES = [
  { id: 'terminal', label: 'Terminal' }, { id: 'screen', label: 'Screen' }, { id: 'offload', label: 'Offload' },
];
