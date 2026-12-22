// Entry for the plain-JS terminal page (built to /static/term-mobile.js): tabs and the phone's key bar.
// term.html loads it before term.js, which reads window.fleetTerm.
import * as layout from './termLayout.js';
import * as keys from './termKeys.js';

window.fleetTerm = { ...layout, ...keys };
