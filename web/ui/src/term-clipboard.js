// Entry for the plain-JS terminal page (built to /static/term-clipboard.js): term.js calls
// window.fleetClipboard.handleOsc52 from each pane's OSC 52 handler.
import { handleOsc52 } from './osc52.js';

window.fleetClipboard = { handleOsc52 };
