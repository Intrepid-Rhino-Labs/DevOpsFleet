import { createApp } from 'vue';
import './theme.css';
import People from './People.vue';
import SignIn from './SignIn.vue';
import Terminals from './Terminals.vue';
import { watchVersion } from './versionWatch.js';

// The one page of a relay for Fleet Terminal only (the relay's server/terminals.go).
const path = window.location.pathname;
const modes = { '/signin': 'signin', '/signin/email': 'email', '/setup': 'setup', '/invite': 'invite' };
if (modes[path]) createApp(SignIn, { mode: modes[path] }).mount('#app');
else if (path === '/people') createApp(People).mount('#app');
else createApp(Terminals).mount('#app');

watchVersion(() => location.reload());
