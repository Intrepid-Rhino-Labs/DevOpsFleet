import { createApp } from 'vue';
import './theme.css';
import Dashboard from './Dashboard.vue';
import People from './People.vue';
import SignIn from './SignIn.vue';
import { watchVersion } from './versionWatch.js';

// One page serves several paths: the relay sends /signin, /signin/email, /setup, /invite and /people here too.
const path = window.location.pathname;
const modes = { '/signin': 'signin', '/signin/email': 'email', '/setup': 'setup', '/invite': 'invite' };
if (modes[path]) createApp(SignIn, { mode: modes[path] }).mount('#app');
else if (path === '/people') createApp(People).mount('#app');
else createApp(Dashboard).mount('#app');

// The dashboard holds no state worth keeping, so it simply reloads into the new version.
watchVersion(() => location.reload());
