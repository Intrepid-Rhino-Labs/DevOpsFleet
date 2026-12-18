import { createApp } from 'vue';
import './theme.css';
import ScreenShare from './ScreenShare.vue';

createApp(ScreenShare, { machine: location.pathname.split('/')[1] }).mount('#app');
