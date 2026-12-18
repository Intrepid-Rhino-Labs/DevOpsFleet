// Entry for the plain-JS terminal page (built to /static/term-version.js). Reloading the terminal
// page is safe: sessions keep running on the Mac and the pane layout is restored.
import { reloadWhenAway, watchVersion } from './versionWatch.js';

function showBanner() {
  if (document.getElementById('fleet-updated')) return;
  const bar = document.querySelector('header.bar');
  if (!bar) return;
  const b = document.createElement('button');
  b.id = 'fleet-updated';
  b.type = 'button';
  b.className = 'btn primary';
  b.textContent = 'fleet updated · Reload';
  b.title = 'Sessions keep running; the page reloads by itself next time you come back to this tab.';
  b.addEventListener('click', () => location.reload());
  bar.append(b);
}

watchVersion(reloadWhenAway(showBanner));
