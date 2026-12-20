// The limits a Mac's owner sets on the offload jobs it starts, as the relay keeps them: 0, false or an empty list is
// no limit. The Mac checks them itself before each job.

export const DAYS = [['mon', 'Mon'], ['tue', 'Tue'], ['wed', 'Wed'], ['thu', 'Thu'], ['fri', 'Fri'], ['sat', 'Sat'], ['sun', 'Sun']];
export const NEW_HOURS = () => ({ days: DAYS.map(([id]) => id), from: '22:00', to: '07:00' });

const daysText = days => {
  const all = DAYS.filter(([id]) => days.includes(id));
  if (all.length === 7) return 'every day';
  const ids = all.map(([id]) => id).join();
  if (ids === 'mon,tue,wed,thu,fri') return 'Mon to Fri';
  return all.map(([, label]) => label).join(', ');
};

// One line saying when jobs start, for a link. "" when nothing limits them.
export function limitsLine(l) {
  if (!l) return '';
  const when = [
    l.away_min && `its owner has been away ${l.away_min} min`,
    l.hours?.length && `it's ${l.hours.map(h => `${h.from} to ${h.to} ${daysText(h.days)}`).join(' or ')} there`,
    l.on_power && "it's on AC power",
    l.cpu && `its CPU is below ${l.cpu}%`,
    l.memory && `its memory is below ${l.memory}%`,
    l.one_job && 'no other job runs there',
  ].filter(Boolean);
  return when.length ? `Jobs start only while ${when.join(', and ')}.` : '';
}
