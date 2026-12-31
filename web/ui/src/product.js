// A relay for Fleet Terminal only serves terminals.html, whose <html> says so. The pages it shares with Fleet's dashboard
// (signing in, people) then use that name, and leave out what isn't there.
export const onlyTerminals = () => document.documentElement.dataset.product === 'terminals';
