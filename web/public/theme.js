// Applies the saved theme before the first paint, so a refresh does not
// flash the other theme. A classic script in <head>: it runs before the
// page renders, and the CSP allows it because it is served from 'self'.
try {
  var t = JSON.parse(localStorage.getItem('passlatch.prefs') || '{}').theme;
  if (t === 'light' || t === 'dark') document.documentElement.dataset.theme = t;
} catch {
  /* no saved theme */
}
