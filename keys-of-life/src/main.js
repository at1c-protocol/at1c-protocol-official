// The same program runs in two places: as the page, and as a helper beside it (a Web Worker) that makes the home key,
// so the page keeps answering while the slow signature is made.
if (typeof document === 'undefined') require('./maker.js')
else require('./app.js')
