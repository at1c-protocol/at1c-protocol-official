// Opens the key inside the AT1C helper, for example after a restart, then lets it rest. Approves nothing.
// Run it as yourself:  node /usr/lib/at1c/open-key.cjs
const { ask, openKey } = require('./client.cjs')
openKey('your key').then(async () => { await ask({ do: 'rest' }); console.log('Ready. The key is resting inside the helper.'); process.exit(0) })
