import { makeCard } from './home.js'
self.onmessage = e => { try { self.postMessage({ card: makeCard(e.data.seed, new Date(e.data.now)) }) } catch { self.postMessage({ card: null }) } }
