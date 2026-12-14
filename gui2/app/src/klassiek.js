// klassiek.js — ext65: de klassieke interface (/klassiek) in het Engels met dezelfde catalogus en dezelfde taalkeuze als GUI V2.
// The classic interface in English: same catalogue and language choice as GUI V2 (core/vertaal.js).
import { startVertaling } from './core/vertaal.js';

const start = () => startVertaling();
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();
