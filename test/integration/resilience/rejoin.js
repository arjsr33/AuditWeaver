'use strict';
const {setTimeout: delay} = require('node:timers/promises');

// The prior writer was fenced by OFFLINE. Never repeat promotion. 41104 is
// secondary to an earlier failure, so retain the numbers even on recovery.
async function rejoin(roles, setSecondary, report, pause = delay) {
  report.rejoin = [];
  for (let attempt = 1; ; attempt++) {
    try { await setSecondary(); return; }
    catch (error) {
      if (error.number !== 41104) throw error;
      const entry = {number:41104, preceding:(error.precedingErrors || []).map(e => e.number).filter(Number.isInteger)};
      report.rejoin.push(entry);
      await pause(500);
      const [former, current] = await roles();
      Object.assign(entry, {former, current});
      if (current !== 'PRIMARY') throw error;
      if (former === 'SECONDARY') return; // followed by full reverse synchronization
      if (former !== 'RESOLVING' || attempt >= 3) throw error;
    }
  }
}
module.exports = {rejoin};
