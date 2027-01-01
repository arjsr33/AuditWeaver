'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const {rejoin} = require('./integration/resilience/rejoin');

test('SQL Server fixture retries only a fenced transition and preserves diagnostic numbers', async () => {
  for (const [number, former, current, expected, ok] of [
    [41104,'RESOLVING','PRIMARY',2,true], [41104,'SECONDARY','PRIMARY',1,true],
    [41104,'PRIMARY','PRIMARY',1,false], [41104,'RESOLVING','SECONDARY',1,false],
    [41104,undefined,'PRIMARY',1,false], [41104,'RESOLVING','PRIMARY',3,false],
    [50000,'RESOLVING','PRIMARY',1,false]
  ]) {
    const report = {};
    let attempts = 0;
    const error = Object.assign(new Error('fixture'), {number, precedingErrors:[{number:123}]});
    const result = rejoin(() => [former,current], async () => {
      if (++attempts === 1 || !ok) throw error;
    }, report, async () => {});
    if (ok) await result;
    else await assert.rejects(result, e => e === error);
    assert.equal(attempts, expected);
    if (number === 41104) assert.deepEqual(report.rejoin[0], {number, preceding:[123], former, current});
    else assert.deepEqual(report.rejoin, []);
  }
});
