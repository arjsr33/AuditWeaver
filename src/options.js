'use strict';

const { types } = require('node:util');

// Configuration may contain live clients and callbacks. Inspect only the option bag.
function optionsFor(input, allowed, component) {
  if (!input || typeof input !== 'object' || types.isProxy(input) || Array.isArray(input) ||
      ![Object.prototype, null].includes(Object.getPrototypeOf(input))) {
    throw new TypeError(component + ' requires a plain options object');
  }
  const safe = Object.create(null);
  for (const key of Reflect.ownKeys(input)) {
    const descriptor = Object.getOwnPropertyDescriptor(input, key);
    if (!allowed.includes(key) || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) {
      throw new TypeError(component + ' received an unsupported option or accessor. Allowed options are ' + allowed.join(', '));
    }
    safe[key] = descriptor.value;
  }
  return safe;
}

module.exports = { optionsFor };
