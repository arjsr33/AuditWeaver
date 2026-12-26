'use strict';

// Only the parameter positions enter SQL. All row values stay bound.
function bindRows(rows) {
  const values = [];
  const tuples = rows.map(row => '(' + row.map(value => {
    values.push(value);
    return '$' + values.length;
  }).join(', ') + ')');
  return { sql: tuples.join(', '), values };
}

module.exports = { bindRows };
