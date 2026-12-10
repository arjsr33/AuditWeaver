'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {projectAuditError}=require('../src');
test('error evidence keeps controlled codes and never reads getter, stack, SQL or error message',()=>{
  const context={category:'database',correlationId:'case-3'};
  const fault={message:'private-query',stack:'private-stack'};
  Object.defineProperty(fault,'code',{get(){throw new Error('should never access');}});
  assert.deepEqual(projectAuditError(fault,context),{...context,code:'database_failure'});
  assert.equal(projectAuditError({code:'23505'},context).code,'duplicate_key');
  assert.equal(projectAuditError({code:'secret'},context).code,'database_failure');
  assert.equal(projectAuditError(new Proxy({},{getOwnPropertyDescriptor(){throw new Error();}}),context).code,'database_failure');
});
