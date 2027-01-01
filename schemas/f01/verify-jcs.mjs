// Independent reference for the profile: ECMAScript native string quoting and
// UTF-16 code unit order. Never rely on insertion order for numeric-looking keys.
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const f = JSON.parse(readFileSync(new URL('./fixtures/contract-vectors.json',import.meta.url),'utf8'));
const canon = (v) => {
  if (typeof v==='number' && !Number.isSafeInteger(v)) throw Error('not a safe integer');
  if (typeof v==='string' && !v.isWellFormed()) throw Error('not Unicode scalar values');
  if (Array.isArray(v)) return '['+v.map(canon).join(',')+']';
  if (v!==null && typeof v==='object')
    return '{'+Object.keys(v).sort().map(k=>canon(k)+':'+canon(v[k])).join(',')+'}';
  return JSON.stringify(v);
};
const hash = (s)=>createHash('sha256').update(s,'utf8').digest('hex');
for (const row of f.canonical_vectors) {
  const s=canon(row.value);
  assert.equal(Buffer.from(s,'utf8').toString('hex'),row.expected_utf8_hex,row.name);
  assert.equal(hash(s),row.sha256,row.name);
}
const e=f.examples['research.create'], p=f.examples.Principal, principal={};
for (const k of ['principal_id','principal_kind','effective_role']) principal[k]=p[k];
const semantic={principal};
for (const k of ['scope','message_type','schema_version','operation_id','subject','expected_revision','payload'])
  semantic[k]=e[k];
const ids={research_create_envelope:hash(canon(e)), research_create_command:hash(canon(semantic)),
           research_created_envelope:hash(canon(f.examples['research.created']))};
if (process.argv.includes('--print-identities')) console.log(JSON.stringify(ids));
else {
  assert.deepEqual(ids, f.identities);
  console.log('Verified '+f.canonical_vectors.length+' JCS vectors and 3 identities.');
}
