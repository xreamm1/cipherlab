import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {dictionaryCodes,configureScoring,wordCoverage,candidateTextScore,autoDetect,transform} from '../engine.js';
const root=new URL('../data/dictionaries/',import.meta.url);
const manifest=JSON.parse(readFileSync(new URL('manifest.json',root),'utf8'));
test('all 2.5 million dictionary entries retain their upstream Git blob hashes',()=>{
  assert.equal(manifest.languages.length,50);assert.equal(manifest.languages.reduce((n,x)=>n+x.entries,0),2500000);
  assert.deepEqual(manifest.languages.map(x=>x.language),dictionaryCodes);
  for(const entry of manifest.languages){const content=readFileSync(new URL(entry.language+'.txt',root));const hash=createHash('sha1').update('blob '+content.length+'\0').update(content).digest('hex');assert.equal(hash,entry.gitBlob,entry.language);}
});
test('real RU/EN dictionaries rank meaningful text and decode cipher chains',async()=>{
  try{
    const count=configureScoring(['ru','en'].map(code=>readFileSync(new URL(code+'.txt',root),'utf8')));assert.ok(count>90000);
    assert.equal(wordCoverage('фембой томбой хз'),100);assert.ok(candidateTextScore('я фембой')>candidateTextScore('аEсребиу'));
    const plain='Hello world this is a test';const encoded=await transform('Base64',await transform('Caesar Cipher',await transform('Hex',plain),false,'7'));
    assert.equal((await autoDetect(encoded))[0].value,plain);
  }finally{configureScoring();}
});
