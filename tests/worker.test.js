import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {transform} from '../engine.js';
const engine=readFileSync(new URL('../engine.js',import.meta.url),'utf8').replace(/^export /gm,'');
const source=engine+'\n'+readFileSync(new URL('../worker.js',import.meta.url),'utf8').replace(/^import .*?;\r?\n/,'');
async function run(data,classic=false){
  const messages=[];const self={postMessage:m=>messages.push(m)};
  runInNewContext(classic?readFileSync(new URL('../worker-classic.js',import.meta.url),'utf8'):source,{self,TextEncoder,TextDecoder,Uint8Array,Uint32Array,crypto,performance,btoa,atob});
  await self.onmessage({data:{mode:'Encode',algorithm:'Hex',input:'',key:'',xorFormat:'auto',trace:false,steps:'',...data}});
  return messages.at(-1);
}
for(const classic of [false,true]){
  test('worker pipeline and reverse '+classic,async()=>{
    const plain='Привет 🌍';const encoded=await run({mode:'Pipeline',input:plain,steps:'Hex\nBase64'},classic);
    assert.equal(encoded.output,await transform('Base64',await transform('Hex',plain)));
    assert.equal((await run({mode:'Pipeline',input:encoded.output,steps:'Hex\nBase64',reverse:true},classic)).output,plain);
  });
  test('worker pipeline validation '+classic,async()=>{
    for(const [steps,reverse,error] of [['',false,'Invalid pipeline length'],['Hex\n'.repeat(13),false,'Invalid pipeline length'],['nope',false,'Unknown algorithm: nope'],['SHA-256',true,'Hash cannot be decoded']])assert.equal((await run({mode:'Pipeline',steps,reverse},classic)).error,error);
    assert.equal((await run({mode:'Pipeline',steps:'Unicode Escape',input:'a'.repeat(400000)},classic)).error,'Pipeline result too large');
  });
  test('worker auto detects and traces '+classic,async()=>{
    const r=await run({mode:'Auto Detect',input:'Olssv dvysk aopz pz h alza',trace:true},classic);
    assert.equal(r.output,'Hello world this is a test');assert.ok(r.trace.length<=220);assert.equal(r.results[0].key,'7');
  });
  test('worker complex XOR key and trace agree '+classic,async()=>{
    const key='🧪_Key99_Тест_🚀_XyZ!@#2026🔑',input='Привет 世界 🌍';
    for(const xorFormat of ['utf16','codepoint','hex','base64','binary']){
      const encoded=await run({algorithm:'XOR',input,key,xorFormat},classic);
      for(const trace of [false,true])assert.equal((await run({mode:'Decode',algorithm:'XOR',input:encoded.output,key,xorFormat,trace},classic)).output,input);
    }
  });
  test('worker reports invalid input '+classic,async()=>{assert.equal((await run({algorithm:'Hex',mode:'Decode',input:'zz'},classic)).error,'Invalid hex')});
}

test('worker does not promote weak XOR guesses as a successful decryption',async()=>{
  const r=await run({mode:'Auto Detect',input:'76-469-7-6-b-77-e-79'});assert.equal(r.output,'');assert.equal(r.keySuggested,true);
  const supplied=await run({mode:'Auto Detect',input:'76-469-7-6-b-77-e-79',key:'йщугзцарйц'});assert.equal(supplied.output,'я фембой');
});

test('statistical candidates use an honest status and allow manual choice',async()=>{
  const plain=('Сегодня утром мы вышли на прогулку и увидели, как солнце освещает деревья. На улице было тихо, и можно было услышать пение птиц. Потом мы вернулись домой и продолжили читать книгу. Каждый день можно узнать что-то новое, если внимательно смотреть на мир вокруг. ').repeat(3);
  const input=await transform('XOR',plain,false,'йщугзцарйц');
  const r=await run({mode:'Auto Detect',input});assert.equal(r.results[0].value,plain);assert.equal(r.results[0].key,'йщугзцарйц');assert.equal(r.keySuggested,false);assert.match(r.summary,/статистические кандидаты/);
});

for(const classic of [false,true])test('deep chain worker reports plaintext or pending XOR key '+classic,async()=>{
  const input=readFileSync(new URL('./fixtures/deep-chain.txt',import.meta.url),'utf8').trim();
  const decoded=await run({mode:'Auto Detect',input,key:'йщугзцарйц'},classic);assert.equal(decoded.output,'я фембой');
  const pending=await run({mode:'Auto Detect',input},classic);assert.equal(pending.output,'76-469-7-6-b-77-e-79');assert.equal(pending.keySuggested,true);assert.match(pending.summary,/Снято слоёв: 12/);
});

for(const classic of [false,true])test('worker preserves open source and reports its language '+classic,async()=>{
  const input='use std::pin::Pin;\nfn main() { let mut x = 42; println!("{}", x); }';
  const raw=await run({mode:'Auto Detect',input},classic);assert.equal(raw.output,input);assert.match(raw.summary,/Язык: Rust/);
  const encoded=await transform('Base64',await transform('Hex',input));const decoded=await run({mode:'Auto Detect',input:encoded},classic);assert.equal(decoded.output,input);assert.match(decoded.summary,/Rust/);
});
