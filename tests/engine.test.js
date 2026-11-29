import test from 'node:test';import assert from 'node:assert/strict';import {transform,detect,encodings,resolveXorFormat,xorTextWarning,xorDecodeCandidates,identifyHash,hashDemoPlan,hashDemoSearch,possibleKeyCipher,crc32,verifyHmac,bruteForceCipher,textReadability,cyclicXorDemo} from '../engine.js';
for(const a of encodings)test(a+' round trip',async()=>{const s='Hello, Привет 🌍 123!',k=a==='Caesar Cipher'?'7':'test';assert.equal(await transform(a,await transform(a,s,false,k),true,k),s)});
test('vectors',async()=>{assert.equal(await transform('Base64','foobar'),'Zm9vYmFy');assert.equal(await transform('Base32','foobar'),'MZXW6YTBOI======');assert.equal(await transform('SHA-256','abc'),'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');assert.equal(await transform('CRC32','123456789'),'cbf43926')});
test('invalid input',async()=>{await assert.rejects(transform('Hex','xyz',true));await assert.rejects(transform('XOR','abc',false,''));await assert.rejects(transform('Base64','!abc',true))});
test('nested detection',async()=>{const s=await transform('Base64',await transform('Hex','Hello world'));assert.ok((await detect(s)).some(x=>x.value==='Hello world'))});
test('XOR UTF-16 round trip and auto detection',async()=>{const s='Привет 🌍',k='key';const c=await transform('XOR',s,false,k,'utf16');assert.equal(await transform('XOR',c,true,k,'utf16'),s);assert.equal(await transform('XOR',c,true,k),s);assert.equal(await transform('XOR','42c-427',true,'key'),'чт');});
test('XOR alternate byte formats',async()=>{for(const f of ['hex','base64','binary']){const s='Привет 🌍';assert.equal(await transform('XOR',await transform('XOR',s,false,'ключ',f),true,'ключ',f),s)}});

test('XOR trace is calculated from the actual operands',async()=>{const rows=[];assert.equal(await transform('XOR','42c-427',true,'key','utf16',v=>rows.push(v)),'чт');assert.ok(rows[0].includes('0x42c XOR 0x6b'));assert.ok(rows[0].includes('0x447'));assert.ok(rows[1].includes('0x442'));});

test('requested XOR vectors in automatic mode',async()=>{for(const [cipher,key,plain] of [['443-42c-441-449','you','куда'],['42c-427-447-4b-459-444-45e-45-446-453-424-449-429-429','key','что мне писать']]){assert.equal(await transform('XOR',cipher,true,key),plain);assert.equal(await transform('XOR',plain,false,key),cipher)}});
test('single UTF-16 unit, emoji, empty input and invalid delimiters',async()=>{for(const s of ['я',' ','🌍','Привет 世界 🌍','']){const c=await transform('XOR',s,false,'ключ');assert.equal(await transform('XOR',c,true,'ключ'),s)}await assert.rejects(transform('XOR','42c--427',true,'key','utf16'));});
test('legacy continuous hex remains available',async()=>{const s='Привет';const c=await transform('XOR',s,false,'key','hex');assert.equal(await transform('XOR',c,true,'key'),s);assert.equal(await transform('XOR','03',true,'k','hex'),'h');});

test('XOR detects supported formats',async()=>{const s='Hello, Привет 🌍',k='key';for(const format of ['utf16','hex','base64','binary']){const c=await transform('XOR',s,false,k,format);assert.equal(resolveXorFormat(c,true,k),format);assert.equal(await transform('XOR',c,true,k),s)}});
test('XOR format ambiguity and override',()=>{assert.equal(resolveXorFormat('42c-427',true,'key'),'utf16');assert.equal(resolveXorFormat('01000001',true,'key'),'binary');assert.equal(resolveXorFormat('01000001',true,'key','hex'),'hex');assert.equal(resolveXorFormat('ab',true,'key'),'utf16');assert.equal(resolveXorFormat('ab',true,'hex:01'),'hex');assert.throws(()=>resolveXorFormat('!!!',true,'key'))});

test('XOR accepts copied separators and invisible characters',async()=>{for(const c of ['443–42c–441–449','443‑42c‑441‑449','443 − 42c − 441 − 449','443-42c-441-449&#x20;','443-42c-441-449\u200b','0x443-0x42c-0x441-0x449','443 42c 441 449'])assert.equal(await transform('XOR',c,true,'you'),'куда');await assert.rejects(transform('XOR','443--449',true,'you'),/Invalid UTF-16 group: 2/);});

test('UTF-16 XOR round trip with emoji and non-ASCII key',async()=>{const s='Привет, 世界 🌍!',k='🧪_Key99_Тест_🚀_XyZ';const c=await transform('XOR',s,false,k);const o=await transform('XOR',c,true,k);assert.equal(o,s);assert.equal(xorTextWarning(o),'');});
test('XOR warning for broken surrogate and control characters',()=>{assert.ok(xorTextWarning(String.fromCharCode(0xd800)+'abc'));assert.ok(xorTextWarning(String.fromCharCode(1,2,3)+'a'));assert.equal(xorTextWarning('Привет 🌍'),'');});
test('Unicode code point XOR detected by wide groups',async()=>{const s='🚀Привет',k='key';const c=await transform('XOR',s,false,k,'codepoint');assert.equal(resolveXorFormat(c,true,k),'codepoint');assert.equal(await transform('XOR',c,true,k),s);});

test('Russian alphabet vectors including Ё and case',async()=>{assert.equal(await transform('Caesar Cipher','ЕеЁёЯя',false,'1'),'ЁёЖжАа');assert.equal(await transform('Atbash','АаЯя'),'ЯяАа');assert.equal(await transform('ROT13','Аа'),'Мм');assert.equal(await transform('ROT13','Мм',true),'Аа');});
test('all current transforms accept Russian text with Ё',async()=>{const s='Съешь ещё этих мягких французских булок, да выпей чаю! Ёё 123 🌍 ABC xyz';for(const a of encodings){const k=a==='Caesar Cipher'?'5':'ключ';assert.equal(await transform(a,await transform(a,s,false,k),true,k),s,a)}});
test('standard digit and ASCII rotations preserve Cyrillic',async()=>{assert.equal(await transform('ROT5','Ёж 01234'),'Ёж 56789');assert.equal(await transform('ROT47','Ёж A'),'Ёж p');});

test('same-key Unicode representations can differ without wide ciphertext groups',async()=>{const key='🚀abcd',plain='🚁тест';const cipher=await transform('XOR',plain,false,key,'codepoint');const results=await xorDecodeCandidates(cipher,key);assert.ok(results.some(r=>r.value===plain&&r.format==='codepoint'));});

test('identify possible digest formats, not a unique hash',()=>{assert.deepEqual(identifyHash('a'.repeat(128)),['SHA-512','SHA3-512','HMAC-SHA512']);assert.deepEqual(identifyHash('hello'),[]);});
test('bounded educational hash enumeration',async()=>{const digest=await transform('SHA-512','cab');const r=await hashDemoSearch('SHA-512',digest,'abc',3);assert.equal(r.word,'cab');assert.equal(r.found,true);assert.equal(r.total,39);assert.equal(hashDemoPlan('abcdef',4).total,1554);await assert.rejects(hashDemoSearch('SHA-512',digest,'abcdefg',4));const absent=await hashDemoSearch('SHA-512',await transform('SHA-512','xyz'),'abc',2);assert.equal(absent.found,false);assert.equal(absent.checked,12);});

test('auto key prompt is heuristic and does not classify digest as encrypted',()=>{assert.equal(possibleKeyCipher('443-42c-441-449'),true);assert.equal(possibleKeyCipher('a'.repeat(128)),false);assert.equal(possibleKeyCipher(''),false);});

test('CRC32 table matches vector and empty input',()=>{assert.equal(crc32(new TextEncoder().encode('123456789')),'cbf43926');assert.equal(crc32(new Uint8Array()),'00000000')});
test('HMAC verifies known key',async()=>{const target=await transform('HMAC','Привет',false,'ключ');assert.equal(await verifyHmac('Привет','ключ',target),true);assert.equal(await verifyHmac('Привет','другой',target),false)});
test('classical cipher enumeration is bounded',async()=>{let progress;const out=await bruteForceCipher('D','Caesar Cipher',p=>progress=p);assert.equal(progress.checked,32);assert.equal(progress.percent,100);assert.ok(out.length<=10)});

test('text readability does not reward punctuation as letters',()=>{assert.ok(textReadability(',Z.)1?*YJ/X*h&%*R')<=15);assert.ok(textReadability('Привет, как дела?')>=70);assert.ok(textReadability('Hello, how are you?')>=70);assert.equal(textReadability(''),0);});

test('cyclic XOR demo counts actual column and full-text checks',()=>{for(const lang of ['ru','en']){let last;const d=cyclicXorDemo(lang,p=>last=p);assert.equal(d.checked,4470);assert.equal(d.total,4470);assert.equal(last.percent,100);assert.equal(d.columns.length,20);assert.ok(d.results.length<=10);assert.ok(d.results.every(r=>r.score>=35));}});

test('known UTF-16 XOR fixture: supplied key and exact phrase',async()=>{
  const plain='привет мир брутфорс',key='ключ';
  const correct='5-7b-76-75-f-79-46e-7b-2-7b-46e-76-7a-78-c-3-4-7b-f';
  const different='43c-44a-43e-439-47c-42f-432-449-45a-43f-448-43a-478-436-435-432-442';
  assert.equal(await transform('XOR',plain,false,key,'utf16'),correct);
  assert.equal(await transform('XOR',correct,true,key,'utf16'),plain);
  assert.equal(different.split('-').length,17);
  assert.notEqual(await transform('XOR',different,true,key,'utf16'),plain);
});
