import test from 'node:test';import assert from 'node:assert/strict';import {transform,detect,encodings,resolveXorFormat,xorTextWarning,xorDecodeCandidates,identifyHash,hashDemoPlan,hashDemoSearch,possibleKeyCipher,crc32,verifyHmac,bruteForceCipher,textReadability,cyclicXorDemo,autoDetect,hashes,languageScore,repeatingXorCandidates,configureScoring,wordCoverage,candidateTextScore,rememberCandidate} from '../engine.js';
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
test('classical cipher enumeration is bounded',async()=>{let progress;const out=await bruteForceCipher('D','Caesar Cipher',p=>progress=p);assert.equal(progress.checked,25);assert.equal(progress.percent,100);assert.ok(out.length<=10)});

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

for(const algorithm of encodings)test(algorithm+' edge cases',async()=>{
  const key=algorithm==='Caesar Cipher'?'-9007199254740991':'🔑ключ';
  for(const text of ['', '\ufeffHello', 'a\0b\n\t', 'e\u0301 👩‍💻 🇷🇺', '\\u0041 " \\']){
    const encoded=await transform(algorithm,text,false,key);
    assert.equal(await transform(algorithm,encoded,true,key),text,JSON.stringify(text));
  }
});
test('all SHA and HMAC outputs match independent Node crypto',async()=>{
  const {createHash,createHmac}=await import('node:crypto');
  for(const input of ['', 'abc', 'Привет Ёё 🌍', 'x'.repeat(10000)]){
    for(const algorithm of hashes.filter(a=>a.startsWith('SHA-'))){
      assert.equal(await transform(algorithm,input),createHash(algorithm.toLowerCase().replace('-','')).update(input).digest('hex'));
    }
    assert.equal(await transform('HMAC',input,false,'ключ'),createHmac('sha256','ключ').update(input).digest('hex'));
  }
});
test('Base64 and Base32 standard vectors',async()=>{
  const vectors=[['','', ''],['f','Zg==','MY======'],['fo','Zm8=','MZXQ===='],['foo','Zm9v','MZXW6==='],['foob','Zm9vYg==','MZXW6YQ='],['fooba','Zm9vYmE=','MZXW6YTB'],['foobar','Zm9vYmFy','MZXW6YTBOI======']];
  for(const [text,base64,base32] of vectors){assert.equal(await transform('Base64',text),base64);assert.equal(await transform('Base32',text),base32);assert.equal(await transform('Base32',base32,true),text);}
});
test('padded and unpadded Base64 URL',async()=>{
  assert.equal(await transform('Base64 URL','Zg==',true),'f');assert.equal(await transform('Base64 URL','Zg',true),'f');
  for(const input of ['Zg=','Z===','Z','Zh==','Zm9=','+w=='])await assert.rejects(transform('Base64 URL',input,true));
});
test('malformed decoders reject input',async()=>{
  for(const [algorithm,inputs] of [['Unicode Escape',['\\uXYZ1','\\u12','\\x41']],['Base32',['MZ======','MY=====','!']],['Hex',['0','gg','ff']],['Binary',['100000000','102','11111111']],['Octal',['400','8']],['Decimal',['256','-1','1e2']],['URL Encoding',['%','%GG','%FF']],['JSON Escape',['\\x','"']]])for(const input of inputs)await assert.rejects(transform(algorithm,input,true),algorithm+': '+input);
});
test('hashes are explicitly irreversible',async()=>{for(const algorithm of hashes)await assert.rejects(transform(algorithm,'abc',true,'key'),/Hash cannot be decoded/)});
test('all Caesar shifts use the combined alphabet period',async()=>{
  for(const [plain,key,checked] of [['Hello world this is a test','7',25],['Привет мир это простой тест','5',32],['Hello Привет this is тест','100',857]]){
    let progress;const cipher=await transform('Caesar Cipher',plain,false,key);const out=await bruteForceCipher(cipher,'Caesar Cipher',p=>progress=p);
    assert.equal(progress.checked,checked);assert.equal(out[0].value,plain);assert.equal(out[0].key,key);
  }
});
test('auto detection handles classical ciphers and encoded layers',async()=>{
  for(const [algorithm,key] of [['Caesar Cipher','7'],['XOR','k'],['Atbash','']]){
    const plain='Hello world this is a test';const cipher=await transform(algorithm,plain,false,key);
    assert.equal((await autoDetect(cipher))[0].value,plain,algorithm);
    const wrapped=await transform('Base64',cipher);assert.equal((await autoDetect(wrapped))[0].value,plain,algorithm+' nested');
  }
});
test('detection bounds and language ranking',async()=>{
  await assert.rejects(detect('x'.repeat(200001)),/too large/);await assert.rejects(detect('abc',99),/depth/);
  assert.ok(languageScore('Hello world this is a test')>languageScore('Olssv dvysk aopz pz h alza'));
  assert.ok((await autoDetect('')).length===0);
});

test('complex supplied XOR key preserves every representation',async()=>{
  const key='🧪_Key99_Тест_🚀_XyZ!@#2026🔑',plain='Привет, мир! Hello 世界 🌍\nЁё \ufeff e\u0301 0123456789';
  for(const format of ['utf16','codepoint','hex','base64','binary']){
    const cipher=await transform('XOR',plain,false,key,format);
    assert.equal(await transform('XOR',cipher,true,key,format),plain,format);
    if(format==='utf16'||format==='codepoint')assert.equal(await transform('XOR',cipher.replaceAll('-','–')+'&#x20;',true,key,format),plain);
  }
  const cipher=await transform('XOR',plain,false,key);
  assert.ok(!(await bruteForceCipher(cipher,'XOR')).some(r=>r.value===plain));
});
test('deterministic Unicode round trips across every encoding',async()=>{
  let seed=123456;const random=()=>{seed=(Math.imul(seed,1664525)+1013904223)>>>0;return seed};
  const alphabet=Array.from('AbЯё0 !\n\t\0\ufeff🌍🚀中é\u0301');
  for(let i=0;i<80;i++){
    const text=Array.from({length:random()%50},()=>alphabet[random()%alphabet.length]).join('');
    for(const algorithm of encodings){const key=algorithm==='Caesar Cipher'?String((random()%20000)-10000):'🚀Ключ_aB99';assert.equal(await transform(algorithm,await transform(algorithm,text,false,key),true,key),text,algorithm);}
  }
});

test('user reported long Russian XOR key regression',async()=>{
  const input='76-469-7-6-b-77-e-79',key='йщугзцарйц',plain='я фембой';
  assert.equal(await transform('XOR',input,true,key),plain);
  assert.equal(await transform('XOR',plain,false,key),input);
  const results=await autoDetect(input,()=>{},{key});assert.equal(results[0].value,plain);assert.equal(results[0].suppliedKey,true);
});
test('mixed encoding and cipher chains preserve low-scoring intermediate formats',async()=>{
  const plain='Hello world this is a test',key='🧪_Key99_Тест_🚀_XyZ!@#2026🔑';
  for(const steps of [['Hex','Caesar Cipher','Base64'],['Base64','XOR','Hex','Base64'],['Atbash','Hex','Base64'],['Caesar Cipher','Hex','Base64','URL Encoding']]){
    let encoded=plain;for(const algorithm of steps)encoded=await transform(algorithm,encoded,false,algorithm==='Caesar Cipher'?'7':key);
    const results=await autoDetect(encoded,()=>{},{key});assert.equal(results[0].value,plain,steps.join(' -> '));assert.ok(results[0].stages.length===results[0].chain.length);
  }
});
test('depth control and traversal budget',async()=>{
  let encoded='Hello world this is a test';for(let i=0;i<6;i++)encoded=await transform('Base64',encoded);
  let progress;const results=await autoDetect(encoded,p=>progress=p,{maxDepth:6});assert.equal(results[0].value,'Hello world this is a test');assert.ok(progress.checked<=64);assert.equal(progress.percent,100);
  assert.ok(!(await autoDetect(encoded,()=>{},{maxDepth:2})).some(r=>r.value==='Hello world this is a test'));
});

test('statistical repeated XOR finds unseen long keys from long text',async()=>{
  const plain=('Сегодня утром мы вышли на прогулку и увидели, как солнце освещает деревья. На улице было тихо, и можно было услышать пение птиц. Потом мы вернулись домой и продолжили читать книгу. Каждый день можно узнать что-то новое, если внимательно смотреть на мир вокруг. ').repeat(3);
  for(const key of ['йщугзцарйц','abracadabra']){
    const cipher=await transform('XOR',plain,false,key);let progress;const results=repeatingXorCandidates(cipher,p=>progress=p);
    assert.equal(results[0].value,plain);assert.equal(results[0].key,key);assert.ok(results[0].statistical);assert.ok(results.length<=10);assert.equal(progress.checked,progress.total);assert.equal(progress.percent,100);
  }
});
test('statistical XOR refuses insufficient or oversized samples',()=>{
  for(const input of ['76-469-7-6-b-77-e-79','bad--input','1-'.repeat(2050)+'1',''])assert.deepEqual(repeatingXorCandidates(input),[]);
});

test('word dictionaries and requested slang improve candidate ranking',()=>{
  try{
    configureScoring(['я 1000\nпривет 500\nмир 400\nhello 500\nworld 400']);
    assert.equal(wordCoverage('я фембой'),100);assert.equal(wordCoverage('Томбой, хз!'),100);
    assert.ok(candidateTextScore('я фембой')>candidateTextScore('аEсребиу'));
    assert.ok(candidateTextScore('hello world')>candidateTextScore('xqzzp vqzx'));
  }finally{configureScoring();}
});
test('selection learning remembers words and methods, not messages or keys',()=>{
  const learned=rememberCandidate({},'Суперсленг здесь',['XOR / utf16']);
  assert.equal(learned.words['суперсленг'],1);assert.equal(learned.methods['XOR / utf16'],1);
  assert.deepEqual(Object.keys(learned).sort(),['methods','version','words']);assert.ok(!JSON.stringify(learned).includes('Суперсленг здесь'));
  const again=rememberCandidate(learned,'Суперсленг здесь',['XOR / utf16']);assert.equal(again.words['суперсленг'],2);
  try{configureScoring();const before=candidateTextScore('суперсленг');configureScoring([],again);assert.ok(candidateTextScore('суперсленг')>before);}finally{configureScoring();}
});
test('local learning has bounded storage and ignores unsafe words',()=>{
  const learned=rememberCandidate({},Array.from({length:1500},(_,i)=>'слово'+String.fromCharCode(0x410+i)).join(' '),Array.from({length:100},(_,i)=>'method '+i));
  assert.ok(Object.keys(learned.words).length<=1000);assert.ok(Object.keys(learned.methods).length<=50);
  assert.equal(rememberCandidate({},'x'.repeat(100)).words['x'.repeat(100)],undefined);
});

test('reported twelve-layer chain reaches the supplied XOR key',async()=>{
  const {readFileSync}=await import('node:fs');const input=readFileSync(new URL('./fixtures/deep-chain.txt',import.meta.url),'utf8').trim();
  const result=await autoDetect(input,()=>{},{key:'йщугзцарйц'});
  assert.equal(result[0].value,'я фембой');assert.equal(result[0].chain.length,13);assert.deepEqual(result[0].chain.slice(0,12),Array.from({length:12},(_,i)=>i%2?'Hex':'Base64'));
  const withoutKey=await autoDetect(input);const intermediate=withoutKey.find(r=>r.needsKey);assert.equal(intermediate.value,'76-469-7-6-b-77-e-79');assert.equal(intermediate.chain.length,12);
  const limited=await autoDetect(input,()=>{},{key:'йщугзцарйц',maxDepth:6});assert.ok(!limited.some(r=>r.value==='я фембой'));
});
