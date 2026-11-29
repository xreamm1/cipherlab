const te=new TextEncoder(), td=new TextDecoder('utf-8',{fatal:true});
const bytes=s=>te.encode(s);
const hex=b=>Array.from(b,x=>x.toString(16).padStart(2,'0')).join('');
function unhex(s){s=s.replace(/\s/g,'');if(!/^(?:[0-9a-f]{2})*$/i.test(s))throw Error('Invalid hex');return Uint8Array.from(s.match(/../g)||[],x=>parseInt(x,16))}
const b64=b=>{let s='';for(let i=0;i<b.length;i+=8192)s+=String.fromCharCode(...b.subarray(i,i+8192));return btoa(s)};
function ub64(s){s=s.replace(/\s/g,'');if(!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(s))throw Error('Invalid Base64');const b=Uint8Array.from(atob(s),c=>c.charCodeAt(0));if(b64(b)!==s)throw Error('Noncanonical Base64');return b}
const alph32='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function enc32(b,a){let v=0,n=0,o='';for(const x of b){v=(v<<8)|x;n+=8;while(n>=5){n-=5;o+=a[(v>>n)&31]}}if(n)o+=a[(v<<(5-n))&31];return o.padEnd(Math.ceil(o.length/8)*8,'=')}
function dec32(s,a){let v=0,n=0,o=[];s=s.toUpperCase();for(const c of s.replace(/=+$/,'')){const x=a.indexOf(c);if(x<0)throw Error('Invalid Base32');v=(v<<5)|x;n+=5;if(n>=8){n-=8;o.push((v>>n)&255)}}const b=Uint8Array.from(o);if(enc32(b,a)!==s)throw Error('Invalid Base32 padding');return b}
const encodings=['Hex','Base16','Base32','Base32 Hex','Base64','Base64 URL','Binary','Octal','Decimal','ASCII','UTF-8','Unicode Escape','URL Encoding','JSON Escape','Reverse Text','ROT5','ROT5 RU','ROT13','ROT18','ROT47','ROT47 RU','Atbash','Caesar Cipher','XOR'];
const hashes=['SHA-1','SHA-256','SHA-384','SHA-512','CRC32','HMAC'];
function alphabetMap(s,shift,mirror=false,latin=true,russian=true){
  const alphabets=[...(latin?['ABCDEFGHIJKLMNOPQRSTUVWXYZ','abcdefghijklmnopqrstuvwxyz']:[]),...(russian?['АБВГДЕЁЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ','абвгдеёжзийклмнопрстуфхцчшщъыьэюя']:[])];
  const table=new Map();
  for(const a of alphabets){const n=a.length;for(let i=0;i<n;i++)table.set(a[i],a[mirror?n-1-i:((i+shift)%n+n)%n]);}
  return s.replace(/[A-Za-zА-Яа-яЁё]/g,c=>table.get(c)??c);
}
function rot(s,n){return s.replace(/[a-z]/gi,c=>{const b=c<='Z'?65:97;return String.fromCharCode(b+((c.charCodeAt(0)-b+n)%26+26)%26)})}
function xorUnit(x,k,i,trace,utf16,decode){
  const y=x^k;
  if(trace&&i<200){
    const hx=n=>'0x'+n.toString(16);
    const char=n=>n===32?'пробел':n>=0xd800&&n<=0xdfff?'часть символа UTF-16':JSON.stringify(String.fromCharCode(n));
    const keyLabel=utf16?' ('+char(k)+')':k>=32&&k<=126?' ('+char(k)+')':'';
    const shown=utf16?' ('+char(decode?y:x)+')':y>=32&&y<=126?' ('+char(y)+')':'';
    trace((i+1)+'. '+hx(x)+' XOR '+hx(k)+keyLabel+' = '+hx(y)+shown);
  }
  return y;
}
function normalizeXorCipher(s){
  return s.replace(/&(?:nbsp|#(?:0*32|0*160)|#x(?:0*20|0*a0));/gi,' ')
    .replace(/[\u200b\u200c\u200d\u2060\ufeff\u00ad]/g,'')
    .replace(/[\u2010-\u2015\u2212\ufe63\uff0d]/g,'-')
    .trim();
}
function utf16Parts(s){
  if(!s)return [];
  const parts=s.includes('-')?s.split(/\s*-\s*/):s.split(/\s+/);
  return parts.map((p,i)=>{
    if(!/^(?:0x)?[0-9a-f]{1,4}$/i.test(p))throw Error('Invalid UTF-16 group: '+(i+1));
    return parseInt(p,16);
  });
}
function xorTextWarning(s){
  let suspicious=0,total=0,unpaired=0;
  for(const c of s){const n=c.codePointAt(0);total++;if(n>=0xd800&&n<=0xdfff)unpaired++;if((n<32&&n!==9&&n!==10&&n!==13)||(n>=127&&n<=159)||n===0xfffd||(n>=0xe000&&n<=0xf8ff))suspicious++;}
  if(unpaired)return 'Результат содержит непарные суррогаты UTF-16 ('+unpaired+'). Проверьте точный ключ и способ шифрования исходного текста.';
  if(suspicious&&suspicious/Math.max(1,total)>=0.08)return 'В результате много непечатаемых или служебных символов. Возможно, ключ или способ шифрования не совпадает.';
  return '';
}
function resolveXorFormat(s,decode,key='',requested='auto'){
  if(requested!=='auto')return requested;
  const byteKey=key.startsWith('hex:');
  if(!decode)return byteKey?'hex':'utf16';
  const t=normalizeXorCipher(s), compact=t.replace(/\s/g,'');
  if(!t)return byteKey?'hex':'utf16';
  if(t.includes('-')&&!byteKey){
    const groups=t.split(/\s*-\s*/);
    if(groups.every(p=>/^(?:0x)?[0-9a-f]{1,6}$/i.test(p))&&groups.some(p=>parseInt(p,16)>0xffff)){
      if(groups.some(p=>parseInt(p,16)>0x1fffff))throw Error('Invalid Unicode XOR group');
      return 'codepoint';
    }
    utf16Parts(t);return 'utf16'
  }
  if(t.includes('-')&&byteKey)return 'hex';
  if(!byteKey&&/^(?:0x)?[0-9a-f]{1,4}(?:\s+(?:0x)?[0-9a-f]{1,4})+$/i.test(t)&&t.split(/\s+/).some(p=>p.replace(/^0x/i,'').length!==2))return 'utf16';
  if(!byteKey&&/^0x[0-9a-f]{1,4}$/i.test(t))return 'utf16';
  if(/^(?:[01]{8})+$/.test(compact))return 'binary';
  if(/^[0-9a-f]{1,4}$/i.test(t)&&!byteKey)return 'utf16';
  if(/^(?:[0-9a-f]{2})+$/i.test(compact))return 'hex';
  try{ub64(compact);return 'base64'}catch{}
  throw Error('Unrecognized XOR ciphertext format');
}
const crcTable=Uint32Array.from({length:256},(_,i)=>{let c=i;for(let j=0;j<8;j++)c=(c>>>1)^((c&1)?0xedb88320:0);return c>>>0});
function crc32(b){let c=0xffffffff;for(const x of b)c=(c>>>8)^crcTable[(c^x)&255];return ((c^0xffffffff)>>>0).toString(16).padStart(8,'0')}
async function transform(a,s,decode=false,key='',xorFormat='auto',trace=null){const b=bytes(s);switch(a){
case 'Base16':case 'Hex':return decode?td.decode(unhex(s)):hex(b);
case 'Base64':return decode?td.decode(ub64(s)):b64(b);
case 'Base64 URL':if(!decode)return b64(b).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');if(!/^[\w-]*$/.test(s))throw Error('Invalid Base64 URL');return td.decode(ub64(s.replace(/-/g,'+').replace(/_/g,'/').padEnd(Math.ceil(s.length/4)*4,'=')));
case 'Base32':case 'Base32 Hex':{const alphabet=a==='Base32'?alph32:'0123456789ABCDEFGHIJKLMNOPQRSTUV';return decode?td.decode(dec32(s,alphabet)):enc32(b,alphabet)}
case 'Binary':case 'Octal':case 'Decimal':case 'ASCII':{const r=a==='Binary'?2:a==='Octal'?8:10;if(!decode)return Array.from(b,x=>x.toString(r).padStart(r===2?8:r===8?3:1,'0')).join(' ');if(!s.trim())return '';const arr=s.trim().split(/\s+/).map(x=>{if(!(r===2?/^[01]+$/:r===8?/^[0-7]+$/:/^\d+$/).test(x))throw Error('Invalid byte');const n=parseInt(x,r);if(n>255)throw Error('Byte overflow');return n});return td.decode(Uint8Array.from(arr))}
case 'UTF-8':return decode?td.decode(unhex(s)):hex(b);
case 'Unicode Escape':return decode?s.replace(/\\u([0-9a-f]{4})/gi,(_,x)=>String.fromCharCode(parseInt(x,16))):s.split('').map(c=>'\\u'+c.charCodeAt(0).toString(16).padStart(4,'0')).join('');
case 'URL Encoding':return decode?decodeURIComponent(s):encodeURIComponent(s);
case 'JSON Escape':return decode?JSON.parse('"'+s+'"'):JSON.stringify(s).slice(1,-1);
case 'Reverse Text':return Array.from(s).reverse().join('');
case 'ROT5':return s.replace(/\d/g,c=>String((+c+5)%10));
case 'ROT5 RU':return alphabetMap(s,decode?-5:5,false,false,true).replace(/\d/g,c=>String((+c+5)%10));
case 'ROT13':return alphabetMap(s,decode?-13:13);
case 'ROT18':return alphabetMap(s,decode?-13:13).replace(/\d/g,c=>String((+c+5)%10));
case 'ROT47':return s.replace(/[!-~]/g,c=>String.fromCharCode(33+(c.charCodeAt(0)-33+47)%94));
case 'ROT47 RU':return alphabetMap(s.replace(/[!-~]/g,c=>String.fromCharCode(33+(c.charCodeAt(0)-33+47)%94)),decode?-47:47,false,false,true);
case 'Atbash':return alphabetMap(s,0,true);
case 'Caesar Cipher':{if(!/^-?\d+$/.test(key)||!Number.isSafeInteger(Number(key)))throw Error('Enter integer shift');return alphabetMap(s,Number(key)%858*(decode?-1:1))}
case 'XOR':{
  if(!key)throw Error('Enter a key (text or hex:...)');
  if(decode)s=normalizeXorCipher(s);
  const format=resolveXorFormat(s,decode,key,xorFormat);
  if(format==='codepoint'){
    if(key.startsWith('hex:'))throw Error('UTF-16 XOR requires a text key');
    const k=Array.from(key,c=>c.codePointAt(0));
    const v=decode?(s?s.split(/\s*-\s*/).map(p=>{if(!/^(?:0x)?[0-9a-f]{1,6}$/i.test(p)||parseInt(p,16)>0x1fffff)throw Error('Invalid Unicode XOR group');return parseInt(p,16)}):[]):Array.from(s,c=>c.codePointAt(0));
    return v.map((x,i)=>{const y=x^k[i%k.length];if(decode&&y>0x10ffff)throw Error('Invalid Unicode XOR result');if(trace&&i<200)trace((i+1)+'. 0x'+x.toString(16)+' XOR 0x'+k[i%k.length].toString(16)+' = 0x'+y.toString(16));return decode?String.fromCodePoint(y):y.toString(16)}).join(decode?'':'-');
  }
  if(format==='utf16'){
    if(key.startsWith('hex:'))throw Error('UTF-16 XOR requires a text key');
    if(decode){
      return utf16Parts(s).map((x,i)=>String.fromCharCode(xorUnit(x,key.charCodeAt(i%key.length),i,trace,true,true))).join('');
    }
    const out=[];for(let i=0;i<s.length;i++)out.push(xorUnit(s.charCodeAt(i),key.charCodeAt(i%key.length),i,trace,true,false).toString(16));
    return out.join('-');
  }
  const k=key.startsWith('hex:')?unhex(key.slice(4)):bytes(key);
  if(!k.length)throw Error('Enter a nonempty key');
  let v=b;
  if(decode){
    if(format==='hex')v=unhex(/^[0-9a-f]{2}(?:\s*-\s*[0-9a-f]{2})+$/i.test(s.trim())?s.replace(/-/g,''):s);
    else if(format==='base64')v=ub64(s);
    else if(format==='binary'){const t=s.replace(/\s/g,'');if(!/^(?:[01]{8})*$/.test(t))throw Error('Expected 8-bit binary groups');v=Uint8Array.from(t.match(/.{8}/g)||[],x=>parseInt(x,2))}
    else throw Error('Unknown XOR format');
    return td.decode(v.map((x,i)=>xorUnit(x,k[i%k.length],i,trace,false,decode)));
  }
  const out=v.map((x,i)=>xorUnit(x,k[i%k.length],i,trace,false,decode));
  if(format==='base64')return b64(out);
  if(format==='binary')return Array.from(out,x=>x.toString(2).padStart(8,'0')).join(' ');
  if(format==='hex')return hex(out);
  throw Error('Unknown XOR format');
}
case 'CRC32':return crc32(b);
case 'HMAC':{if(!key)throw Error('Enter HMAC key');const k=await crypto.subtle.importKey('raw',bytes(key),{name:'HMAC',hash:'SHA-256'},false,['sign']);return hex(new Uint8Array(await crypto.subtle.sign('HMAC',k,b)))}
default:if(hashes.includes(a))return hex(new Uint8Array(await crypto.subtle.digest(a,b)));throw Error('Unknown algorithm: '+a)
}}
async function detect(s,depth=3){const seen=new Set([s]),results=[],queue=[{value:s,chain:[],stages:[]}];const candidates=['Hex','Base32','Base32 Hex','Base64','Base64 URL','Binary','Octal','Decimal','URL Encoding','Unicode Escape','JSON Escape'];while(queue.length&&results.length<48){const p=queue.shift();if(p.chain.length>=depth)continue;for(const a of candidates){try{const value=await transform(a,p.value,true);if(!value||seen.has(value)||value.length>200000)continue;seen.add(value);const chars=Array.from(value),score=Math.round(100*chars.filter(c=>/[\p{L}\p{N}\p{P}\p{Zs}\r\n\t]/u.test(c)).length/chars.length);if(score<75)continue;const item={value,chain:[...p.chain,a],stages:[...p.stages,value],score};results.push(item);queue.push(item)}catch{}}}return results.sort((a,b)=>b.score-a.score||a.chain.length-b.chain.length)}

function xorReadability(s){
  let score=0,n=0;
  for(const c of s){const v=c.codePointAt(0);n++;if((v>=0xd800&&v<=0xdfff)||v===0xfffd||(/[\p{Cc}\p{Co}]/u.test(c)&&!/[ \t\r\n]/.test(c)))score-=4;else if(/[\p{Script=Latin}\p{Script=Cyrillic}\p{N}\p{Zs}\p{P}\p{Extended_Pictographic}]/u.test(c)||/[\t\r\n]/.test(c))score+=1;else if(/\p{L}/u.test(c))score+=0.5;}
  return Math.max(0,Math.min(100,Math.round(100*score/Math.max(1,n))));
}
async function xorDecodeCandidates(input,key,requested='auto'){
  const primary=resolveXorFormat(input,true,key,requested);
  const formats=[primary];
  const t=normalizeXorCipher(input);
  // Only test the two Unicode representations of the same supplied key.
  if(requested==='auto'&&!key.startsWith('hex:')&&/^(?:0x)?[0-9a-f]{1,4}(?:\s*-\s*(?:0x)?[0-9a-f]{1,4})+$/i.test(t)&&Array.from(key).length!==key.length){
    if(primary==='utf16')formats.push('codepoint');
  }
  const results=[];let firstError;
  for(const format of formats){
    try{const value=await transform('XOR',input,true,key,format);if(!results.some(r=>r.value===value))results.push({format,value,score:xorReadability(value),warning:xorTextWarning(value)});}
    catch(e){if(!firstError)firstError=e;}
  }
  if(!results.length)throw firstError||Error('Unrecognized XOR ciphertext format');
  if(results.length>1&&results[0].warning&&!results[1].warning&&results[1].score>=75&&results[1].score-results[0].score>=25)results.reverse();
  return results;
}


const demoHashes=['SHA-1','SHA-256','SHA-384','SHA-512','CRC32'];
const hashLengths={'SHA-1':40,'SHA-256':64,'SHA-384':96,'SHA-512':128,'CRC32':8};
function identifyHash(s){
  const t=s.replace(/\s/g,'');
  if(!/^[a-f0-9]+$/i.test(t))return [];
  const possibilities={8:['CRC32'],32:['MD5'],40:['SHA-1'],56:['SHA-224','SHA3-224'],64:['SHA-256','SHA3-256','HMAC-SHA256'],96:['SHA-384','SHA3-384'],128:['SHA-512','SHA3-512','HMAC-SHA512']};
  return possibilities[t.length]||[];
}
function hashDemoPlan(alphabet,maxLength){
  const chars=Array.from(new Set(Array.from(alphabet)));
  if(chars.length<1||chars.length>6||!/^[a-zа-яё]+$/iu.test(alphabet)||!Number.isInteger(maxLength)||maxLength<1||maxLength>4)throw Error('Invalid demo alphabet or length');
  let total=0;for(let i=1;i<=maxLength;i++)total+=chars.length**i;
  return {chars,total,maxLength};
}
function progressSnapshot(checked,total,started){const seconds=(performance.now()-started)/1000;return {checked,total,percent:total?100*checked/total:0,hashesPerSec:seconds>0?checked/seconds:0};}
async function hashDemoSearch(algorithm,target,alphabet='abc',maxLength=3,onProgress=()=>{}){
  if(!demoHashes.includes(algorithm))throw Error('Unsupported demo hash');
  const wanted=target.replace(/\s/g,'').toLowerCase();
  if(!/^[0-9a-f]+$/.test(wanted)||wanted.length!==hashLengths[algorithm])throw Error('Invalid target hash length');
  const {chars,total}=hashDemoPlan(alphabet,maxLength);let checked=0;const started=performance.now();
  const report=()=>onProgress(progressSnapshot(checked,total,started));report();
  for(let length=1;length<=maxLength;length++){
    const indices=new Uint8Array(length);
    for(let i=0;i<chars.length**length;i++){
      let word='';for(const index of indices)word+=chars[index];
      const digest=await transform(algorithm,word);checked++;
      if(digest===wanted){report();return {found:true,word,checked,total};}
      if(checked%32===0)report();
      for(let p=length-1;p>=0;p--){if(++indices[p]<chars.length)break;indices[p]=0;}
    }
  }
  report();return {found:false,word:'',checked,total};
}
async function verifyHmac(message,key,target){
  if(!key)throw Error('Enter HMAC key');
  const t=target.replace(/\s/g,'');if(!/^[a-f0-9]{64}$/i.test(t))throw Error('Invalid target hash length');
  const k=await crypto.subtle.importKey('raw',bytes(key),{name:'HMAC',hash:'SHA-256'},false,['verify']);
  return crypto.subtle.verify('HMAC',k,unhex(t),bytes(message));
}
function textReadability(s){
  let n=0,letters=0,spaces=0,normal=0,digits=0,other=0,invalid=0;
  for(const c of s){
    n++;
    if(/[А-Яа-яЁёA-Za-z]/u.test(c))letters++;
    else if(/[ \t\r\n]/u.test(c))spaces++;
    else if(/[.,!?;:…«»“”‘’'()–—-]/u.test(c))normal++;
    else if(/[0-9]/u.test(c))digits++;
    else if(/[\p{Cc}\p{Cs}\p{Co}]/u.test(c)||c==='\ufffd')invalid++;
    else other++;
  }
  if(!n)return 0;
  let score=(letters+spaces*0.85+normal*0.2+digits*0.1-other*1.6-invalid*4)/n*100;
  if(n>12&&spaces===0)score-=22;
  if(n>12&&spaces/n>0.35)score-=15;
  if(n>12&&letters/n<0.5)score-=20;
  if(letters===0)score=Math.min(score,10);
  return Math.round(Math.max(0,Math.min(100,score)));
}
async function bruteForceCipher(input,selection='Auto',onProgress=()=>{}){
  if(!input.trim()||input.length>4096)throw Error('Invalid classical cipher input');
  const tasks=[],t=normalizeXorCipher(input);
  if(selection==='Auto'||selection==='Caesar Cipher')for(let n=1;n<=32;n++)tasks.push({algorithm:'Caesar Cipher',key:String(n)});
  if(selection==='Auto'||selection==='XOR'){
    const keys=Array.from('абвгдеёжзийклмнопрстуфхцчшщъыьэюяАБВГДЕЁЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ');
    for(let n=32;n<=126;n++)keys.push(String.fromCharCode(n));
    let validUtf16=false,validHex=false,validBase64=false;
    try{utf16Parts(t);validUtf16=true}catch{}
    try{unhex(t);validHex=true}catch{}
    try{ub64(t);validBase64=true}catch{}
    for(const key of keys){if(validUtf16)tasks.push({algorithm:'XOR',key,format:'utf16'});if(validHex)tasks.push({algorithm:'XOR',key,format:'hex'});if(validBase64)tasks.push({algorithm:'XOR',key,format:'base64'});}
  }
  const started=performance.now(),total=tasks.length,top=[];let checked=0;
  const report=()=>onProgress({...progressSnapshot(checked,total,started),unit:'вариантов/с'});report();
  for(const task of tasks){
    try{const value=await transform(task.algorithm,input,true,task.key,task.format||'auto');if(value!==input&&!xorTextWarning(value)){
      const score=textReadability(value);if(score>=35&&!top.some(r=>r.value===value&&r.algorithm===task.algorithm)){top.push({...task,value,score});top.sort((a,b)=>b.score-a.score);if(top.length>10)top.pop();}
    }}catch{}
    checked++;if(checked%16===0)report();
  }
  report();return top;
}

function possibleKeyCipher(s){
  const t=normalizeXorCipher(s);
  if(!t||identifyHash(t).length)return false;
  if(/^(?:0x)?[0-9a-f]{1,6}(?:\s*-\s*(?:0x)?[0-9a-f]{1,6})+$/i.test(t))return true;
  try{resolveXorFormat(t,true,'');return t.length>=8}catch{return false}
}

function cyclicXorDemo(language='ru',onProgress=()=>{}){
  // This demonstration generates its own public sample. It never accepts external ciphertext.
  const sample=language==='en'?{
    key:'key',
    plain:'The morning light was warm and clear. We walked along the river and talked about the things we wanted to learn. Every day brings another chance to notice the world around us. A little time spent reading and writing makes a difficult lesson easier to understand. The teacher asked the class to explain the answer in their own words.'
  }:{
    key:'ключ',
    plain:'Сегодня утром мы вышли на прогулку и увидели, как солнце освещает деревья. На улице было тихо, и можно было услышать пение птиц. Потом мы вернулись домой и продолжили читать книгу. Каждый день можно узнать что-то новое, если внимательно смотреть на мир вокруг. В конце урока учитель попросил нас объяснить решение своими словами.'
  };
  const codes=Array.from(sample.plain,(c,i)=>c.charCodeAt(0)^sample.key.charCodeAt(i%sample.key.length));
  const ciphertext=codes.map(n=>n.toString(16)).join('-');
  const keys=Array.from('абвгдеёжзийклмнопрстуфхцчшщъыьэюяАБВГДЕЁЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ');
  for(let n=32;n<=126;n++)keys.push(String.fromCharCode(n));
  const lengths=[2,3,4,5,6].filter(l=>codes.length>=l*2);
  const total=keys.length+lengths.reduce((n,l)=>n+l*keys.length+3**l,0),started=performance.now();
  const candidates=[],seen=new Set(),columns=[];let checked=0,phase='Односимвольные ключи';
  const report=()=>onProgress({...progressSnapshot(checked,total,started),unit:'проверок/с',phase});
  const tick=()=>{checked++;if(checked%64===0)report();};
  const evaluate=(key,min,method)=>{
    const value=codes.map((n,i)=>String.fromCharCode(n^key.charCodeAt(i%key.length))).join('');
    const score=textReadability(value);
    if(score>=min&&!seen.has(value)){seen.add(value);candidates.push({algorithm:'XOR',format:'utf16',key,value,score,method});}
    tick();
  };
  report();
  for(const key of keys)evaluate(key,35,'Один символ');
  for(const l of lengths){
    phase='Столбцы: L = '+l;report();
    const best=[];
    for(let pos=0;pos<l;pos++){
      const column=[];
      for(let i=pos;i<codes.length;i+=l)column.push(codes[i]);
      const ranking=[];
      for(const key of keys){
        let weight=0;
        for(const n of column){
          const c=String.fromCharCode(n^key.charCodeAt(0));
          if(c===' ')weight+=2;
          else if(/[оеаинтсрвлкмдпуяыьгзбчйхжшюцщэфъё]/i.test(c)&&language!=='en')weight+=1;
          else if(/[etaoinshrdlucmfwypvbgkjqxz]/i.test(c)&&language==='en')weight+=1;
          else if(/[.,!?;:–—-]/.test(c))weight+=0.1;
          else weight-=3;
        }
        ranking.push({key,weight:weight/column.length});tick();
      }
      ranking.sort((a,b)=>b.weight-a.weight);
      best.push(ranking.slice(0,3).map(r=>r.key));
      columns.push({length:l,position:pos+1,best:ranking.slice(0,3).map(r=>({key:r.key,score:Math.round(r.weight*100)/100}))});
    }
    phase='Полные варианты: L = '+l;report();
    for(let i=0;i<3**l;i++){
      let key='',index=i;for(let pos=0;pos<l;pos++){key+=best[pos][index%3];index=Math.floor(index/3);}
      evaluate(key,65,'Столбцы L='+l);
    }
  }
  phase='Завершено';report();
  candidates.sort((a,b)=>b.score-a.score);
  return {ciphertext,reference:sample,results:candidates.slice(0,10),matched:candidates.some(r=>r.value===sample.plain),columns,checked,total};
}

function traceResult(a,s,out,decode,add){
  const show=v=>JSON.stringify(v);
  if(a==='XOR'){add('Готовый текст или шифр находится в поле «Результат».');return}
  if(/^(SHA-|CRC|HMAC)/.test(a)){add('Вход: '+bytes(s).length+' байт.');add('Получен хеш: '+out);add('Внутренние раунды Web Crypto API недоступны; обратного декодирования нет.');return}
  if(['Hex','Base16','UTF-8','Binary','Octal','Decimal','ASCII'].includes(a)){
    const radix=a==='Binary'?2:a==='Octal'?8:['Decimal','ASCII'].includes(a)?10:16;
    const b=bytes(decode?out:s),width=radix===2?8:radix===8?3:radix===16?2:1;
    for(let i=0;i<Math.min(b.length,200);i++){const code=b[i].toString(radix).padStart(width,'0');const label=b[i]===32?'пробел':b[i]>=33&&b[i]<=126?show(String.fromCharCode(b[i])):'байт UTF-8';add((i+1)+'. '+(decode?code+' → '+b[i]+' ('+label+')':b[i]+' ('+label+') → '+code));}if(b.length>200)add('Показано 200 из '+b.length+' байт.');return;
  }
  if(['Base64','Base64 URL'].includes(a)){
    const b=bytes(decode?out:s),encoded=decode?s.replace(/\s/g,''):out;
    for(let i=0;i<Math.min(b.length,600);i+=3){const group=Array.from(b.subarray(i,i+3),x=>x.toString(2).padStart(8,'0')).join('');const six=group.padEnd(Math.ceil(group.length/6)*6,'0').match(/.{6}/g)||[];const token=encoded.slice(i/3*4,i/3*4+4);const detail=group+' → '+six.join(' ')+' (индексы '+six.map(x=>parseInt(x,2)).join(', ')+')';add((i/3+1)+'. '+(decode?show(token)+' → '+six.join(' ')+' → '+group:detail+' → '+show(token)));}if(b.length>600)add('Показаны первые 200 групп.');return;
  }
  if(['ROT5','ROT5 RU','ROT13','ROT18','ROT47','ROT47 RU','Atbash','Caesar Cipher','Reverse Text'].includes(a)){const left=Array.from(s),right=Array.from(out);for(let i=0;i<Math.min(left.length,200);i++){const j=a==='Reverse Text'?left.length-1-i:i;add((i+1)+'. '+show(left[j])+' → '+show(right[i]));}if(left.length>200)add('Показаны первые 200 символов.');return;}
  add('Исходное значение (до 300 символов): '+show(s.slice(0,300)));add('После применения '+a+' (до 300 символов): '+show(out.slice(0,300)));add('Для этого алгоритма отображается результат этапа, а не внутренние вычисления.');
}
const note=log=>self.postMessage({log});
function describe(a,decode,format){if(a==='XOR')return 'XOR: '+(decode?'чтение шифра и применение ключа':'применение ключа и запись шифра')+'; формат '+(format||'auto')+'.';if(a==='HMAC'||/^(SHA-|CRC)/.test(a))return 'Вычисление цифрового отпечатка; обратного преобразования нет.';if(/^(Base|Hex|Binary|Octal|Decimal|ASCII|UTF-8)/.test(a))return decode?'Проверка формата и преобразование в текст UTF-8.':'Преобразование текста UTF-8 в выбранное представление.';return 'Применение правил алгоритма '+a+'.';}
self.onmessage=async({data:d})=>{try{let output='',results=[],trace=[],warning='',summary='',keySuggested=false,demoInput;const add=d.trace?line=>{if(trace.length<220)trace.push(line)}:null;note('Обработка запущена в отдельном потоке браузера.');if(d.mode==='Cipher Demo'&&['XOR Columns RU','XOR Columns EN'].includes(d.algorithm)){
  note('Демонстрация циклического XOR на встроенном примере. Проверяются длины ключа 2–6, три кандидата на позицию.');
  const demo=cyclicXorDemo(d.algorithm.endsWith('EN')?'en':'ru',progress=>self.postMessage({progress}));
  demoInput=demo.ciphertext;
  results=demo.results.map(c=>({...c,chain:[c.algorithm+' / '+c.method]}));
  output=results[0]?.value??'';
  summary='Демонстрация: '+demo.checked+' проверок. '+(demo.matched?'Исходный текст найден среди кандидатов.':'Точное совпадение не найдено.');
  note(summary);
  if(add){for(const col of demo.columns)add('L = '+col.length+', столбец '+col.position+': '+col.best.map(x=>JSON.stringify(x.key)+' ('+x.score+')').join(', '));add('Контрольный исходный текст: '+demo.reference.plain);add('Контрольный ключ: '+demo.reference.key);}
}else if(d.mode==='Cipher Demo'){note('Анализ введённого текста: сдвиги Цезаря или односимвольный XOR. Постолбцовый анализ доступен отдельно на встроенных примерах.');const candidates=await bruteForceCipher(d.input,d.algorithm,progress=>self.postMessage({progress}));results=candidates.map(c=>({...c,chain:[c.algorithm+(c.format?' / '+c.format:'')]}));output=results[0]?.score>=75?results[0].value:'';summary=results.length?(output?'Найдено вариантов: '+results.length+'.':'Убедительного результата нет. Возможных вариантов: '+results.length+'.')+' Оценка текста не подтверждает ключ.':'Читаемых вариантов не найдено. Проверены только классические сдвиги или односимвольные ключи.';}else if(d.mode==='Hash Demo'&&d.algorithm==='HMAC'){const match=await verifyHmac(d.hmacMessage,d.key,d.input);output=match?'HMAC совпадает':'HMAC не совпадает';summary='Проверка известного ключа завершена.';note(summary);}else if(d.mode==='Hash Demo'){note('Учебный перебор: проверка ограниченного набора коротких строк, локально.');const found=await hashDemoSearch(d.algorithm,d.input,d.demoAlphabet,d.demoLength,progress=>self.postMessage({progress}));output=found.word;summary=found.found?'Найдено совпадение: проверено '+found.checked+' из '+found.total+'.':'Совпадений нет: проверено '+found.checked+' из '+found.total+'.';note(summary);if(add){add('Алгоритм: '+d.algorithm);add(summary);if(found.found)add('Хеш найденной строки совпадает с заданным.');}if(found.found)results=[{chain:[d.algorithm],value:found.word}];}else if(d.mode==='Auto Detect'){note('Проверка допустимых символов, форматов и читаемости; глубина до 3 уровней.');results=await detect(d.input);note('Найдено вариантов: '+results.length+'. Повторяющиеся результаты исключены.');for(const r of results.slice(0,12))note('Вариант: '+r.chain.join(' → ')+'; читаемость '+r.score+'/100 (не вероятность).');output=results[0]?.value??'';const possible=identifyHash(d.input);if(possible.length){const message='Строка похожа на хеш: '+possible.join(', ')+'. Длина не подтверждает алгоритм; это может быть обычный HEX. Хеш нельзя декодировать обратно.';note(message);if(!results.length){output=message;summary='Обнаружен возможный хеш.';}}else if(!results.length&&possibleKeyCipher(d.input)){keySuggested=true;summary='Не найден открытый текст. Возможно, нужен ключ.';note(summary);}}else if(d.mode==='Pipeline'){let s=d.input;const steps=d.steps.split(/\n/).map(x=>x.trim()).filter(Boolean);if(d.reverse)steps.reverse();for(let i=0;i<steps.length;i++){const a=steps[i];note('Этап '+(i+1)+' из '+steps.length+': '+a+'. '+describe(a,d.reverse));const before=s;s=await transform(a,s,d.reverse,d.key,'auto',add);if(add)traceResult(a,before,s,d.reverse,add);note('Этап завершён: '+bytes(s).length+' байт.');results.push({chain:[a],value:s})}output=s}else{if(d.algorithm==='XOR'&&d.mode==='Decode'&&normalizeXorCipher(d.input)!==d.input)note('Исправлены типографские дефисы, невидимые символы или пробелы при копировании.');const candidates=d.algorithm==='XOR'&&d.mode==='Decode'?await xorDecodeCandidates(d.input,d.key,d.xorFormat):null;const format=candidates?candidates[0].format:d.algorithm==='XOR'?resolveXorFormat(d.input,d.mode==='Decode',d.key,d.xorFormat):d.xorFormat;if(d.algorithm==='XOR'){self.postMessage({xorResolved:format});note('Формат XOR: '+format+(d.xorFormat==='auto'?' (автоматический выбор; возможна неоднозначность)':' (вручную)'));}note(describe(d.algorithm,d.mode==='Decode',format));output=candidates&&!add?candidates[0].value:await transform(d.algorithm,d.input,d.mode==='Decode',d.key,format,add);if(candidates?.length>1){note('Проверены два представления Unicode с тем же ключом. Оценка читаемости не подтверждает правильность ключа.');results=candidates.map(c=>({chain:[c.format==='utf16'?'UTF-16':'Unicode code points'],value:c.value,score:c.score}));}if(add)traceResult(d.algorithm,d.input,output,d.mode==='Decode',add);if(d.algorithm==='XOR'&&d.mode==='Decode'){warning=xorTextWarning(output)||(candidates&&candidates[0].score<55?'Результат выглядит нечитаемым. Проверьте точный ключ и исходный алгоритм.':'');if(warning)note('Предупреждение: '+warning);else note('XOR не проверяет подлинность ключа. Читаемый результат не гарантирует правильность.');}note('Преобразование завершено.')}if(add&&d.mode==='Auto Detect')for(const r of results.slice(0,12)){add(r.chain.join(' → '));r.stages.forEach((v,i)=>add('Этап '+(i+1)+': '+JSON.stringify(v.slice(0,300))))}self.postMessage({output,results,trace,warning,summary,keySuggested,demoInput})}catch(e){self.postMessage({error:e.message})}};