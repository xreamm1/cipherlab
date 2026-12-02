const dictionaryCodes=["ar", "bg", "bn", "bs", "ca", "cs", "da", "de", "el", "en", "es", "et", "eu", "fa", "fi", "fr", "gl", "he", "hr", "hu", "id", "is", "it", "ka", "ko", "lt", "lv", "mk", "ml", "ms", "nl", "no", "pl", "pt", "pt_br", "ro", "ru", "sk", "sl", "sq", "sr", "sv", "th", "tr", "uk", "vi", "ze_en", "ze_zh", "zh_cn", "zh_tw"];
const te=new TextEncoder(), td=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true});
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
case 'Base64 URL':if(!decode)return b64(b).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');if(!/^[A-Za-z0-9_-]*={0,2}$/.test(s)||(s.includes('=')&&s.length%4!==0))throw Error('Invalid Base64 URL');return td.decode(ub64(s.replace(/-/g,'+').replace(/_/g,'/').padEnd(Math.ceil(s.length/4)*4,'=')));
case 'Base32':case 'Base32 Hex':{const alphabet=a==='Base32'?alph32:'0123456789ABCDEFGHIJKLMNOPQRSTUV';return decode?td.decode(dec32(s,alphabet)):enc32(b,alphabet)}
case 'Binary':case 'Octal':case 'Decimal':case 'ASCII':{const r=a==='Binary'?2:a==='Octal'?8:10;if(!decode)return Array.from(b,x=>x.toString(r).padStart(r===2?8:r===8?3:1,'0')).join(' ');if(!s.trim())return '';const arr=s.trim().split(/\s+/).map(x=>{if(!(r===2?/^[01]+$/:r===8?/^[0-7]+$/:/^\d+$/).test(x))throw Error('Invalid byte');const n=parseInt(x,r);if(n>255)throw Error('Byte overflow');return n});return td.decode(Uint8Array.from(arr))}
case 'UTF-8':return decode?td.decode(unhex(s)):hex(b);
case 'Unicode Escape':if(decode&&/\\(?!u[0-9a-f]{4})/i.test(s))throw Error('Invalid Unicode escape');return decode?s.replace(/\\u([0-9a-f]{4})/gi,(_,x)=>String.fromCharCode(parseInt(x,16))):s.split('').map(c=>'\\u'+c.charCodeAt(0).toString(16).padStart(4,'0')).join('');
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
case 'CRC32':if(decode)throw Error('Hash cannot be decoded');return crc32(b);
case 'HMAC':{if(decode)throw Error('Hash cannot be decoded');if(!globalThis.crypto?.subtle)throw Error('Web Crypto unavailable');if(!key)throw Error('Enter HMAC key');const k=await crypto.subtle.importKey('raw',bytes(key),{name:'HMAC',hash:'SHA-256'},false,['sign']);return hex(new Uint8Array(await crypto.subtle.sign('HMAC',k,b)))}
default:if(hashes.includes(a)){if(decode)throw Error('Hash cannot be decoded');if(!globalThis.crypto?.subtle)throw Error('Web Crypto unavailable');return hex(new Uint8Array(await crypto.subtle.digest(a,b)));}throw Error('Unknown algorithm: '+a)
}}
async function detect(s,depth=3){if(s.length>200000)throw Error('Detection input too large');if(!Number.isInteger(depth)||depth<1||depth>5)throw Error('Invalid detection depth');const seen=new Set([s]),results=[],queue=[{value:s,chain:[],stages:[]}];const candidates=['Hex','Base32','Base32 Hex','Base64','Base64 URL','Binary','Octal','Decimal','URL Encoding','Unicode Escape','JSON Escape'];while(queue.length&&results.length<48){const p=queue.shift();if(p.chain.length>=depth)continue;for(const a of candidates){if(results.length>=48)break;try{const value=await transform(a,p.value,true);if(!value||seen.has(value)||value.length>200000)continue;seen.add(value);const chars=Array.from(value),score=Math.round(100*chars.filter(c=>/[\p{L}\p{N}\p{P}\p{Zs}\r\n\t]/u.test(c)).length/chars.length);if(score<75)continue;const item={value,chain:[...p.chain,a],stages:[...p.stages,value],score};results.push(item);queue.push(item)}catch{}}}return results.sort((a,b)=>b.score-a.score||a.chain.length-b.chain.length)}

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
let dictionaryWords=null, learnedWords=new Map(), learnedMethods={};
function configureScoring(wordLists=[],learning={}){
  dictionaryWords=wordLists.length?new Set(['фембой','томбой','хз']):null;
  if(dictionaryWords)for(const text of wordLists)for(const line of text.split(/\r?\n/)){const word=line.trim().split(/\s+/)[0]?.normalize('NFC').toLowerCase();if(word&&word.length<=80)dictionaryWords.add(word);}
  learnedWords=new Map(Object.entries(learning.words||{}).filter(([w,n])=>w.length<=80&&Number.isFinite(n)&&n>0).slice(0,1000));
  learnedMethods=Object.fromEntries(Object.entries(learning.methods||{}).filter(([a,n])=>a.length<=80&&Number.isFinite(n)&&n>0).slice(0,50));
  return dictionaryWords?.size||0;
}
function wordCoverage(text){
  const tokens=text.normalize('NFC').toLowerCase().match(/\p{L}+(?:['’]\p{L}+)*/gu)||[];
  let known=0,total=0;for(const token of tokens){total+=token.length;if(dictionaryWords?.has(token)||learnedWords.has(token))known+=token.length;}
  return total?100*known/total:0;
}
function candidateTextScore(value){
  const baseline=textReadability(value)*.55+languageScore(value)*.45;
  const coverage=wordCoverage(value);
  return Math.round(dictionaryWords?baseline*.65+coverage*.35:learnedWords.size?Math.min(100,baseline+coverage*.1):baseline);
}
function rememberCandidate(model,value,chain=[]){
  const words={...model?.words},methods={...model?.methods};
  for(const word of new Set((value.normalize('NFC').toLowerCase().match(/\p{L}+(?:['’]\p{L}+)*/gu)||[]).filter(w=>w.length>=2&&w.length<=80)))words[word]=Math.min(100,(Number(words[word])||0)+1);
  for(const method of chain)if(typeof method==='string'&&method.length<=80)methods[method]=Math.min(100,(Number(methods[method])||0)+1);
  return {version:1,words:Object.fromEntries(Object.entries(words).sort((a,b)=>b[1]-a[1]).slice(0,1000)),methods:Object.fromEntries(Object.entries(methods).sort((a,b)=>b[1]-a[1]).slice(0,50))};
}
// Letter frequencies break readability ties between otherwise printable candidates.
function languageScore(s){
  const frequencies=[['abcdefghijklmnopqrstuvwxyz',[8.17,1.49,2.78,4.25,12.70,2.23,2.02,6.09,6.97,.15,.77,4.03,2.41,6.75,7.51,1.93,.10,5.99,6.33,9.06,2.76,.98,2.36,.15,1.97,.07]],['абвгдеёжзийклмнопрстуфхцчшщъыьэюя',[8.01,1.59,4.54,1.70,2.98,8.45,.04,.94,1.65,7.35,1.21,3.49,4.40,3.21,6.70,10.97,2.81,4.73,5.47,6.26,2.62,.26,.97,.48,1.44,.73,.36,.04,1.90,1.74,.32,.64,2.01]]];
  const text=s.toLowerCase();let weighted=0,total=0;
  for(const [alphabet,freq] of frequencies){const counts=new Array(alphabet.length).fill(0);for(const c of text){const i=alphabet.indexOf(c);if(i>=0)counts[i]++;}const n=counts.reduce((a,b)=>a+b,0);if(!n)continue;let chi=0;counts.forEach((v,i)=>{const expected=n*freq[i]/100;chi+=(v-expected)**2/expected;});weighted+=n*100/(1+chi/n/4);total+=n;}
  const common=(text.match(/(?:^|[^a-zа-яё])(the|and|hello|world|this|is|test|with|you|привет|мир|это|тест|как|дела|что|для|на|и|в)(?=$|[^a-zа-яё])/gu)||[]).length;
  return Math.min(100,Math.round((total?weighted/total:0)+Math.min(15,common*5)));
}
async function bruteForceCipher(input,selection='Auto',onProgress=()=>{}){
  if(!input.trim()||input.length>4096)throw Error('Invalid classical cipher input');
  const tasks=[],t=normalizeXorCipher(input);
  if(selection==='Auto'||selection==='Caesar Cipher')for(let n=1,period=/[A-Za-z]/.test(input)?(/[А-Яа-яЁё]/.test(input)?858:26):33;n<period;n++)tasks.push({algorithm:'Caesar Cipher',key:String(n)});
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
      let score=candidateTextScore(value);let intermediate=false;if(/^(?:[0-9a-f]{2})+$/i.test(value)||/^[A-Za-z0-9+/_-]+={0,2}$/.test(value)||/%[0-9a-f]{2}|\\u[0-9a-f]{4}/i.test(value)){for(const decoded of await detect(value,1)){const decodedScore=candidateTextScore(decoded.value);if(decodedScore>score){score=decodedScore;intermediate=true;}}}if(score>=35&&!top.some(r=>r.value===value&&r.algorithm===task.algorithm)){top.push({...task,value,score,intermediate});top.sort((a,b)=>b.score-a.score);if(top.length>10)top.pop();}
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

// Statistical candidates require repeated observations; short ciphertext cannot identify a long key.
function repeatingXorCandidates(input,onProgress=()=>{}){
  let codes;try{codes=utf16Parts(normalizeXorCipher(input));}catch{return [];}
  if(codes.length<48||codes.length>2048)return [];
  const keys=Array.from('абвгдеёжзийклмнопрстуфхцчшщъыьэюяАБВГДЕЁЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ');
  for(let n=32;n<=126;n++)keys.push(String.fromCharCode(n));
  const maxLength=Math.min(12,Math.floor(codes.length/12)),top=[],seen=new Set();let checked=0;
  const total=Array.from({length:maxLength-1},(_,i)=>(i+2)*keys.length+Math.min(64,4**(i+2))).reduce((a,b)=>a+b,0),started=performance.now();
  const report=()=>onProgress({...progressSnapshot(checked,total,started),phase:'Повторяющийся XOR: статистические кандидаты',unit:'проверок/с'});
  for(let length=2;length<=maxLength;length++){
    let beam=[{key:'',weight:0}];
    for(let position=0;position<length;position++){
      const ranking=[];
      for(const key of keys){
        let column='';for(let i=position;i<codes.length;i+=length)column+=String.fromCharCode(codes[i]^key.charCodeAt(0));
        const weight=xorTextWarning(column)?-100:textReadability(column)*.3+languageScore(column)*.7;
        ranking.push({key,weight});checked++;
      }
      ranking.sort((a,b)=>b.weight-a.weight);
      beam=beam.flatMap(prefix=>ranking.slice(0,4).map(candidate=>({key:prefix.key+candidate.key,weight:prefix.weight+candidate.weight}))).sort((a,b)=>b.weight-a.weight).slice(0,64);
      report();
    }
    for(const candidate of beam){
      const value=codes.map((n,i)=>String.fromCharCode(n^candidate.key.charCodeAt(i%length))).join('');checked++;
      const score=candidateTextScore(value);
      if(score>=70&&!xorTextWarning(value)&&!seen.has(value)){seen.add(value);top.push({algorithm:'XOR',format:'utf16',key:candidate.key,value,score,method:'Статистический поиск повторяющегося ключа',statistical:true});}
    }
  }
  report();return top.sort((a,b)=>(b.score-b.key.length*.2)-(a.score-a.key.length*.2)).slice(0,10);
}

// Require several syntax signals; ordinary prose and a single keyword are inconclusive.
function identifyCodeLanguage(input){
  const s=input.slice(0,20000),rules=[
    ['Rust',[/\buse\s+(?:std|core|alloc)::/,/\bfn\s+\w+\s*[<(]/,/\blet\s+mut\s+\w+/,/\b(?:impl|struct|enum)\s+\w+/,/\b(?:Box::pin|PhantomPinned|PhantomData|Option<|Result<)/,/\b(?:println|print|vec|format)!\s*[\[(]/]],
    ['TypeScript',[/\binterface\s+\w+\s*[{<]/,/\btype\s+\w+(?:<[^>]+>)?\s*=/,/\b(?:const|let)\s+\w+\s*:\s*[A-Za-z]/,/\b(?:export|import)\s/,/\bfunction\s+\w+\s*\(/]],
    ['Python',[/^\s*(?:async\s+)?def\s+\w+\s*\([^\n]*\)\s*(?:->[^:]+)?:/m,/^\s*(?:from\s+\w+\s+import|import\s+\w+)/m,/^\s*class\s+\w+[^\n]*:/m,/^\s{2,}\S/m,/\b(?:print|range|len)\s*\(/]],
    ['Go',[/^\s*package\s+\w+/m,/\bfunc\s+(?:\([^)]*\)\s*)?\w+\s*\(/,/\w+\s*:=/,/\bfmt\.(?:Println|Printf|Sprintf)\s*\(/]],
    ['C#',[/\busing\s+System(?:\.|;)/,/\bnamespace\s+[\w.]+/,/\bConsole\.Write(?:Line)?\s*\(/,/\b(?:public|private|internal)\s+(?:static\s+)?class\s+\w+/]],
    ['Java',[/\bimport\s+java\./,/\bSystem\.out\.print(?:ln)?\s*\(/,/\bpublic\s+class\s+\w+/,/\bpublic\s+static\s+void\s+main\s*\(/]],
    ['C++',[/^\s*#include\s*[<"]/m,/\bstd::/,/\b(?:cout|cin)\s*(?:<<|>>)/,/\btemplate\s*</]],
    ['C',[/^\s*#include\s*[<"][^>"\n]+\.h[>"]/m,/\bint\s+main\s*\(/,/\b(?:printf|scanf|malloc|free)\s*\(/]],
    ['PHP',[/<\?php\b/,/\$[A-Za-z_]\w*\s*=/,/\b(?:echo|require_once|include_once)\b/,/\bfunction\s+\w+\s*\(/]],
    ['JavaScript',[/\b(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*=/,/\bfunction\s*\w*\s*\(/,/=>/,/\b(?:console\.log|document\.querySelector|JSON\.stringify)\s*\(/,/\b(?:export|import)\s/]],
    ['SQL',[/\bSELECT\s+(?:DISTINCT\s+)?[\w*"`]/i,/\bFROM\s+[\w"`]/i,/\b(?:WHERE|GROUP\s+BY|ORDER\s+BY|JOIN)\s/i,/\bCREATE\s+TABLE\s+\w+/i]],
    ['HTML',[/<!doctype\s+html\b/i,/<html(?:\s[^>]*)?>/i,/<(?:head|body|div|p|script)\b[^>]*>/i,/<\/(?:html|body|div|p)>/i]],
    ['CSS',[/[.#][\w-]+(?:[^{}]*)\{/,/\b(?:color|display|margin|padding|font-size|background)\s*:[^;{}]+[;}]/,/\{[^{}]*;[^{}]*\}/]],
    ['Bash',[/^#!.*\b(?:bash|sh)\b/m,/\b(?:then|fi|esac|done)\b/,/\$\{?[A-Za-z_]\w*/,/^\s*(?:echo|export|source)\s/m]]
  ];
  const ranked=rules.map(([language,patterns])=>({language,matches:patterns.filter(pattern=>pattern.test(s)).length})).filter(r=>r.matches>=2).sort((a,b)=>b.matches-a.matches);
  if(ranked[0]?.language==='SQL'&&!/[;\n]|\b(?:WHERE|JOIN|GROUP\s+BY|ORDER\s+BY|CREATE\s+TABLE)\b/i.test(s))return null;
  if(ranked.length&&(ranked.length===1||ranked[0].matches>ranked[1].matches))return ranked[0].language;
  if(/^\s*[\[{]/.test(s))try{const value=JSON.parse(input);if(value&&typeof value==='object')return 'JSON';}catch{}
  return null;
}

async function autoDetect(input,onProgress=()=>{},options={}){
  if(input.length>200000)throw Error('Detection input too large');
  const {key='',maxDepth=24}=options;
  if(!Number.isInteger(maxDepth)||maxDepth<1||maxDepth>24)throw Error('Invalid detection depth');
  const originalLanguage=identifyCodeLanguage(input);if(originalLanguage){onProgress({checked:1,total:1,percent:100});return [{value:input,chain:[],stages:[],keys:[],score:100,rank:200,language:originalLanguage,alreadyPlain:true}];}
  const textScore=value=>candidateTextScore(value);
  const seen=new Set([input]),results=[],queue=[{value:input,chain:[],stages:[],keys:[],guesses:0,suppliedKey:false,rank:0}];let checked=0;
  while(queue.length&&checked<64){
    // Decode structural layers before spending the budget on guessed cipher keys.
    queue.sort((a,b)=>a.guesses-b.guesses||b.rank-a.rank||a.chain.length-b.chain.length);
    const source=queue.shift();if(source.chain.length>=maxDepth)continue;
    const add=c=>{
      if(!c.value||c.value.length>200000||seen.has(c.value))return;
      seen.add(c.value);
      const guesses=source.guesses+(c.guessed?1:0),suppliedKey=source.suppliedKey||!!c.suppliedKey;
      const language=identifyCodeLanguage(c.value);const score=language?100:textScore(c.value),methodBonus=Math.min(6,Math.log2(1+(learnedMethods[c.chain[0]]||0))*2),rank=score+(language?100:0)+methodBonus+(suppliedKey?25:0)-Math.max(0,guesses-1)*12-(source.suppliedKey&&c.guessed?20:0);
      const needsKey=!key&&!source.heuristic&&!c.heuristic&&/^(?:0x)?[0-9a-f]{1,6}(?:\s*-\s*(?:0x)?[0-9a-f]{1,6})+$/i.test(c.value);
      const item={...c,needsKey,language,chain:[...source.chain,...c.chain],stages:[...source.stages,c.value],keys:[...source.keys,...(c.key!==undefined?[{algorithm:c.algorithm,key:c.key}]:[])],heuristic:source.heuristic||c.heuristic,suppliedKey,guesses,score,rank};
      results.push(item);if(!language)queue.push(item);
    };
    for(const c of await detect(source.value,1))add(c);
    if(source.value.trim()&&source.value.length<=4096){
      if(key){
        try{for(const c of await xorDecodeCandidates(source.value,key))add({...c,algorithm:'XOR',key,chain:['XOR / '+c.format],heuristic:true,suppliedKey:true});}catch{}
        if(/^-?\d+$/.test(key))try{add({value:await transform('Caesar Cipher',source.value,true,key),algorithm:'Caesar Cipher',key,chain:['Caesar Cipher'],heuristic:true,suppliedKey:true});}catch{}
      }
      if(source.guesses<2&&!source.suppliedKey){
        for(const c of [...(await bruteForceCipher(source.value,'Auto')).slice(0,4),...(source.guesses===0?repeatingXorCandidates(source.value).slice(0,2):[])])add({...c,chain:[c.algorithm+(c.format?' / '+c.format:'')],heuristic:true,guessed:true});
        for(const algorithm of ['Atbash','ROT47','ROT5'])add({value:await transform(algorithm,source.value,true),chain:[algorithm],heuristic:true,guessed:true});
      }
    }
    checked++;onProgress({checked,total:64,percent:Math.min(99,checked/64*100),phase:'Слой '+(source.chain.length+1),unit:'этапов'});
  }
  onProgress({checked,total:checked,percent:100,phase:'Завершено',unit:'этапов'});
  results.sort((a,b)=>b.rank-a.rank||a.chain.length-b.chain.length);
  const visible=results.filter(r=>r.score>=55||r.needsKey),selected=visible.slice(0,48);
  const pending=visible.filter(r=>r.needsKey).sort((a,b)=>b.chain.length-a.chain.length)[0];
  if(pending&&!selected.includes(pending)){if(selected.length===48)selected.pop();selected.push(pending);}
  return selected;
}

const modeNames={"Encode":"Закодировать","Decode":"Раскодировать","Auto Detect":"Расшифровать","Hash":"Получить хеш","Hash Demo":"Перебор хешей","Cipher Demo":"Перебор шифров","Pipeline":"Цепочка действий"}, modeTips={"Encode":"Введите обычный текст и выберите формат, в который его нужно преобразовать.","Decode":"Вставьте закодированный текст и выберите известный способ. Для шифра с ключом введите правильный ключ.","Auto Detect":"Вставьте конечный шифр: сайт попробует распознать цепочку. Для длинного XOR введите известный ключ. Кандидаты без ключа — предположения.","Hash":"Создайте цифровой отпечаток текста. Восстановить исходный текст из хеша нельзя.","Hash Demo":"Проверьте учебный хеш среди коротких комбинаций букв. Это не восстановление паролей. Нажмите «Учебный перебор» для запуска.","Pipeline":"Укажите несколько названий алгоритмов по одному в строке. Они будут применяться по очереди."}, errors={"Invalid hex":"Неверный HEX: нужны пары цифр 0–9 или букв A–F.","Invalid Base64":"Неверный формат Base64.","Noncanonical Base64":"Некорректное окончание Base64.","Invalid Base32":"Неверный формат Base32.","Invalid Base32 padding":"Некорректное окончание Base32.","Invalid Base64 URL":"Неверный формат Base64 URL.","Invalid byte":"Неверное число.","Byte overflow":"Число больше 255.","Enter integer shift":"Введите целое число — величину сдвига.","Enter a key (text or hex:...)":"Введите ключ: обычный текст или HEX с префиксом hex:.","UTF-16 XOR requires a text key":"Для UTF-16 нужен текстовый ключ.","Expected UTF-16 hex units separated by hyphens":"Введите шестнадцатеричные числа через дефис, например 42c-427.","Enter a nonempty key":"Введите непустой ключ.","Expected 8-bit binary groups":"Введите двоичные группы по 8 цифр.","Unknown XOR format":"Неизвестный формат XOR.","Enter HMAC key":"Введите ключ для HMAC.","URI malformed":"Неверная URL-кодировка."}, names={"Hex":"HEX — шестнадцатеричный","Binary":"Binary — двоичный","Octal":"Octal — восьмеричный","Decimal":"Decimal — десятичный","Unicode Escape":"Unicode Escape — коды символов","URL Encoding":"URL Encoding — для ссылок","JSON Escape":"JSON Escape — для JSON","Reverse Text":"Reverse Text — текст наоборот","Caesar Cipher":"Caesar Cipher — шифр Цезаря","Atbash":"Atbash — Атбаш (RU/EN)","ROT5 RU":"ROT5 RU — цифры и русские буквы","ROT47 RU":"ROT47 RU — ASCII и русские буквы","ROT13":"ROT13 — RU/EN","ROT18":"ROT18 — RU/EN","ASCII":"ASCII — числа (байты UTF-8)","XOR Columns RU":"XOR — столбцы (русский пример)","XOR Columns EN":"XOR — столбцы (английский пример)"};
function explainError(e){if(e==='Invalid pipeline length')return 'В цепочке должно быть от 1 до 12 этапов.';if(e==='Pipeline result too large')return 'Результат цепочки превышает 2 миллиона символов.';if(e==='Detection input too large')return 'Для авторасшифровки используйте не более 200 000 символов.';if(e==='Hash cannot be decoded')return 'Хеш нельзя раскодировать. Уберите хеширование из обратной цепочки.';if(e==='Web Crypto unavailable')return 'Для SHA и HMAC откройте сайт через HTTPS или localhost.';if(e==='Invalid Unicode escape')return 'Неверный Unicode Escape: после обратной косой черты нужны u и четыре цифры HEX.';if(e==='Invalid classical cipher input')return 'Для перебора классического шифра введите от 1 до 4096 символов.';if(e==='Invalid target hash length')return 'Длина или символы хеша не соответствуют выбранному алгоритму.';if(e==='Invalid demo alphabet or length')return 'Для учебного перебора выберите от 1 до 6 разных букв и длину от 1 до 4.';if(e==='Unsupported demo hash')return 'Этот алгоритм не поддерживается в учебном переборе.';if(e==='Invalid Unicode XOR group'||e==='Invalid Unicode XOR result')return 'Недопустимое значение Unicode. Проверьте шифр и ключ.';if(e.startsWith('Invalid UTF-16 group: '))return 'Неверная группа UTF-16 №'+e.split(': ')[1]+'. Нужны 1–4 цифры HEX (0–9, A–F) в каждой группе. Проверьте лишние дефисы или символы.';if(e==='Unrecognized XOR ciphertext format')return 'Формат XOR не определён. Проверьте исходный текст.';return errors[e]||(/utf-8/i.test(e)?'Результат не является текстом UTF-8. Проверьте ключ и формат.':e.startsWith('Unknown algorithm:')?'Неизвестный алгоритм в цепочке.':'Не удалось преобразовать текст. Проверьте способ, формат и ключ.')}
function log(message){const list=$('log'),item=document.createElement('li');item.textContent=new Date().toLocaleTimeString('ru-RU')+' — '+message;list.append(item);while(list.children.length>500)list.firstElementChild.remove();list.scrollTop=list.scrollHeight;}
const $=id=>document.getElementById(id);let mode='Encode',worker,timer,start;const input=$('input'),output=$('output'),algorithm=$('algorithm'),status=$('status');const setStatus=s=>status.textContent=s;
const learningStorage='cipherlab-learning-v1';let learning={version:1,words:{},methods:{}};
try{const saved=JSON.parse(localStorage.getItem(learningStorage)||'null');if(saved?.version===1)learning=rememberCandidate(saved,'',[]);}catch{}
function learningStatus(){ $('learningstatus').textContent='Локально запомнено слов: '+Object.keys(learning.words).length+'.'; }
function learnSelection(result){
  if(!$('learn').checked)return;
  learning=rememberCandidate(learning,result.value,result.chain);
  try{localStorage.setItem(learningStorage,JSON.stringify(learning));}catch{setStatus('Выбран вариант. Память недоступна: обучение действует до закрытия вкладки.');}
  learningStatus();
}
$('learningreset').onclick=()=>{learning={version:1,words:{},methods:{}};try{localStorage.removeItem(learningStorage);}catch{}learningStatus();schedule();setStatus('Локальное обучение сброшено.');};
learningStatus();
const languageLabels=new Intl.DisplayNames(['ru'],{type:'language'});
for(const code of dictionaryCodes){let label;try{label=languageLabels.of(code.replace('_','-'));}catch{}$('dictionary').add(new Option(label||code,code));}
function counts(){const language=output.value?identifyCodeLanguage(output.value):null;$('resultlanguage').textContent=output.value?(language?'Язык программирования: '+language:'Язык программирования: не определён'):' ';$('resultlanguage').hidden=!output.value;for(const [el,id] of [[input,'count'],[output,'outcount']])$(id).textContent=Array.from(el.value).length+' симв. · '+bytes(el.value).length+' байт'}
function stop(cancel=false){clearTimeout(timer);if(worker){worker.terminate();if(cancel)log('Предыдущая обработка отменена.');worker=null}$('stop').disabled=true;input.removeAttribute('aria-busy')}
let dismissedInput=null;function run(){stop(true);if(mode==='Auto Detect'&&!input.value.trim()){output.value='';$('results').replaceChildren();counts();setStatus('Вставьте текст');return;}$('demoprogress').value=0;$('demoprogresslabel').textContent='';$('xorresolved').textContent='Определяется автоматически';$('traceout').textContent='';counts();$('results').replaceChildren();output.value='';counts();const operation=modeNames[mode]+(algorithm.disabled?'':' / '+algorithm.value), keyUsed=!$('keylabel').hidden&&$('key').value, keyNote=keyUsed?($('logkeys').checked?' | Ключ: '+JSON.stringify(keyUsed.slice(0,256))+(keyUsed.length>256?'…':''):' | Ключ: скрыт'):'';log('Начало: '+operation+keyNote+'. Вход: '+bytes(input.value).length+' байт.');if(input.value.length>2000000){const msg='Текст слишком большой: максимум 2 миллиона символов.';setStatus(msg);log(operation+' | Ошибка: '+msg);return}start=performance.now();setStatus('Обработка…');try{worker=new Worker('./worker-classic.js?v=25');}catch{setStatus('Не удалось запустить обработчик. Используйте HTTP/HTTPS вместо открытия файла.');return}$('stop').disabled=false;input.setAttribute('aria-busy','true');const activeWorker=worker;worker.onmessage=({data:d})=>{if(worker!==activeWorker)return;if(d.progress){$('demoprogress').max=d.progress.total||1;$('demoprogress').value=d.progress.checked;$('demoprogresslabel').textContent='Проверено '+d.progress.checked.toLocaleString('ru-RU')+' из '+d.progress.total.toLocaleString('ru-RU')+' · '+Math.round(d.progress.percent||0)+'%'+(Number.isFinite(d.progress.hashesPerSec)?' · '+Math.round(d.progress.hashesPerSec).toLocaleString('ru-RU')+' '+(d.progress.unit||'хеш/с'):'')+(d.progress.phase?' · '+d.progress.phase:'');return}if(d.xorResolved){const labels={utf16:'UTF-16 (через дефис)',codepoint:'Unicode (кодовые точки)',hex:'HEX (байты)',binary:'Двоичный',base64:'Base64'};$('xorresolved').textContent='Определён формат: '+labels[d.xorResolved]+($('xorformat').value==='auto'?' (авто)':' (вручную)');return}if(d.log){log(d.log);return}stop();if(d.error){const msg=explainError(d.error);setStatus(msg);log(operation+' | Ошибка: '+msg);return}if(d.demoInput!==undefined)input.value=d.demoInput;output.value=d.output;$('traceout').textContent=d.trace?.join('\n')||'Нет подробных вычислений для этого запуска.';counts();const done=(d.summary?d.summary+' ':d.warning?'Внимание: '+d.warning+' ':mode==='Auto Detect'&&!d.results.length?'Подходящие варианты не найдены. ':'Готово. ')+(performance.now()-start).toFixed(1)+' мс';setStatus(done);if(mode==='Auto Detect'&&d.keySuggested&&dismissedInput!==input.value&&!$('keydialog').open)openKeyDialog();log(operation+' | '+done+' Результат ('+bytes(output.value).length+' байт): '+JSON.stringify(output.value.slice(0,2000))+(output.value.length>2000?'… [показано начало]':''));for(const r of d.results){const card=document.createElement('article'),title=document.createElement('strong'),pre=document.createElement('pre'),copy=document.createElement('button');title.textContent=(r.chain.length?r.chain.join(' → '):'Уже открытый код')+(r.score===undefined?'':' · '+r.score+'/100 — '+(mode==='Cipher Demo'?'оценка текста (не вероятность)':'читаемость (не вероятность)'));if(r.keys?.length){const steps=document.createElement('p');steps.textContent='Ключи по этапам: '+r.keys.map(k=>k.algorithm+' = '+JSON.stringify(k.key)).join(' → ');card.append(steps);}if(r.key!==undefined&&!r.keys?.length){const key=document.createElement('p');key.textContent='Ключ: '+JSON.stringify(r.key);card.append(key);log('Кандидат: '+r.algorithm+' | Ключ: '+($('logkeys').checked?JSON.stringify(r.key):'скрыт')+' | '+r.score+'/100');}if(r.statistical){const method=document.createElement('p');method.textContent='Статистический кандидат: ключ не подтверждён.';card.append(method);}pre.textContent=r.value;copy.textContent='Выбрать этот результат';copy.onclick=()=>{output.value=r.value;counts();learnSelection(r);if(['Cipher Demo','Auto Detect'].includes(mode))setStatus('Выбран вариант. Правильность ключа не подтверждена.');};card.append(title,pre,copy);if(r.stages?.length>1){const details=document.createElement('details'),summary=document.createElement('summary');summary.textContent='Промежуточные результаты';details.append(summary);r.stages.forEach((v,i)=>{const p=document.createElement('pre');p.textContent=r.chain[i]+': '+v;details.append(p)});card.append(details)}$('results').append(card)}};worker.onerror=()=>{if(worker!==activeWorker)return;stop();setStatus('Не удалось запустить обработку. Откройте сайт в обычном браузере.');log(operation+' | Ошибка запуска обработчика.')};worker.postMessage({mode,algorithm:algorithm.value,input:input.value,key:$('key').value,xorFormat:$('xorformat').value,detectDepth:Number($('detectdepth').value),dictionary:$('dictionary').value,learning:$('learn').checked?learning:{},hmacMessage:$('hmacmessage').value,demoAlphabet:$('demoalphabet').value,demoLength:Number($('demolength').value),trace:$('traceenabled').checked,steps:$('steps').value,reverse:$('reverse').checked})}
function schedule(){stop(true);output.value='';$('results').replaceChildren();$('traceout').textContent='';$('demoprogress').value=0;$('demoprogresslabel').textContent='';$('xorresolved').textContent='Определяется автоматически';counts();if(mode==='Auto Detect'&&!input.value.trim()){output.value='';$('results').replaceChildren();counts();setStatus('Вставьте текст');return;}if(!['Hash Demo','Cipher Demo'].includes(mode)&&$('auto').checked)timer=setTimeout(run,250);else setStatus('Готово к работе')}
let savedColumnInput=null;function keyVisibility(){const a=algorithm.value;const columns=mode==='Cipher Demo'&&['XOR Columns RU','XOR Columns EN'].includes(a);$('columnnotice').hidden=!columns;if(columns){if(savedColumnInput===null){savedColumnInput=input.value;input.value='';}input.readOnly=true;}else{if(savedColumnInput!==null){input.value=savedColumnInput;savedColumnInput=null;}input.readOnly=false;}for(const id of ['paste','file','swap'])$(id).disabled=columns;$('hmacpanel').hidden=!(mode==='Hash Demo'&&a==='HMAC');$('demopanel').hidden=!(mode==='Hash Demo'&&a!=='HMAC');$('progresspanel').hidden=!(['Cipher Demo','Auto Detect'].includes(mode)||(mode==='Hash Demo'&&a!=='HMAC'));algorithm.title=algorithm.disabled?'':mode==='Hash Demo'?'Выберите тип хеша. Автоматический запуск отключён для перебора.':a==='XOR'?'Введите ключ. Формат шифра определяется автоматически: UTF-16, Unicode, HEX, Base64 или двоичный. Если форматы совпадают по признакам, автоматический выбор может ошибиться.':a==='Caesar Cipher'?'Ключ — целое число, например 3. Русский (33 буквы с Ё) и латинский алфавиты сдвигаются отдельно.':a==='ROT13'||a==='ROT18'?'Для кириллицы используется расширение: сдвиг на 13 букв из 33; для обратного преобразования выберите «Раскодировать».':a==='Atbash'?'Зеркальная замена букв русского (с Ё) и латинского алфавитов.':a==='ROT5'?'Стандартный ROT5 меняет только цифры. Для русских букв выберите ROT5 RU.':a==='ROT47'?'Стандартный ROT47 меняет только печатные ASCII-символы. Для русских букв выберите ROT47 RU.':a==='ROT5 RU'||a==='ROT47 RU'?'Нестандартное расширение для русского алфавита с Ё; используйте этот же вариант при декодировании.':a==='ASCII'?'Числовое представление байтов UTF-8: русский текст поддерживается, хотя стандартный ASCII ограничен 128 символами.':a==='HMAC'?'Введите ключ для вычисления цифрового отпечатка.':mode==='Hash'?'Хеш нельзя раскодировать обратно.':a==='Base64'?'Распространённый формат из латинских букв, цифр и знаков.':a==='Hex'||a==='Base16'?'Шестнадцатеричный формат: цифры 0–9 и буквы A–F.':'Выберите этот способ, если он соответствует формату вашего текста.';$('xorformatlabel').hidden=algorithm.value!=='XOR'||!['Encode','Decode'].includes(mode);$('keylabel').hidden=!['Pipeline','Auto Detect'].includes(mode)&&(mode==='Cipher Demo'||algorithm.disabled||!['XOR','Caesar Cipher','HMAC'].includes(algorithm.value))}
function setMode(m){$('learningpanel').hidden=!['Auto Detect','Cipher Demo'].includes(m);$('dictionarypanel').hidden=!['Auto Detect','Cipher Demo'].includes(m);$('autopanel').hidden=m!=='Auto Detect';if($('keydialog').open)$('keydialog').close();$('manualkey').hidden=m!=='Auto Detect';const previous=algorithm.value;mode=m;$('run').textContent=modeNames[m];$('modehint').textContent=(modeTips[m]||'Выберите способ и запустите проверку.')+' Ctrl+Enter — выполнить.';for(const b of $('modes').children){b.classList.toggle('active',b.dataset.mode===m);b.setAttribute('aria-pressed',String(b.dataset.mode===m))}algorithm.replaceChildren(...(m==='Hash'?hashes:m==='Hash Demo'?[...demoHashes,'HMAC']:m==='Cipher Demo'?['Auto','Caesar Cipher','XOR','XOR Columns RU','XOR Columns EN']:encodings).map(a=>new Option(m==='Cipher Demo'&&a==='XOR'?'XOR — поиск ключа':names[a]||a,a)));if(Array.from(algorithm.options).some(o=>o.value===previous))algorithm.value=previous;algorithm.disabled=['Auto Detect','Pipeline'].includes(m);$('algorithmlabel').hidden=algorithm.disabled;$('demopanel').hidden=m!=='Hash Demo';$('auto').disabled=['Hash Demo','Cipher Demo'].includes(m);$('pipeline').hidden=m!=='Pipeline';keyVisibility();schedule()}
$('modes').onclick=e=>{if(e.target.tagName==='BUTTON')setMode(e.target.dataset.mode)};algorithm.onchange=()=>{keyVisibility();schedule()};for(const el of [input,$('key'),$('traceenabled'),$('xorformat'),$('detectdepth'),$('dictionary'),$('steps'),$('reverse'),$('auto')])el.addEventListener('input',schedule);$('run').onclick=run;$('stop').onclick=()=>{stop(true);setStatus('Остановлено')};$('theme').onclick=()=>{$('theme').textContent=document.documentElement.classList.toggle('light')?'Тёмная тема':'Светлая тема'};$('clear').onclick=()=>{stop();if(savedColumnInput!==null)savedColumnInput='';$('demoprogress').value=0;$('demoprogresslabel').textContent='';$('xorresolved').textContent='Определяется автоматически';input.value=output.value='';$('traceout').textContent='';$('results').replaceChildren();counts();setStatus('Готово к работе')};$('swap').onclick=()=>{const s=output.value;output.value=input.value;input.value=s;schedule()};$('copy').onclick=async()=>{try{await navigator.clipboard.writeText(output.value);setStatus('Результат скопирован')}catch{setStatus('Не удалось скопировать. Выделите текст и скопируйте вручную.')}};$('paste').onclick=async()=>{const before=input.value;try{const pasted=await navigator.clipboard.readText();if(input.value!==before||input.readOnly)return;input.value=pasted;schedule()}catch{setStatus('Вставьте текст сочетанием Ctrl+V или Cmd+V.')}};$('file').onchange=async e=>{const f=e.target.files[0];if(!f)return;if(f.size>8000000){e.target.value='';setStatus('Файл слишком большой: максимум 8 МБ.');return}const before=input.value;try{const imported=new TextDecoder('utf-8',{fatal:true}).decode(await f.arrayBuffer());if(input.value!==before||input.readOnly)return;input.value=imported;schedule()}catch{setStatus('Файл не является текстом UTF-8.')}e.target.value=''};$('save').onclick=()=>{const url=URL.createObjectURL(new Blob([output.value],{type:'text/plain;charset=utf-8'}));const a=document.createElement('a');a.href=url;a.download='cipherlab-result.txt';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000)};document.addEventListener('keydown',e=>{if((e.ctrlKey||e.metaKey)&&e.key==='Enter'){e.preventDefault();run()}});$('logclear').onclick=()=>$('log').replaceChildren();$('logcopy').onclick=async()=>{try{await navigator.clipboard.writeText(Array.from($('log').children,x=>x.textContent).join('\n'));setStatus('Журнал скопирован')}catch{setStatus('Не удалось скопировать журнал.')}};$('traceclear').onclick=()=>{$('traceout').textContent='';};$('logkeys').onchange=()=>{if(!$('logkeys').checked)log('Запись ключей отключена. Чтобы удалить предыдущие ключи, очистите журнал.');};function updateDemoPlan(){try{const p=hashDemoPlan($('demoalphabet').value,Number($('demolength').value));$('demolimit').textContent='Всего вариантов: '+p.total;}catch{$('demolimit').textContent='Проверьте набор букв и длину.';}}
for(const el of [$('demoalphabet'),$('demolength')])el.addEventListener('input',()=>{updateDemoPlan();schedule()});
$('demoexample').onclick=async()=>{try{stop(true);const a=algorithm.value;const sample=await transform(a,'cab');if(mode!=='Hash Demo'||a!==algorithm.value)return;$('demoalphabet').value='abc';$('demolength').value='3';input.value=sample;updateDemoPlan();schedule();setStatus('Учебный пример создан. Нажмите кнопку запуска.');}catch{setStatus('Не удалось создать пример.');}};
updateDemoPlan();function openKeyDialog(){if(!input.value.trim()){setStatus('Сначала вставьте текст.');return}const dialog=$('keydialog');if(dialog.open)return;$('dialogkey').value='';$('dialogerror').textContent='';$('toydemo').hidden=true;dialog.showModal();$('dialogkey').focus();}
$('manualkey').onclick=openKeyDialog;
$('keydialog').addEventListener('close',()=>{dismissedInput=input.value;$('dialogkey').value='';$('toydemo').hidden=true;});
$('dialogcancel').onclick=()=>$('keydialog').close();
$('dialogform').onsubmit=e=>{e.preventDefault();const k=$('dialogkey').value;if(!k){$('dialogerror').textContent='Введите ключ.';return}const selected=$('dialogalgorithm').value;$('keydialog').close();if(mode==='Auto Detect'){$('key').value=k;run();return;}setMode('Decode');algorithm.value=selected;$('xorformat').value='auto';$('key').value=k;keyVisibility();run();};
$('dialognokey').onclick=()=>{const selected=$('dialogalgorithm').value;$('keydialog').close();setMode('Cipher Demo');algorithm.value=selected;keyVisibility();run();};
$('hmacmessage').addEventListener('input',schedule);
setMode('Encode');