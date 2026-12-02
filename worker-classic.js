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
self.onmessage=async({data:d})=>{try{let output='',results=[],trace=[],warning='',summary='',keySuggested=false,demoInput;const add=d.trace?line=>{if(trace.length<220)trace.push(line)}:null;note('Обработка запущена в отдельном потоке браузера.');if(['Auto Detect','Cipher Demo'].includes(d.mode)){
  const lists=[];
  if(d.dictionary&&d.dictionary!=='off'){
    const languages=d.dictionary==='all'?dictionaryCodes:d.dictionary.split(',').filter(code=>dictionaryCodes.includes(code));
    note('Загрузка словарей: '+languages.join(', ')+'. Текст не отправляется на сервер.');
    await Promise.all(languages.map(async code=>{try{const response=await fetch('./data/dictionaries/'+code+'.txt');if(!response.ok)throw Error('Dictionary unavailable');lists.push(await response.text());}catch{note('Словарь '+code+' недоступен; поиск продолжится с доступными данными.');}}));
  }
  const words=configureScoring(lists,d.learning||{});note('Словарная оценка: '+words.toLocaleString('ru-RU')+' уникальных слов.');
}if(d.mode==='Cipher Demo'&&['XOR Columns RU','XOR Columns EN'].includes(d.algorithm)){
  note('Демонстрация циклического XOR на встроенном примере. Проверяются длины ключа 2–6, три кандидата на позицию.');
  const demo=cyclicXorDemo(d.algorithm.endsWith('EN')?'en':'ru',progress=>self.postMessage({progress}));
  demoInput=demo.ciphertext;
  results=demo.results.map(c=>({...c,chain:[c.algorithm+' / '+c.method]}));
  output=results[0]?.value??'';
  summary='Демонстрация: '+demo.checked+' проверок. '+(demo.matched?'Исходный текст найден среди кандидатов.':'Точное совпадение не найдено.');
  note(summary);
  if(add){for(const col of demo.columns)add('L = '+col.length+', столбец '+col.position+': '+col.best.map(x=>JSON.stringify(x.key)+' ('+x.score+')').join(', '));add('Контрольный исходный текст: '+demo.reference.plain);add('Контрольный ключ: '+demo.reference.key);}
}else if(d.mode==='Cipher Demo'){note('Анализ введённого текста: сдвиги Цезаря, односимвольный XOR и статистические кандидаты повторяющегося UTF-16 XOR на длинном тексте.');const candidates=await bruteForceCipher(d.input,d.algorithm,progress=>self.postMessage({progress}));if(['Auto','XOR'].includes(d.algorithm)){candidates.push(...repeatingXorCandidates(d.input,progress=>self.postMessage({progress})));candidates.sort((a,b)=>(b.score-(b.statistical?b.key.length*.2:0))-(a.score-(a.statistical?a.key.length*.2:0)));candidates.splice(10);}results=candidates.map(c=>({...c,chain:[c.algorithm+(c.format?' / '+c.format:'')]}));output=results[0]?.score>=75?results[0].value:'';summary=results.length?(output?'Найдено вариантов: '+results.length+'.':'Убедительного результата нет. Возможных вариантов: '+results.length+'.')+' Оценка текста не подтверждает ключ.':'Читаемых вариантов не найдено. Проверены сдвиги, односимвольные ключи и ограниченный статистический поиск.';}else if(d.mode==='Hash Demo'&&d.algorithm==='HMAC'){const match=await verifyHmac(d.hmacMessage,d.key,d.input);output=match?'HMAC совпадает':'HMAC не совпадает';summary='Проверка известного ключа завершена.';note(summary);}else if(d.mode==='Hash Demo'){note('Учебный перебор: проверка ограниченного набора коротких строк, локально.');const found=await hashDemoSearch(d.algorithm,d.input,d.demoAlphabet,d.demoLength,progress=>self.postMessage({progress}));output=found.word;summary=found.found?'Найдено совпадение: проверено '+found.checked+' из '+found.total+'.':'Совпадений нет: проверено '+found.checked+' из '+found.total+'.';note(summary);if(add){add('Алгоритм: '+d.algorithm);add(summary);if(found.found)add('Хеш найденной строки совпадает с заданным.');}if(found.found)results=[{chain:[d.algorithm],value:found.word}];}else if(d.mode==='Auto Detect'){note('Поиск смешанных цепочек кодировок и классических шифров. Для длинного XOR используется введённый ключ.');results=await autoDetect(d.input,progress=>self.postMessage({progress}),{key:d.key,maxDepth:d.detectDepth??24});note('Найдено вариантов: '+results.length+'. Повторяющиеся результаты исключены.');for(const r of results.slice(0,12))note('Вариант: '+r.chain.join(' → ')+'; читаемость '+r.score+'/100 (не вероятность).');const best=results[0];const convincing=best&&(!best.heuristic||best.suppliedKey||(best.score>=90&&best.score-(results[1]?.score??0)>=6));output=convincing?best.value:'';if(best?.heuristic)summary=convincing?'Предположение по читаемости. Проверьте текст и ключ.':'Однозначная расшифровка не найдена. Ниже — только возможные варианты.';const pending=results.filter(r=>r.needsKey).sort((a,b)=>b.chain.length-a.chain.length)[0];if(pending&&(!convincing||best?.needsKey)){output=pending.value;summary='Снято слоёв: '+pending.chain.length+'. Остался шифр XOR: для продолжения введите известный ключ.';keySuggested=true;}if(best?.alreadyPlain)summary='Это открытый программный код. Язык: '+best.language+'.';else if(best?.language&&output)summary='Цепочка снята. Язык программирования: '+best.language+'.';const possible=identifyHash(d.input);if(possible.length){const message='Строка похожа на хеш: '+possible.join(', ')+'. Длина не подтверждает алгоритм; это может быть обычный HEX. Хеш нельзя декодировать обратно.';note(message);if(!results.length){output=message;summary='Обнаружен возможный хеш.';}}else if(!output&&possibleKeyCipher(d.input)&&!d.key){const statistical=results.some(r=>r.statistical);keySuggested=!statistical;summary=statistical?'Найдены статистические кандидаты. Проверьте варианты ниже и выберите подходящий; ключ не подтверждён.':'Не найден открытый текст. Для короткого XOR с неизвестным длинным ключом данных недостаточно; введите известный ключ.';note(summary);}}else if(d.mode==='Pipeline'){let s=d.input;const steps=d.steps.split(/\n/).map(x=>x.trim()).filter(Boolean);if(!steps.length||steps.length>12)throw Error('Invalid pipeline length');for(const a of steps){if(![...encodings,...hashes].includes(a))throw Error('Unknown algorithm: '+a);if(d.reverse&&hashes.includes(a))throw Error('Hash cannot be decoded');}if(d.reverse)steps.reverse();for(let i=0;i<steps.length;i++){const a=steps[i];note('Этап '+(i+1)+' из '+steps.length+': '+a+'. '+describe(a,d.reverse));if(s.length>2000000)throw Error('Pipeline result too large');const before=s;s=await transform(a,s,d.reverse,d.key,'auto',add);if(s.length>2000000)throw Error('Pipeline result too large');if(add)traceResult(a,before,s,d.reverse,add);note('Этап завершён: '+bytes(s).length+' байт.');results.push({chain:[a],value:s})}output=s}else{if(d.algorithm==='XOR'&&d.mode==='Decode'&&normalizeXorCipher(d.input)!==d.input)note('Исправлены типографские дефисы, невидимые символы или пробелы при копировании.');const candidates=d.algorithm==='XOR'&&d.mode==='Decode'?await xorDecodeCandidates(d.input,d.key,d.xorFormat):null;const format=candidates?candidates[0].format:d.algorithm==='XOR'?resolveXorFormat(d.input,d.mode==='Decode',d.key,d.xorFormat):d.xorFormat;if(d.algorithm==='XOR'){self.postMessage({xorResolved:format});note('Формат XOR: '+format+(d.xorFormat==='auto'?' (автоматический выбор; возможна неоднозначность)':' (вручную)'));}note(describe(d.algorithm,d.mode==='Decode',format));output=candidates&&!add?candidates[0].value:await transform(d.algorithm,d.input,d.mode==='Decode',d.key,format,add);if(candidates?.length>1){note('Проверены два представления Unicode с тем же ключом. Оценка читаемости не подтверждает правильность ключа.');results=candidates.map(c=>({chain:[c.format==='utf16'?'UTF-16':'Unicode code points'],value:c.value,score:c.score}));}if(add)traceResult(d.algorithm,d.input,output,d.mode==='Decode',add);if(d.algorithm==='XOR'&&d.mode==='Decode'){warning=xorTextWarning(output)||(candidates&&candidates[0].score<55?'Результат выглядит нечитаемым. Проверьте точный ключ и исходный алгоритм.':'');if(warning)note('Предупреждение: '+warning);else note('XOR не проверяет подлинность ключа. Читаемый результат не гарантирует правильность.');}note('Преобразование завершено.')}if(add&&d.mode==='Auto Detect')for(const r of results.slice(0,12)){add(r.chain.join(' → '));r.stages.forEach((v,i)=>add('Этап '+(i+1)+': '+JSON.stringify(v.slice(0,300))))}self.postMessage({output,results,trace,warning,summary,keySuggested,demoInput})}catch(e){self.postMessage({error:e.message})}};