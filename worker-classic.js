const te=new TextEncoder(), td=new TextDecoder('utf-8',{fatal:true});
const bytes=s=>te.encode(s);
const hex=b=>Array.from(b,x=>x.toString(16).padStart(2,'0')).join('');
function unhex(s){s=s.replace(/\s/g,'');if(!/^(?:[0-9a-f]{2})*$/i.test(s))throw Error('Invalid hex');return Uint8Array.from(s.match(/../g)||[],x=>parseInt(x,16))}
const b64=b=>{let s='';for(let i=0;i<b.length;i+=8192)s+=String.fromCharCode(...b.subarray(i,i+8192));return btoa(s)};
function ub64(s){s=s.replace(/\s/g,'');if(!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(s))throw Error('Invalid Base64');const b=Uint8Array.from(atob(s),c=>c.charCodeAt(0));if(b64(b)!==s)throw Error('Noncanonical Base64');return b}
const alph32='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function enc32(b,a){let v=0,n=0,o='';for(const x of b){v=(v<<8)|x;n+=8;while(n>=5){n-=5;o+=a[(v>>n)&31]}}if(n)o+=a[(v<<(5-n))&31];return o.padEnd(Math.ceil(o.length/8)*8,'=')}
function dec32(s,a){let v=0,n=0,o=[];s=s.toUpperCase();for(const c of s.replace(/=+$/,'')){const x=a.indexOf(c);if(x<0)throw Error('Invalid Base32');v=(v<<5)|x;n+=5;if(n>=8){n-=8;o.push((v>>n)&255)}}const b=Uint8Array.from(o);if(enc32(b,a)!==s)throw Error('Invalid Base32 padding');return b}
const encodings=['Hex','Base16','Base32','Base32 Hex','Base64','Base64 URL','Binary','Octal','Decimal','ASCII','UTF-8','Unicode Escape','URL Encoding','JSON Escape','Reverse Text','ROT5','ROT13','ROT18','ROT47','Atbash','Caesar Cipher','XOR'];
const hashes=['SHA-1','SHA-256','SHA-384','SHA-512','CRC32','HMAC'];
function rot(s,n){return s.replace(/[a-z]/gi,c=>{const b=c<='Z'?65:97;return String.fromCharCode(b+((c.charCodeAt(0)-b+n)%26+26)%26)})}
async function transform(a,s,decode=false,key='',xorFormat='auto'){const b=bytes(s);switch(a){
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
case 'ROT13':return rot(s,13);
case 'ROT18':return rot(s,13).replace(/\d/g,c=>String((+c+5)%10));
case 'ROT47':return s.replace(/[!-~]/g,c=>String.fromCharCode(33+(c.charCodeAt(0)-33+47)%94));
case 'Atbash':return s.replace(/[a-z]/gi,c=>String.fromCharCode((c<='Z'?155:219)-c.charCodeAt(0)));
case 'Caesar Cipher':{if(!/^-?\d+$/.test(key))throw Error('Enter integer shift');return rot(s,Number(key)%26*(decode?-1:1))}
case 'XOR':{
  if(!key)throw Error('Enter a key (text or hex:...)');
  const dashed=/^[0-9a-f]{1,4}(?:\s*-\s*[0-9a-f]{1,4})+$/i.test(s.trim());
  const format=xorFormat==='auto'?(decode&&dashed?'utf16':'hex'):xorFormat;
  if(format==='utf16'){
    if(key.startsWith('hex:'))throw Error('UTF-16 XOR requires a text key');
    if(decode){
      if(!s.trim())return '';
      if(!/^[0-9a-f]{1,4}(?:\s*-\s*[0-9a-f]{1,4})*$/i.test(s.trim()))throw Error('Expected UTF-16 hex units separated by hyphens');
      return s.trim().split(/\s*-\s*/).map((x,i)=>String.fromCharCode(parseInt(x,16)^key.charCodeAt(i%key.length))).join('');
    }
    const out=[];for(let i=0;i<s.length;i++)out.push((s.charCodeAt(i)^key.charCodeAt(i%key.length)).toString(16));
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
    return td.decode(v.map((x,i)=>x^k[i%k.length]));
  }
  const out=v.map((x,i)=>x^k[i%k.length]);
  if(format==='base64')return b64(out);
  if(format==='binary')return Array.from(out,x=>x.toString(2).padStart(8,'0')).join(' ');
  if(format==='hex')return hex(out);
  throw Error('Unknown XOR format');
}
case 'CRC32':{let c=-1;for(const x of b){c^=x;for(let j=0;j<8;j++)c=(c>>>1)^((c&1)?0xedb88320:0)}return ((c^-1)>>>0).toString(16).padStart(8,'0')}
case 'HMAC':{if(!key)throw Error('Enter HMAC key');const k=await crypto.subtle.importKey('raw',bytes(key),{name:'HMAC',hash:'SHA-256'},false,['sign']);return hex(new Uint8Array(await crypto.subtle.sign('HMAC',k,b)))}
default:if(hashes.includes(a))return hex(new Uint8Array(await crypto.subtle.digest(a,b)));throw Error('Unknown algorithm: '+a)
}}
async function detect(s,depth=3){const seen=new Set([s]),results=[],queue=[{value:s,chain:[],stages:[]}];const candidates=['Hex','Base32','Base32 Hex','Base64','Base64 URL','Binary','Octal','Decimal','URL Encoding','Unicode Escape','JSON Escape'];while(queue.length&&results.length<48){const p=queue.shift();if(p.chain.length>=depth)continue;for(const a of candidates){try{const value=await transform(a,p.value,true);if(!value||seen.has(value)||value.length>200000)continue;seen.add(value);const chars=Array.from(value),score=Math.round(100*chars.filter(c=>/[\p{L}\p{N}\p{P}\p{Zs}\r\n\t]/u.test(c)).length/chars.length);if(score<75)continue;const item={value,chain:[...p.chain,a],stages:[...p.stages,value],score};results.push(item);queue.push(item)}catch{}}}return results.sort((a,b)=>b.score-a.score||a.chain.length-b.chain.length)}

const note=log=>self.postMessage({log});
function describe(a,decode,format){if(a==='XOR')return 'XOR: '+(decode?'чтение шифра и применение ключа':'применение ключа и запись шифра')+'; формат '+(format||'auto')+'.';if(a==='HMAC'||/^(SHA-|CRC)/.test(a))return 'Вычисление цифрового отпечатка; обратного преобразования нет.';if(/^(Base|Hex|Binary|Octal|Decimal|ASCII|UTF-8)/.test(a))return decode?'Проверка формата и преобразование в текст UTF-8.':'Преобразование текста UTF-8 в выбранное представление.';return 'Применение правил алгоритма '+a+'.';}
self.onmessage=async({data:d})=>{try{let output='',results=[];note('Обработка запущена в отдельном потоке браузера.');if(d.mode==='Auto Detect'){note('Проверка допустимых символов, форматов и читаемости; глубина до 3 уровней.');results=await detect(d.input);note('Найдено вариантов: '+results.length+'. Повторяющиеся результаты исключены.');for(const r of results.slice(0,12))note('Вариант: '+r.chain.join(' → ')+'; читаемость '+r.score+'/100 (не вероятность).');output=results[0]?.value??''}else if(d.mode==='Pipeline'){let s=d.input;const steps=d.steps.split(/\n/).map(x=>x.trim()).filter(Boolean);if(d.reverse)steps.reverse();for(let i=0;i<steps.length;i++){const a=steps[i];note('Этап '+(i+1)+' из '+steps.length+': '+a+'. '+describe(a,d.reverse));s=await transform(a,s,d.reverse,d.key);note('Этап завершён: '+bytes(s).length+' байт.');results.push({chain:[a],value:s})}output=s}else{note(describe(d.algorithm,d.mode==='Decode',d.xorFormat));output=await transform(d.algorithm,d.input,d.mode==='Decode',d.key,d.xorFormat);note('Преобразование завершено.')}self.postMessage({output,results})}catch(e){self.postMessage({error:e.message})}};