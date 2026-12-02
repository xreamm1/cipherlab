import {readFileSync,writeFileSync} from 'node:fs';
const engine=readFileSync(new URL('../engine.js',import.meta.url),'utf8').replace(/\r\n/g,'\n').replace(/^export /gm,'');
for(const name of ['app','worker']){
  let body=readFileSync(new URL('../'+name+'.js',import.meta.url),'utf8').replace(/\r\n/g,'\n').replace(/^import .*?;\r?\n/,'');
  if(name==='app')body=body.replace("new Worker('./worker.js',{type:'module'})","new Worker('./worker-classic.js?v=24')");
  const content=engine+'\n'+body;
  const target=new URL('../'+name+'-classic.js',import.meta.url);
  if(process.argv.includes('--check')){if(readFileSync(target,'utf8').replace(/\r\n/g,'\n')!==content)throw Error(name+'-classic.js is stale; run npm run build');}
  else writeFileSync(target,content);
}
