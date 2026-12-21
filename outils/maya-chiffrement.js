#!/usr/bin/env node
// Outil de chiffrement du logiciel « Grille de Géométrie Sacrée Maya ».
// Aucune clé ni aucun secret dans ce fichier. Usage :
//  node maya-chiffrement.js build   <source.html> <sortie.html> <produit> <cléHex> [dictionnaire.json] [perso.json "<nom>" <code>]
//  (perso.json : grilles visibles seulement avec cette licence, chiffrées avec sa clé)
//  node maya-chiffrement.js extract <page.html> <licences.txt> <produit> "<nom>" <code> <dossierSortie>
//  node maya-chiffrement.js licence <produit> <cléHex> "<nom>" [code]
const fs=require("fs"),path=require("path"),subtle=globalThis.crypto.subtle,getRandomValues=a=>globalThis.crypto.getRandomValues(a);
const te=new TextEncoder(),td=new TextDecoder();
const b64=u=>Buffer.from(u).toString('base64'),ub64=s=>new Uint8Array(Buffer.from(s,'base64'));
const hex=u=>Buffer.from(u).toString('hex'),uhex=s=>new Uint8Array(Buffer.from(s,'hex'));
const licNorm=s=>s.normalize("NFD").replace(/[̀-ͯ]/g,"").toLowerCase().replace(/\s+/g," ").trim();
const codeNorm=c=>String(c).toUpperCase().replace(/[^0-9A-Z]/g,"");
const ITER=200000;
async function licId(prod,nom,code){return hex(await subtle.digest('SHA-256',te.encode('maya|'+prod+'|'+licNorm(nom)+'|'+codeNorm(code)))).slice(0,32)}
async function wrapKey(prod,nom,code,id){const base=await subtle.importKey('raw',te.encode(licNorm(nom)+'|'+codeNorm(code)),'PBKDF2',false,['deriveKey']);
 return subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt:te.encode('maya-'+prod+'-'+id),iterations:ITER},base,{name:'AES-GCM',length:256},false,['encrypt','decrypt'])}
async function enc(keyRaw,data){const k=keyRaw instanceof CryptoKey?keyRaw:await subtle.importKey('raw',keyRaw,'AES-GCM',false,['encrypt']);const iv=getRandomValues(new Uint8Array(12));
 const ct=new Uint8Array(await subtle.encrypt({name:'AES-GCM',iv},k,data));const o=new Uint8Array(12+ct.length);o.set(iv);o.set(ct,12);return o}
async function dec(keyRaw,blob){const k=keyRaw instanceof CryptoKey?keyRaw:await subtle.importKey('raw',keyRaw,'AES-GCM',false,['decrypt']);return new Uint8Array(await subtle.decrypt({name:'AES-GCM',iv:blob.slice(0,12)},k,blob.slice(12)))}
function randCode(){const u=getRandomValues(new Uint8Array(8));return hex(u).toUpperCase().match(/.{4}/g).join('-')}
async function licenceLine(prod,K,nom,code){code=code||randCode();const id=await licId(prod,nom,code);const env=await enc(await wrapKey(prod,nom,code,id),K);
 const lab=nom.trim().split(/\s+/);return {code,line:id+' '+b64(env)+'  # '+lab[0]+(lab[1]?' '+lab[1][0].toUpperCase()+'.':'')}}
const GATE=fs.readFileSync(path.join(__dirname,'porte.js'),'utf8');
async function build(src,out,prod,khex,dicf,persf,pnom,pcode){let s=fs.readFileSync(src,'utf8');const K=uhex(khex);const scripts=[];
 s=s.replace(/<script>([\s\S]*?)<\/script>/g,(m,c)=>{if(c.includes('LIC_SECRET'))return '';scripts.push(c);return '<!--ENC:'+(scripts.length-1)+'-->'});
 const pay={v:1,s:scripts};if(dicf&&dicf!='-')pay.d=JSON.parse(fs.readFileSync(dicf,'utf8'));
 const blob=await enc(K,te.encode(JSON.stringify(pay)));
 let perso='';if(persf){const id=await licId(prod,pnom,pcode);perso='<script type="text/plain" id="encb">'+b64(await enc(await wrapKey(prod,pnom,pcode,id),te.encode(fs.readFileSync(persf,'utf8'))))+'</script>\n'}
 const gate='<script id="porte">const PRODUIT="'+prod+'";\n'+GATE+'</script>\n<script type="text/plain" id="encp">'+b64(blob)+'</script>\n'+perso;
 s=s.replace(/<\/body>/,gate+'</body>');fs.writeFileSync(out,s);console.log('OK',out,scripts.length,'scripts',(s.length/1024|0)+' Ko')}
async function extract(page,lic,prod,nom,code,outdir){const s=fs.readFileSync(page,'utf8');const id=await licId(prod,nom,code);
 const L=fs.readFileSync(lic,'utf8').split('\n').map(l=>l.split('#')[0].trim().split(/\s+/)).find(x=>x[0]==id);if(!L)throw new Error('licence absente');
 const K=await dec(await wrapKey(prod,nom,code,id),ub64(L[1]));const blob=ub64(s.match(/<script type="text\/plain" id="encp">([^<]*)<\/script>/)[1]);
 const pay=JSON.parse(td.decode(await dec(K,blob)));let src=s.replace(/<script type="text\/plain" id="encb">[^<]*<\/script>\n/,'').replace(/<script id="porte">[\s\S]*?<\/script>\n<script type="text\/plain" id="encp">[^<]*<\/script>\n/,'');
 src=src.replace(/<!--ENC:(\d+)-->/g,(m,i)=>'<script>'+pay.s[+i]+'</script>');fs.mkdirSync(outdir,{recursive:true});fs.writeFileSync(path.join(outdir,'source.html'),src);
 if(pay.d)fs.writeFileSync(path.join(outdir,'dictionnaire.json'),JSON.stringify(pay.d,null,1));console.log('clé',hex(K))}
const [cmd,...a]=process.argv.slice(2);
(async()=>{if(cmd=='build')await build(...a);else if(cmd=='extract')await extract(...a);else if(cmd=='licence'){const r=await licenceLine(a[0],uhex(a[1]),a[2],a[3]);console.log(r.code);console.log(r.line)}else console.log('commande ?')})().catch(e=>{console.error(e);process.exit(1)});
module.exports={licenceLine};
