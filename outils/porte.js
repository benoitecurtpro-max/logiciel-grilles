(function(){
if(location.protocol=="http:"&&!/^(localhost|127\.)/.test(location.hostname)){location.replace("https:"+location.href.slice(5));return}
const LK=PRODUIT=="n12"?"licMayaN12":"licMaya";
const S=window.crypto&&crypto.subtle,te=new TextEncoder(),td=new TextDecoder();
const licNorm=s=>s.normalize("NFD").replace(/[̀-ͯ]/g,"").toLowerCase().replace(/\s+/g," ").trim();
const codeNorm=c=>String(c).toUpperCase().replace(/[^0-9A-Z]/g,"");
const hex=u=>Array.from(new Uint8Array(u),b=>b.toString(16).padStart(2,"0")).join("");
const ub64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const err=m=>{const e=document.getElementById("lic_err");if(e)e.textContent=m};
let LIC=null;
async function liste(){if(LIC)return LIC;const r=await fetch("licences.txt?"+Date.now(),{cache:"no-store"});if(!r.ok)throw new Error("liste");
 LIC={};(await r.text()).split("\n").forEach(l=>{const x=l.split("#")[0].trim().split(/\s+/);if(x.length==2)LIC[x[0]]=x[1]});return LIC}
async function ouvrir(nom,code){
 const id=hex(await S.digest("SHA-256",te.encode("maya|"+PRODUIT+"|"+licNorm(nom)+"|"+codeNorm(code)))).slice(0,32);
 const L=await liste();if(!L[id])return false;
 const base=await S.importKey("raw",te.encode(licNorm(nom)+"|"+codeNorm(code)),"PBKDF2",false,["deriveKey"]);
 const wk=await S.deriveKey({name:"PBKDF2",hash:"SHA-256",salt:te.encode("maya-"+PRODUIT+"-"+id),iterations:200000},base,{name:"AES-GCM",length:256},false,["decrypt"]);
 const env=ub64(L[id]);let K;try{K=await S.decrypt({name:"AES-GCM",iv:env.slice(0,12)},wk,env.slice(12))}catch(e){return false}
 const k=await S.importKey("raw",K,"AES-GCM",false,["decrypt"]);const bl=ub64(document.getElementById("encp").textContent.trim());
 const pay=JSON.parse(td.decode(await S.decrypt({name:"AES-GCM",iv:bl.slice(0,12)},k,bl.slice(12))));
 document.getElementById("encp").remove();
 {const b=document.getElementById("encb");if(b){try{const x=ub64(b.textContent.trim());window.__BEN=JSON.parse(td.decode(await S.decrypt({name:"AES-GCM",iv:x.slice(0,12)},wk,x.slice(12))))}catch(e){}b.remove()}}
 window.LICN=nom;if(pay.d)window.__DIC=pay.d;
 {const s=document.getElementById("asg");if(s)s.hidden=licNorm(nom)!=="ben"}
 const g=document.getElementById("licg");if(g)g.remove();
 const e=document.getElementById("licn");if(e){e.textContent="Licence : "+nom;e.hidden=false}
 pay.s.forEach(c=>{const x=document.createElement("script");x.textContent=c;document.body.appendChild(x)});
 return true}
async function essai(n,c,memo){try{const ok=await ouvrir(n,c);if(ok&&memo)try{localStorage.setItem(LK,JSON.stringify({n,c:c.trim().toUpperCase()}))}catch(e){}return ok}
 catch(e){err("Le logiciel n’a pas pu s’ouvrir. Vérifiez votre connexion internet puis réessayez.");return null}}
const f=document.getElementById("licf");
if(!S){err("Votre navigateur est trop ancien ou la page n’est pas ouverte en https. Ouvrez https://logiciel.benoitecurt.fr avec un navigateur à jour.");return}
f.onsubmit=async ev=>{ev.preventDefault();const b=f.querySelector("button");if(b)b.disabled=true;err("Ouverture en cours…");
 const n=document.getElementById("licn_in").value.trim(),c=document.getElementById("lic_in").value;
 const ok=await essai(n,c,true);if(b)b.disabled=false;if(ok===false)err("Nom ou code incorrect. Vérifiez l’orthographe du nom et le code (16 caractères).")};
(async()=>{let v=null;try{v=JSON.parse(localStorage.getItem(LK)||"null")}catch(e){}
 if(v&&v.n&&v.c){err("Ouverture en cours…");const ok=await essai(v.n,v.c,false);if(ok===false){err("");try{localStorage.removeItem(LK)}catch(e){}}else if(ok)err("")}})();
})();
