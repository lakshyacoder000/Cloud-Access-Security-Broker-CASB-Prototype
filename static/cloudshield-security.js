/* CloudShield: CSRF-aware requests and CSP-compatible controls. */
(() => {
'use strict';
const nativeFetch=window.fetch.bind(window);
window.fetch=async function(input,init={}) {
  const url=new URL(input instanceof Request ? input.url : input,location.href);
  const method=String(init.method || (input instanceof Request ? input.method : 'GET')).toUpperCase();
  if(url.origin===location.origin && !['GET','HEAD','OPTIONS'].includes(method)) {
    const r=await nativeFetch('/api/security/csrf',{credentials:'same-origin',cache:'no-store'});
    if(!r.ok) throw new Error('Unable to obtain security token');
    const {token}=await r.json();
    const headers=new Headers(init.headers || (input instanceof Request ? input.headers : undefined));
    headers.set('X-CSRF-Token',token);
    return nativeFetch(input,{...init,headers,credentials:'same-origin'});
  }
  return nativeFetch(input,init);
};
const handlers=Object.freeze({
"click_0":()=>{logout()},
"click_1":()=>{login()},
"click_2":()=>{fill('admin','Admin@123')},
"click_3":()=>{fill('alice','Alice@2024!')},
"click_4":()=>{fill('bob','bob123')},
"click_5":()=>{fill('vendor','Vendor@789')},
"click_6":()=>{upload()},
"click_7":()=>{preset('customers_backup.csv','name,card\nAmit,4111 1111 1111 1111\nSara,5500 0000 0000 0004','public')},
"click_8":()=>{preset('kyc.txt','Aadhaar: 1234 5678 9012  PAN: ABCDE1234F','private')},
"click_9":()=>{preset('config.txt','api_key = sk_live_9f8e7d6c5b','public')},
"click_10":()=>{preset('invoice.exe','MZ...binary','private')},
"click_11":()=>{preset('test.txt','X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*','private')},
"click_12":()=>{bruteForce()},
"click_13":()=>{massDownload()},
"click_14":()=>{refresh()},
"click_15":()=>{resetDemo()},
"click_16":()=>{scan()},
"click_17":()=>{evaluateModel()}
});
document.addEventListener('click',event=>{
  const target=event.target.closest?.('[data-cs-click],[data-cs-file-action]');
  if(!target) return;
  if(target.dataset.csClick && Object.hasOwn(handlers,target.dataset.csClick)) {
    handlers[target.dataset.csClick](); return;
  }
  const id=target.dataset.csFileId;
  if(!/^[a-f0-9]{8}$/.test(id||'')) return;
  switch(target.dataset.csFileAction) {
    case 'dl': window.dl(id); break;
    case 'share': window.share(id,'public'); break;
    case 'shareTo': window.shareTo(id); break;
    case 'fix': window.fix(id); break;
  }
});
})();
