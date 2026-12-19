// Ortak arayüz: tüm tarayıcı sayfaları (OAuth, davet, form, ayarlar) buradan geçer.
// - Koyu mod (varsayılan) ve "kör mod" (aşırı beyaz olmayan sıcak açık tema) localStorage'da saklanır.
// - Form gönderen butonlar tekrar basılmasın diye hemen devre dışı kalır, işlem bitince geri açılır.
// - Tek bir yerde tutulan CSS: sayfalar arasında tutarlılık ve bakım kolaylığı.

export const esc = (v: unknown): string =>
  String(v).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]!));

/** Sayfaların inline script çalıştırmasına izin veren, dış kaynak yüklemeyen CSP. */
export const PAGE_CSP = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";

const CSS = `
/* AI-redesign (Claude, Anthropic), 2026-12-16. Tasarım: kâğıt/mürekkep jetonları, tek vurgu, düz yüzeyler, diff görünümü.
   Renk çiftlerinin kontrastı test/ui-contrast.test.mjs ile ölçülür. */
:root{color-scheme:dark;--w:40rem;--mono:ui-monospace,"Cascadia Code","Source Code Pro",Menlo,Consolas,"DejaVu Sans Mono",monospace;--sans:"Segoe UI Variable Text","Segoe UI",Seravek,"Gill Sans Nova",Ubuntu,Cantarell,"Helvetica Neue",Arial,sans-serif;--r:6px}
:root[data-theme="dark"]{--bg:#0f1512;--sheet:#161e19;--sheet2:#1d2721;--fg:#e3ebe5;--muted:#9bada2;--rule:#2a372f;--ctl:#5f7567;--accent:#93adff;--accent-fg:#0b1226;--ok:#62d391;--err:#ff9087;--warn:#e3b560;--add:#123221;--del:#3c1c19;--chg:#2f2a14}
:root[data-theme="light"]{color-scheme:light;--bg:#eff2ef;--sheet:#fafcfa;--sheet2:#e6ebe7;--fg:#18231d;--muted:#4a5a50;--rule:#ccd5cf;--ctl:#76887c;--accent:#1f43b3;--accent-fg:#ffffff;--ok:#14683b;--err:#b0261c;--warn:#7f5200;--add:#ddf1e4;--del:#fbe2df;--chg:#f8efcf}
*{box-sizing:border-box}
html,body{margin:0;padding:0}
html{scroll-padding-top:4rem}
body{background:var(--bg);color:var(--fg);font:15px/1.55 var(--sans);min-height:100vh;-webkit-text-size-adjust:100%}
a{color:var(--accent);text-underline-offset:.18em}
a:hover{text-decoration-thickness:2px}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px;border-radius:3px}
.skip{position:absolute;left:.5rem;top:-3rem;background:var(--accent);color:var(--accent-fg);padding:.5rem .8rem;border-radius:var(--r);z-index:20}
.skip:focus{top:.5rem}
.top{display:flex;align-items:center;gap:.7rem;min-height:3rem;padding:.35rem 1rem;border-bottom:1px solid var(--rule);background:var(--bg);position:sticky;top:0;z-index:5}
.brand{display:inline-flex;align-items:center;gap:.5rem;font-weight:650;letter-spacing:-.005em}
.brand svg{flex:none}
.brand .crumb{font-weight:400;color:var(--muted)}
.brand .crumb::before{content:"/";margin-right:.55rem;color:var(--ctl)}
.spacer{flex:1}
.theme{display:inline-flex;border:1px solid var(--ctl);border-radius:var(--r);overflow:hidden}
.theme button{border:0;border-radius:0;padding:.3rem .5rem;display:inline-flex;background:transparent;color:var(--muted)}
.theme button+button{border-left:1px solid var(--ctl)}
.theme button[aria-pressed="true"],.theme button[aria-pressed="true"]:hover{background:var(--fg);color:var(--bg);border-color:transparent}
.theme button:hover:not([aria-pressed="true"]){background:var(--sheet2);color:var(--fg);border-color:transparent}
.shell{display:block;max-width:var(--w);margin:2rem auto 3rem;padding:0 1rem}
.shell.wide{max-width:64rem}
main{min-width:0}
h1{font-size:1.55rem;line-height:1.2;font-weight:650;letter-spacing:-.012em;margin:0 0 .35rem}
h1+.muted{margin-top:0;margin-bottom:1.4rem;max-width:60ch}
h2{font-size:1.1rem;line-height:1.3;font-weight:650;letter-spacing:-.005em;margin:2rem 0 .6rem}
h3{font-size:.95rem;font-weight:650;margin:1.2rem 0 .4rem}
p{margin:.6rem 0;max-width:68ch}
.flush{margin:0}.flush-top{margin-top:0}.flush-bottom{margin-bottom:0}
.mt{margin-top:.7rem}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
form.inline{display:inline;margin:0}
tr.current td{font-weight:650}
/* Bölüm = üstten çizgili düz alan (belge gibi). Kutu yalnızca gerçekten ayrı nesnelerde: .diff, .tiles, .chip, .notice. */
.card{border-top:1px solid var(--rule);padding:1.1rem 3px .2rem;margin:1.7rem -3px;overflow-x:auto}
.card>:first-child,form>:first-child{margin-top:0}.card>:last-child{margin-bottom:0}
h2+.card{border-top:0;margin-top:.5rem;padding-top:0}
button.ghost{padding-left:.25rem;padding-right:.5rem}
.notice{margin:1rem 0;padding:.6rem .85rem;border:1px solid var(--rule);border-left-width:4px;border-radius:var(--r);background:var(--sheet)}
.notice.ok{border-left-color:var(--ok)}.notice.e{border-left-color:var(--err)}.notice.warn{border-left-color:var(--warn)}
.notice b{font-weight:650}
.tablewrap{overflow-x:auto;margin:0 -.2rem}
td form,th form{margin:0}
td button,th button{padding:.3rem .7rem;white-space:nowrap}
table th:last-child,table td:last-child{text-align:right;white-space:nowrap}
.copybox{display:flex;gap:.5rem;align-items:center;flex-wrap:wrap}
.copybox input{flex:1 1 14rem;min-width:10rem;font-family:var(--mono);font-size:.9rem}
.copybox .pill{min-width:5.2rem;justify-content:center}
.tiles{display:grid;grid-template-columns:1fr;gap:0;margin:1rem 0;border:1px solid var(--rule);border-radius:var(--r);background:var(--sheet);overflow:hidden}
@media(min-width:44rem){.tiles{grid-template-columns:1fr 1fr}.tiles .tile:nth-child(odd){border-right:1px solid var(--rule)}}
.tile{display:block;text-decoration:none;color:inherit;padding:.85rem 1.05rem;border-top:1px solid var(--rule)}
.tile:first-child{border-top:0}
@media(min-width:44rem){.tile:nth-child(2){border-top:0}}
.tile:hover{background:var(--sheet2)}
.tile b{display:block;margin-bottom:.15rem;color:var(--accent);font-weight:650}
.tile span{color:var(--muted);font-size:.9rem}
label{display:block;margin:.85rem 0 .3rem;font-size:.9rem;font-weight:550}
label.check,label:has(>input[type=checkbox]){display:flex;gap:.55rem;align-items:flex-start;font-weight:400}
input[type=text],input[type=password],input[type=number],input[type=email],textarea,select{width:100%;min-height:2.5rem;padding:.5rem .7rem;border-radius:var(--r);border:1px solid var(--ctl);background:var(--sheet);color:var(--fg);font:inherit}
input[type=checkbox],input[type=radio]{accent-color:var(--accent);margin-top:.28rem}
textarea{min-height:6rem;resize:vertical;line-height:1.5}
textarea.code,textarea.mono{font-family:var(--mono);font-size:.86rem}
input:focus,textarea:focus,select:focus{outline:2px solid var(--accent);outline-offset:1px;border-color:var(--accent)}
button,.btn{font:inherit;font-weight:550;padding:.5rem .95rem;border-radius:var(--r);border:1px solid var(--ctl);background:var(--sheet);color:var(--fg);cursor:pointer;min-height:2.25rem}
button:hover:not(:disabled){border-color:var(--accent);color:var(--accent)}
button.primary{background:var(--accent);color:var(--accent-fg);border-color:var(--accent)}
button.primary:hover:not(:disabled){filter:brightness(1.08);color:var(--accent-fg)}
button.ghost{background:transparent;border-color:transparent}
button:disabled{opacity:.55;cursor:progress}
.row{display:flex;gap:.6rem;flex-wrap:wrap;align-items:center}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(13rem,1fr));gap:.5rem}
.chip{display:flex;align-items:center;gap:.5rem;background:var(--sheet);border:1px solid var(--rule);border-radius:var(--r);padding:.4rem .6rem;font-size:.92rem}
.chip input{accent-color:var(--accent)}
code,kbd{font-family:var(--mono);font-size:.88em;background:var(--sheet2);border-radius:4px;padding:.08rem .35rem;overflow-wrap:anywhere}
.code{font-size:1.35em;letter-spacing:.16em}
.muted{color:var(--muted)}
.e{color:var(--err)}.ok{color:var(--ok)}.warn{color:var(--warn)}
ul.clean{list-style:none;padding:0;margin:.4rem 0}
ul.clean li{display:flex;gap:.5rem;align-items:center;padding:.35rem 0;border-bottom:1px solid var(--rule)}
ul.clean li:last-child{border-bottom:0}
ul.clean .tag{margin:0;flex:none;min-width:3.6rem;text-align:center}
table{width:100%;border-collapse:collapse;font-size:.92rem;font-variant-numeric:tabular-nums}
th{font-size:.82rem;font-weight:650;color:var(--muted)}
th,td{text-align:left;padding:.5rem .4rem;border-bottom:1px solid var(--rule);vertical-align:top}
.foot{max-width:var(--w);margin:0 auto 2.5rem;padding:0 1rem;color:var(--muted);font-size:.84rem}
.shell.wide~.foot{max-width:64rem}
a.btn{display:inline-flex;align-items:center;text-decoration:none;color:var(--fg)}
a.btn:hover{border-color:var(--accent);color:var(--accent)}
.pill{display:inline-flex;align-items:center;gap:.35rem;font-size:.8rem;padding:.08rem .55rem;border-radius:1rem;border:1px solid var(--ctl);color:var(--muted)}
.pill.on{color:var(--ok);border-color:var(--ok)}
.pill.off{color:var(--err);border-color:var(--err)}
.pill.on::before,.pill.off::before{content:"";width:.5em;height:.5em;background:currentColor}
.pill.on::before{border-radius:50%}
.pill.off::before{transform:rotate(45deg)}
.kv{display:grid;grid-template-columns:max-content minmax(0,1fr);gap:.3rem 1.1rem;margin:.2rem 0}
.kv dt{color:var(--muted)}
.kv dd{margin:0;min-width:0;overflow-wrap:anywhere}
.tag{display:inline-block;font-size:.78rem;font-weight:650;padding:.02rem .45rem;border-radius:3px;border:1px solid currentColor;margin-left:.5rem;vertical-align:.08em;font-family:var(--sans)}
.tag.loosen{color:var(--err)}.tag.tighten{color:var(--ok)}
.diff{margin:.7rem 0;border:1px solid var(--rule);border-radius:var(--r);overflow:hidden;font:.84rem/1.5 var(--mono)}
.diff-row{display:grid;grid-template-columns:2.1rem minmax(0,1fr);border-top:1px solid var(--rule)}
.diff-row:first-child{border-top:0}
.diff-sign{padding:.3rem 0;text-align:center;color:var(--muted);user-select:none}
.diff-body{padding:.3rem .75rem .3rem 0;overflow-wrap:anywhere}
.diff-row.add{background:var(--add)}.diff-row.del{background:var(--del)}
.diff-row.add .diff-sign{color:var(--ok)}.diff-row.del .diff-sign{color:var(--err)}
.diff-body b{font-weight:650}
.toc{display:flex;gap:.4rem 1rem;flex-wrap:wrap;margin:0 0 1.4rem;padding:0 0 .7rem;border-bottom:1px solid var(--rule);font-size:.9rem}
.toc a{text-decoration:none}
.toc a:hover{text-decoration:underline}
.toc b{display:none}
@media(min-width:64rem){
  .shell.has-toc{display:grid;grid-template-columns:11rem minmax(0,1fr);gap:0 2.2rem;max-width:68rem}
  .shell.has-toc .toc{position:sticky;top:4.2rem;align-self:start;flex-direction:column;flex-wrap:nowrap;gap:.1rem;margin:0;padding:0;border:0}
  .shell.has-toc .toc b{display:block;color:var(--muted);font-size:.82rem;font-weight:650;margin-bottom:.3rem}
  .shell.has-toc .toc a{display:block;padding:.3rem .6rem;border-left:2px solid var(--rule);color:var(--fg)}
  .shell.has-toc .toc a:hover{border-left-color:var(--accent);color:var(--accent)}
  .shell.has-toc~.foot{max-width:68rem}
}
@media(max-width:34rem){.top{padding:.35rem .75rem}.shell{margin-top:1.4rem}.card{padding:.85rem .9rem}.kv{grid-template-columns:1fr;gap:0}.kv dt{margin-top:.5rem}}
@media(prefers-reduced-motion:no-preference){button,a{transition:background-color .12s,border-color .12s,color .12s}}
`;

// Tema: localStorage > sistem tercihi > koyu. Açık tema aşırı beyaz değil: sıcak, göz yormayan kırık beyaz.
const THEME_JS = `
(function(){
  var KEY='ht-theme';
  function apply(t){document.documentElement.setAttribute('data-theme',t);
    var d=document.getElementById('b-dark'),l=document.getElementById('b-light');
    if(d&&l){d.setAttribute('aria-pressed',String(t==='dark'));l.setAttribute('aria-pressed',String(t==='light'));}}
  var saved=null;try{saved=localStorage.getItem(KEY)}catch(e){}
  var sys=(window.matchMedia&&window.matchMedia('(prefers-color-scheme: light)').matches)?'light':'dark';
  apply(saved||sys);
  document.addEventListener('click',function(e){
    var b=e.target.closest('[data-theme-set]');if(!b)return;
    var t=b.getAttribute('data-theme-set');apply(t);try{localStorage.setItem(KEY,t)}catch(err){}
  });
})();`;

// Kopyalama: pano API'si yoksa gizli alan + execCommand ile devam eder (webview uyumlu).
const COPY_JS = `
(function(){
  function flash(el,txt){var old=el.textContent;el.textContent=txt;setTimeout(function(){el.textContent=old;},1600);}
  function copy(text){
    if(navigator.clipboard&&navigator.clipboard.writeText)return navigator.clipboard.writeText(text);
    return new Promise(function(res,rej){
      try{var t=document.createElement('textarea');t.value=text;t.setAttribute('readonly','');t.style.position='fixed';t.style.opacity='0';
        document.body.appendChild(t);t.select();var ok=document.execCommand('copy');document.body.removeChild(t);ok?res():rej(new Error('copy'));}
      catch(e){rej(e);}
    });
  }
  document.addEventListener('click',function(e){
    var b=e.target.closest('[data-copy]');if(!b)return;
    e.preventDefault();
    var src=b.getAttribute('data-copy');
    var el=src==='prev'?b.previousElementSibling:(src?document.querySelector(src):null);
    var text=el?(el.value!==undefined?el.value:el.textContent):'';
    copy(text).then(function(){flash(b,'Kopyalandı');}).catch(function(){flash(b,'Kopyalanamadı');});
  });
})();`;

// Tek gönderim: butona basıldığı anda disabled, iş bitince (veya hata olursa) geri açılır.
const GUARD_JS = `
(function(){
  function busy(btn){
    if(!btn||btn.dataset.busy==='1')return;
    btn.dataset.busy='1';
    btn.dataset.label=btn.textContent;
    btn.setAttribute('aria-busy','true');
    btn.textContent='İşleniyor…';
    setTimeout(function(){if(!btn.isConnected)return;
      delete btn.dataset.busy;btn.disabled=false;btn.removeAttribute('aria-busy');
      if(btn.dataset.label)btn.textContent=btn.dataset.label;},20000);
  }
  document.addEventListener('submit',function(e){
    var f=e.target;if(!f||f.tagName!=='FORM')return;
    // Zaten gönderiliyorsa ikinci gönderimi engelle.
    if(f.dataset.sending==='1'){e.preventDefault();return;}
    f.dataset.sending='1';
    // DİKKAT: düğme tıklama anında disable edilirse tarayıcı gönderimi iptal eder
    // (ve buradaki disabled kontrolü de preventDefault ederdi) → form sessizce hiç gitmez.
    // Bu yüzden disable işi gönderim başladıktan SONRA, sıradaki tura bırakılır.
    var btn=e.submitter&&e.submitter.tagName==='BUTTON'?e.submitter
      :f.querySelector('button[type="submit"],button:not([type]),input[type="submit"]');
    setTimeout(function(){if(btn&&btn.isConnected){btn.disabled=true;busy(btn);}},0);
  },true);
  document.addEventListener('click',function(e){
    var b=e.target.closest('button[data-once]');
    if(!b||b.form)return;   // form içindeki düğmeler submit yolundan işaretlenir
    b.disabled=true;busy(b);
  },true);
  // Sunucu hatası sayfayı yeniden basarsa form kilitli kalmasın.
  window.addEventListener('pageshow',function(){
    document.querySelectorAll('form[data-sending="1"]').forEach(function(f){
      delete f.dataset.sending;
      f.querySelectorAll('button[aria-busy]').forEach(function(b){
        delete b.dataset.busy;b.disabled=false;b.removeAttribute('aria-busy');
        if(b.dataset.label)b.textContent=b.dataset.label;
      });
    });
  });
})();`;

export interface PageOptions {
  title: string;
  body: string;
  /** Sayfaya özel ek stil. */
  css?: string;
  /** Sayfaya özel ek script (inline). */
  script?: string;
  /** Üst çubukta "hardtools" yanında gösterilecek küçük yazı. */
  subtitle?: string;
  /** Üst çubukta sağa eklenen HTML (ör. kullanıcı adı, çıkış). */
  actions?: string;
  /** Tablo/panel sayfaları için daha geniş içerik alanı (40rem yerine 64rem). */
  wide?: boolean;
  /** Uzun sayfalar için sayfa içi içindekiler: geniş ekranda sol sütun, dar ekranda üstte bağlantı satırı. */
  toc?: { id: string; label: string }[];
  /** <meta name="referrer"> değeri. Form gönderen OAuth sayfaları "same-origin" kullanır:
   *  "no-referrer" tarayıcıda form POST'una `Origin: null` yazdırır ve sunucu bunu reddeder. */
  referrer?: "no-referrer" | "same-origin";
}

const MARK = `<svg width="22" height="22" viewBox="0 0 22 22" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round" aria-hidden="true"><rect x="1.5" y="6.5" width="11" height="9" rx="4.5"/><rect x="9.5" y="6.5" width="11" height="9" rx="4.5"/></svg>`;
const ICON_MOON = `<svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round" aria-hidden="true"><path d="M13.5 9.6A5.8 5.8 0 0 1 6.4 2.5a5.8 5.8 0 1 0 7.1 7.1Z"/></svg>`;
const ICON_SUN = `<svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" aria-hidden="true"><circle cx="8" cy="8" r="2.8"/><path d="M8 1.5v1.6M8 12.9v1.6M1.5 8h1.6M12.9 8h1.6M3.4 3.4l1.1 1.1M11.5 11.5l1.1 1.1M3.4 12.6l1.1-1.1M11.5 4.5l1.1-1.1"/></svg>`;

export function page(o: PageOptions): string {
  const toc = o.toc?.length
    ? `<nav class="toc" aria-label="Bu sayfada"><b>Bu sayfada</b>${o.toc.map(t => `<a href="#${esc(t.id)}">${esc(t.label)}</a>`).join("")}</nav>` : "";
  return `<!doctype html>
<html lang="tr" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="${o.referrer ?? "no-referrer"}">
<meta name="color-scheme" content="dark light">
<title>${esc(o.title)} · hardtools</title>
<style>${CSS}${o.css ?? ""}</style>
</head>
<body>
<a class="skip" href="#main">İçeriğe geç</a>
<header class="top">
  <span class="brand">${MARK}<span>hardtools</span>${o.subtitle ? `<span class="crumb">${esc(o.subtitle)}</span>` : ""}</span>
  <span class="spacer"></span>
  ${o.actions ?? ""}
  <span class="theme" role="group" aria-label="Tema">
    <button type="button" class="ghost" id="b-dark" data-theme-set="dark" title="Koyu tema" aria-label="Koyu tema">${ICON_MOON}</button>
    <button type="button" class="ghost" id="b-light" data-theme-set="light" title="Açık tema" aria-label="Açık tema">${ICON_SUN}</button>
  </span>
</header>
<div class="shell${o.wide ? " wide" : ""}${toc ? " has-toc" : ""}">${toc}<main id="main">${o.body}</main></div>
<div class="foot">Sayfa verisi çerezde tutulmaz; kimlik bilgileri yalnızca sunucuda doğrulanır.</div>
<script>${THEME_JS}</script>
<script>${GUARD_JS}</script>
<script>${COPY_JS}</script>
${o.script ? `<script>${o.script}</script>` : ""}
</body>
</html>`;
}

/** Basit ortak başlık + açıklama bloğu. */
export function heading(title: string, note?: string): string {
  return `<h1>${esc(title)}</h1>${note ? `<p class="muted">${esc(note)}</p>` : ""}`;
}
