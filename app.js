const $ = (s, el = document) => el.querySelector(s);
const tl = (x, d = 2) => Number(x).toLocaleString("tr-TR", { minimumFractionDigits: d, maximumFractionDigits: d });
const yuzde = x => (x >= 0 ? "+" : "") + tl(x, 2) + "%";
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const b64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const ISLEM = { al: "alım", sat: "satış", aciga_sat: "açığa satış", kapat: "kapatma" };

// Şifreleme: ajan veriyi yalnız AÇIK anahtarla kilitler (X25519 + HKDF-SHA256 + AES-GCM).
// Özel anahtar burada, şifreden türetilir (anahtar_olustur.py ile aynı tuz ve tur sayısı).
const VERI_ADRESI = "../borsa-veri/veri.json";
const TUZ = new TextEncoder().encode("borsa-sayfa-v2|anahtar");
const TUR = 600000;
const HKDF_BILGI = new TextEncoder().encode("borsa-sayfa-v2");
const PKCS8_X25519 = Uint8Array.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20]);

async function ozelAnahtar(sifre) {
  const temel = await crypto.subtle.importKey("raw", new TextEncoder().encode(sifre), "PBKDF2", false, ["deriveBits"]);
  const tohum = new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", salt: TUZ, iterations: TUR, hash: "SHA-256" }, temel, 256));
  const pkcs8 = new Uint8Array(PKCS8_X25519.length + 32);
  pkcs8.set(PKCS8_X25519); pkcs8.set(tohum, PKCS8_X25519.length);
  tohum.fill(0);
  // çıkarılamaz anahtar: bu sayfadaki kod bile anahtarın baytlarını okuyamaz
  return crypto.subtle.importKey("pkcs8", pkcs8, { name: "X25519" }, false, ["deriveBits"]);
}

async function coz(paket, ozel) {
  if (paket.v !== 2) throw new Error("sürüm");
  const epk = b64(paket.epk);
  const gecici = await crypto.subtle.importKey("raw", epk, { name: "X25519" }, true, []);
  const ortak = await crypto.subtle.deriveBits({ name: "X25519", public: gecici }, ozel, 256);
  const hkdf = await crypto.subtle.importKey("raw", ortak, "HKDF", false, ["deriveKey"]);
  const anahtar = await crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: epk, info: HKDF_BILGI },
    hkdf, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
  const acik = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b64(paket.iv) }, anahtar, b64(paket.veri));
  return JSON.parse(new TextDecoder().decode(acik));
}

// "Hatırla": şifre değil, çıkarılamaz özel anahtar nesnesi IndexedDB'de durur.
function db() {
  return new Promise((ok, hata) => {
    const r = indexedDB.open("borsa", 1);
    r.onupgradeneeded = () => r.result.createObjectStore("anahtar");
    r.onsuccess = () => ok(r.result); r.onerror = () => hata(r.error);
  });
}
async function depo(islem, deger) {
  const d = await db();
  return new Promise((ok, hata) => {
    const t = d.transaction("anahtar", islem === "oku" ? "readonly" : "readwrite").objectStore("anahtar");
    const r = islem === "oku" ? t.get("ozel") : islem === "yaz" ? t.put(deger, "ozel") : t.delete("ozel");
    r.onsuccess = () => ok(r.result); r.onerror = () => hata(r.error);
  });
}

async function ac(ozel, hatirla) {
  $("#hata").textContent = "Açılıyor…";
  let paket;
  try {
    const y = await fetch(VERI_ADRESI + "?" + Date.now(), { cache: "no-store", referrerPolicy: "no-referrer" });
    if (!y.ok) throw 0;
    paket = await y.json();
  } catch { $("#hata").textContent = "Veri henüz yok ya da indirilemedi."; return; }
  try {
    const v = await coz(paket, ozel);
    if (hatirla) await depo("yaz", ozel);
    $("#kilit").hidden = true; $("#ana").hidden = false;
    ciz(v);
  } catch { $("#hata").textContent = "Şifre yanlış."; await depo("sil").catch(() => {}); }
}

if (!crypto.subtle) $("#hata").textContent = "Bu tarayıcı güvenli şifre çözmeyi desteklemiyor.";
$("#form").addEventListener("submit", async e => {
  e.preventDefault();
  const alan = $("#sifre"), sifre = alan.value;
  alan.value = "";
  $("#hata").textContent = "Anahtar hesaplanıyor…";
  try { await ac(await ozelAnahtar(sifre), $("#hatirla").checked); }
  catch { $("#hata").textContent = "Bu tarayıcı X25519 desteklemiyor; güncel Chrome, Safari ya da Firefox gerekir."; }
});
depo("oku").then(k => k && ac(k, false)).catch(() => {});
localStorage.removeItem("borsa_sifre"); // eski sürümün sakladığı şifreyi temizle

function md(metin) {
  let html = "", liste = false;
  for (const satir of metin.split("\n")) {
    const s = esc(satir).replace(/\*\*(.+?)\*\*/g, "<b>$1</b>")
      .replace(/\[([^\]]+)\]\((https?:[^)]+)\)/g, '<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>');
    if (/^\s*[-*] /.test(satir)) { if (!liste) { html += "<ul>"; liste = true; } html += "<li>" + s.replace(/^\s*[-*] /, "") + "</li>"; continue; }
    if (liste) { html += "</ul>"; liste = false; }
    if (/^#+ /.test(satir)) html += "<h4>" + s.replace(/^#+ /, "") + "</h4>";
    else if (satir.trim()) html += "<p>" + s + "</p>";
  }
  return html + (liste ? "</ul>" : "");
}

// ---------- biçim ----------
const isaret = x => (x > 0 ? "+" : x < 0 ? "−" : "");
const tlI = (x, d = 2) => isaret(x) + tl(Math.abs(x), d);
const yzI = (x, d = 2) => isaret(x) + tl(Math.abs(x), d) + "%";
const yon = x => (x > 0 ? "up" : x < 0 ? "down" : "");
const kisaTarih = t => { const [, a, g] = t.split("-"); return `${+g} ${["Oca", "Şub", "Mar", "Nis", "May", "Haz", "Tem", "Ağu", "Eyl", "Eki", "Kas", "Ara"][+a - 1]}`; };
const ALIS = new Set(["al", "kapat"]);

// ---------- genel grafik ----------
// o: { t:[tarih], seriler:[{ad, renk, d:[], kalin, kesik}], bantlar:[{alt:[], ust:[], renk, saydam}],
//      yatay:[{deger, renk, etiket, kesik}], isaretler:[{i, deger, alis, metin}], H, fmt, mini, ipucuEk(i) }
function grafik(kutu, o) {
  const t = o.t, n = t.length;
  if (!n) { kutu.innerHTML = '<div class="bos">Henüz veri yok.</div>'; return; }
  const W = Math.max(280, kutu.clientWidth || 300), H = o.H || 220;
  const m = o.mini ? { l: 2, r: 2, t: 4, b: 4 } : { l: 50, r: 10, t: 10, b: 22 };
  const fmt = o.fmt || (d => tl(d, 0));
  const hepsi = [];
  for (const s of o.seriler) for (const d of s.d) if (d != null && !isNaN(d)) hepsi.push(d);
  for (const b of o.bantlar || []) for (const k of ["alt", "ust"]) for (const d of b[k]) if (d != null) hepsi.push(d);
  for (const y of o.yatay || []) if (y.deger != null) hepsi.push(y.deger);
  let lo = Math.min(...hepsi), hi = Math.max(...hepsi);
  const pay = Math.max((hi - lo) * 0.12, Math.abs(hi) * 0.004, 0.01); lo -= pay; hi += pay;
  if (o.ustSinir != null) hi = Math.min(hi, o.ustSinir + pay * 0.25);
  const x = i => m.l + (n === 1 ? (W - m.l - m.r) / 2 : i * (W - m.l - m.r) / (n - 1));
  const y = d => m.t + (hi - d) * (H - m.t - m.b) / (hi - lo);
  const yol = d => { let s = "", ac = false; d.forEach((v, i) => { if (v == null || isNaN(v)) { ac = false; return; } s += (ac ? "L" : "M") + x(i).toFixed(1) + "," + y(v).toFixed(1); ac = true; }); return s; };
  let svg = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(o.etiket || "grafik")}">`;
  if (!o.mini) {
    for (let k = 0; k <= 4; k++) {
      const d = lo + (hi - lo) * k / 4;
      svg += `<line x1="${m.l}" x2="${W - m.r}" y1="${y(d)}" y2="${y(d)}" class="izgara"/>
        <text x="${m.l - 7}" y="${y(d) + 3.5}" text-anchor="end" class="eksen">${fmt(d)}</text>`;
    }
    const et = n <= 5 ? [...Array(n).keys()] : [0, Math.round((n - 1) / 3), Math.round(2 * (n - 1) / 3), n - 1];
    for (const i of et) svg += `<text x="${x(i)}" y="${H - 5}" text-anchor="${n === 1 ? "middle" : i === 0 ? "start" : i === n - 1 ? "end" : "middle"}" class="eksen">${kisaTarih(t[i])}</text>`;
  }
  for (const b of o.bantlar || []) {
    const ic = b.ust.map((u, i) => [i, u, b.alt[i]]).filter(([, u, a]) => u != null && a != null);
    if (!ic.length) continue;
    if (ic.length === 1) {
      const [i, u, a] = ic[0];
      svg += `<rect x="${x(i) - 5}" y="${y(u)}" width="10" height="${Math.max(1, y(a) - y(u))}" rx="3" fill="${b.renk}" fill-opacity="${b.saydam}"/>`;
    } else {
      svg += `<path d="M${ic.map(([i, u]) => x(i).toFixed(1) + "," + y(u).toFixed(1)).join("L")}L${ic.slice().reverse().map(([i, , a]) => x(i).toFixed(1) + "," + y(a).toFixed(1)).join("L")}Z" fill="${b.renk}" fill-opacity="${b.saydam}"/>`;
    }
  }
  for (const h of o.yatay || []) {
    if (h.deger == null) continue;
    svg += `<line x1="${m.l}" x2="${W - m.r}" y1="${y(h.deger)}" y2="${y(h.deger)}" stroke="${h.renk}" stroke-width="1.2" ${h.kesik ? 'stroke-dasharray="4 3"' : ""}/>`;
    if (h.etiket && !o.mini) svg += `<text x="${W - m.r - 2}" y="${y(h.deger) - 4}" text-anchor="end" class="eksen" fill="${h.renk}" style="fill:${h.renk}">${esc(h.etiket)}</text>`;
  }
  for (const s of o.seriler) {
    if (n > 1) svg += `<path d="${yol(s.d)}" fill="none" stroke="${s.renk}" stroke-width="${s.kalin || 2}" stroke-linejoin="round" stroke-linecap="round" ${s.kesik ? 'stroke-dasharray="4 4"' : ""}/>`;
    const sonI = s.d.map((v, i) => [v, i]).filter(([v]) => v != null).pop();
    if (sonI && !s.noktasiz) svg += `<circle cx="${x(sonI[1])}" cy="${y(sonI[0])}" r="${o.mini ? 2.5 : 4}" fill="${s.renk}" stroke="var(--surface)" stroke-width="2"/>`;
  }
  for (const k of o.isaretler || []) {
    const cx = x(k.i), cy = y(k.deger), r = o.mini ? 3 : 6;
    const uc = k.alis ? `${cx},${cy - r} ${cx - r},${cy + r * 0.8} ${cx + r},${cy + r * 0.8}` : `${cx},${cy + r} ${cx - r},${cy - r * 0.8} ${cx + r},${cy - r * 0.8}`;
    svg += `<polygon points="${uc}" fill="var(--${k.alis ? "up" : "down"})" stroke="var(--surface)" stroke-width="1.5"/>`;
  }
  if (o.mini) { kutu.innerHTML = svg + "</svg>"; return; }
  svg += `<line class="kursor" y1="${m.t}" y2="${H - m.b}" visibility="hidden"/>
    <rect x="0" y="0" width="${W}" height="${H}" fill="transparent" class="alan"/></svg><div class="tip"></div>`;
  kutu.innerHTML = svg;
  const alan = $(".alan", kutu), kursor = $(".kursor", kutu), ipucu = $(".tip", kutu);
  const goster = e => {
    const r = kutu.getBoundingClientRect(), px = (e.touches ? e.touches[0].clientX : e.clientX) - r.left;
    const olcek = W / r.width;
    const i = n === 1 ? 0 : Math.max(0, Math.min(n - 1, Math.round((px * olcek - m.l) / ((W - m.l - m.r) / (n - 1)))));
    kursor.setAttribute("x1", x(i)); kursor.setAttribute("x2", x(i)); kursor.setAttribute("visibility", "visible");
    ipucu.innerHTML = `<div class="h"><b>${kisaTarih(t[i])} ${t[i].slice(0, 4)}</b></div>` +
      o.seriler.filter(s => s.d[i] != null && !s.ipucusuz).map(s => `<div style="--c:${s.renk}">${esc(s.ad)}: ${fmt(s.d[i], true)}</div>`).join("") +
      (o.ipucuEk ? o.ipucuEk(i) : "") +
      (o.isaretler || []).filter(k => k.i === i).map(k => `<div class="h isl"><b class="${k.alis ? "up" : "down"}">${esc(k.baslik)}</b><br>${esc(k.metin)}</div>`).join("");
    ipucu.style.display = "block";
    const sol = x(i) / olcek;
    ipucu.style.left = Math.min(Math.max(0, sol - ipucu.offsetWidth / 2), r.width - ipucu.offsetWidth) + "px";
    ipucu.style.top = "4px";
  };
  const gizle = () => { ipucu.style.display = "none"; kursor.setAttribute("visibility", "hidden"); };
  alan.addEventListener("pointermove", goster); alan.addEventListener("pointerdown", goster);
  alan.addEventListener("pointerleave", gizle);
}

// ---------- sayfa ----------
function ciz(v) {
  const g = v.gecmis, son = g[g.length - 1], onceki = g[g.length - 2], b = v.butce, o = v.ozet;
  const getiri = (o.ozkaynak / b - 1) * 100;
  const endeksGetiri = son ? (son.endeks / b - 1) * 100 : 0;
  const fark = son ? getiri - endeksGetiri : null;
  const gunluk = son && onceki ? (son.ajan / onceki.ajan - 1) * 100 : null;
  const gunSay = g.length;
  const sansNot = !son ? "Henüz kapanış verisi yok."
    : gunSay < 20 ? `${gunSay} işlem günü: şanstan ayırt etmek için çok erken (en az 20 gün).`
    : son.gecti >= 95 ? "Rastgele portföylerin çok önünde." : son.gecti >= 50 ? "Ortalamanın üstünde ama şans aralığında." : "Rastgele seçimin ortalamasının altında.";
  const k = v.karne || { ozet: {}, islemler: [] }, ko = k.ozet || {};
  const gunlukler = v.gunlukler || (v.gunluk ? [{ ad: v.gunluk.ad, metin: v.gunluk.metin }] : []);
  const sonIslemGunu = v.islemler.length ? v.islemler[0].tarih : null;
  const bugunIslem = v.islemler.filter(i => i.tarih === sonIslemGunu);
  const ozetSatiri = gunlukler[0] && gunlukler[0].ozet;
  const kald = o.kaldirac == null ? 0 : o.kaldirac;
  const fiyatlar = v.fiyatlar || {};
  const hisseler = Object.keys(fiyatlar);

  $("#ana").innerHTML = `
  <header class="bar">
    <div><span class="logo">BORSA·AJANI</span><span class="canli"></span>
      <span class="muted mono small">${new Date(v.guncelleme).toLocaleString("tr-TR", { dateStyle: "medium", timeStyle: "short" })}</span></div>
    <button id="cikis">kilitle</button>
  </header>

  <section class="hero">
    <div class="etiket">ÖZKAYNAK · başlangıç ${tl(b, 0)} TL</div>
    <div class="dev mono">${tl(o.ozkaynak)}<span class="birim">TL</span></div>
    <div class="satir mono">
      <span class="${yon(getiri)}">${tlI(o.ozkaynak - b)} TL · ${yzI(getiri)}</span>
      ${gunluk != null ? `<span class="muted">son gün <b class="${yon(gunluk)}">${yzI(gunluk)}</b></span>` : ""}
      ${fark != null ? `<span class="muted">BIST100'e göre <b class="${yon(fark)}">${isaret(fark)}${tl(Math.abs(fark))} puan</b></span>` : ""}
    </div>
  </section>

  <section class="kart bugun">
    <div class="etiket">${gunlukler[0] ? "AJANIN SON KARARI · " + esc(kisaTarih(gunlukler[0].ad)) : "AJANIN SON KARARI"}</div>
    <div class="ozet">${ozetSatiri ? esc(ozetSatiri) : bugunIslem.length ? "Son işlem gününde " + bugunIslem.length + " işlem yaptı." : "Henüz bir karar özeti yok."}</div>
    ${bugunIslem.length ? `<div class="cipler">${bugunIslem.map(i => `<span class="cip ${ALIS.has(i.islem) ? "up" : "down"}">${ALIS.has(i.islem) ? "▲" : "▼"} ${esc(i.hisse)} ${esc(i.adet)} @ ${tl(i.fiyat)}</span>`).join("")}<span class="muted small mono">${esc(sonIslemGunu)}</span></div>` : ""}
  </section>

  ${v.makro && v.makro.length ? `<section class="makro">${v.makro.map(mk => `<div><span>${esc(mk.ad)}</span><b class="mono">${tl(mk.son, mk.son > 1000 ? 0 : 2)}</b><i class="mono ${yon(mk.degisim)}">${yzI(mk.degisim)}</i></div>`).join("")}</section>` : ""}

  <section class="karolar">
    <div class="karo"><span>Şans ölçer</span><b class="mono">${son ? "%" + tl(son.gecti, 0) : "–"}</b>
      <div class="olcer"><i style="left:${son ? son.gecti : 50}%"></i></div><small>rastgele portföylerin geçtiği kısmı</small></div>
    <div class="karo"><span>Nakit</span><b class="mono ${o.nakit < 0 ? "down" : ""}">${tl(o.nakit)}</b><small>${o.nakit < 0 ? "borç" : "TL"}</small></div>
    <div class="karo"><span>Kaldıraç</span><b class="mono">${o.kaldirac == null ? "–" : tl(o.kaldirac) + "x"}</b>
      <div class="cubuk"><i style="width:${Math.min(100, kald / o.kaldirac_sinir * 100)}%"></i></div><small>sınır ${o.kaldirac_sinir}x</small></div>
    <div class="karo"><span>İsabet</span><b class="mono">${ko.isabet != null ? "%" + tl(ko.isabet, 0) : "–"}</b><small>${ko.sayi ? `${ko.kazanan}/${ko.sayi} kapanan işlem` : "kapanan işlem yok"}</small></div>
  </section>
  <p class="not">${sansNot}</p>

  <h2>Şans bulutu</h2>
  <section class="kart">
    <div class="lejant"><span style="--c:var(--s1)">Ajan</span><span style="--c:var(--s2)">BIST100'de bekleseydi</span><span class="bant">300 rastgele portföy</span></div>
    <div class="grafik" id="g-ana"></div>
    <p class="not">Gri bulut, ajanın işlemlerini rastgele hisselerle taklit eden 300 portföyün yayıldığı aralık (koyu kısım ortadaki yarısı). Ajanın çizgisi bulutun üstüne çıkıyorsa sonuç şansla açıklanamıyor demektir.</p>
    <div class="etiket" style="margin-top:14px">TEPEDEN DÜŞÜŞ</div>
    <div class="grafik" id="g-dusus"></div>
    <details><summary>Tablo olarak gör</summary>
      <table><tr><th>Tarih</th><th class="r">Ajan</th><th class="r">BIST100</th><th class="r">Rastgele</th><th class="r">Şans</th></tr>
      ${g.slice().reverse().map(r => `<tr><td>${r.t}</td><td class="r">${tl(r.ajan)}</td><td class="r">${tl(r.endeks)}</td><td class="r">${tl(r.rastgele)}</td><td class="r">%${tl(r.gecti, 0)}</td></tr>`).join("")}
      </table></details>
  </section>

  <h2>Pozisyonlar</h2>
  ${v.pozisyonlar.length ? `<section class="pozlar">${v.pozisyonlar.map(p => {
    const emirler = v.bekleyen.filter(e => e.kod === p.kod);
    const stop = emirler.find(e => e.stop != null), lim = emirler.find(e => e.limit != null && !ALIS.has(e.islem));
    const uzak = stop ? (stop.stop / p.fiyat - 1) * 100 : null;
    return `<div class="poz" role="button" tabindex="0" data-kod="${esc(p.kod)}">
      <div class="ust"><b>${esc(p.kod)}</b>${p.yon === "açığa" ? '<span class="tag">açığa</span>' : ""}
        <span class="mono ${yon(p.kz)}">${tlI(p.kz)} TL · ${yzI(p.kz_yuzde ?? 0, 1)}</span></div>
      <div class="mini" data-mini="${esc(p.kod)}"></div>
      <div class="alt mono small muted">${p.adet} adet · ort ${tl(p.ort ?? 0)} → ${tl(p.fiyat)}
        ${stop ? `<br><span class="down">stop ${tl(stop.stop)} (${yzI(uzak, 1)})</span>` : ""}${lim ? ` · <span class="up">hedef ${tl(lim.limit)}</span>` : ""}</div>
    </div>`;
  }).join("")}</section>` : '<section class="kart"><div class="bos">Pozisyon yok, hepsi nakitte.</div></section>'}

  ${hisseler.length ? `<h2>Hisse grafiği</h2>
  <section class="kart">
    <div class="sekmeler">${hisseler.map(h => `<button data-sekme="${esc(h)}">${esc(h)}</button>`).join("")}</div>
    <div class="lejant"><span class="ucgen up">alım</span><span class="ucgen down">satış</span><span style="--c:var(--muted)" class="kesik">ort. maliyet</span><span style="--c:var(--down)" class="kesik">stop</span><span style="--c:var(--up)" class="kesik">limit</span></div>
    <div class="grafik" id="g-hisse"></div>
    <div id="hisse-islem"></div>
  </section>` : ""}

  ${v.bekleyen.length ? `<h2>Bekleyen emirler</h2><section class="kart">${v.bekleyen.map(e => `<div class="kalem">
    <span class="tag">${ISLEM[e.islem] || esc(e.islem)}</span><b>${esc(e.kod)}</b> <span class="mono">${esc(e.miktar)}</span>
    ${e.kalan_gun != null ? `<span class="muted small"> · ${e.kalan_gun} gün kaldı</span>` : ""}
    <div class="neden">${esc(e.gerekce)}</div></div>`).join("")}</section>` : ""}

  <h2>Karne</h2>
  <section class="kart">
    <div class="karne mono">
      <div><span>Kapanan</span><b>${ko.sayi || 0}</b></div>
      <div><span>Ort. kazanç</span><b class="up">${ko.ort_kazanc != null ? tlI(ko.ort_kazanc) : "–"}</b></div>
      <div><span>Ort. kayıp</span><b class="down">${ko.ort_kayip != null ? tlI(ko.ort_kayip) : "–"}</b></div>
      <div><span>Ort. tutma</span><b>${ko.ort_gun != null ? tl(ko.ort_gun, 1) + " gün" : "–"}</b></div>
      <div><span>Gerçekleşen</span><b class="${yon(ko.toplam || 0)}">${tlI(ko.toplam || 0)}</b></div>
    </div>
    ${k.islemler.length ? k.islemler.map(c => `<details class="kalem"><summary><b>${esc(c.kod)}</b> <span class="muted small">${esc(c.yon)} · ${esc(kisaTarih(c.giris))} → ${esc(kisaTarih(c.cikis))} · ${c.gun} gün</span>
      <span class="mono sag ${yon(c.kz)}">${tlI(c.kz)} TL (${yzI(c.yuzde, 1)})</span></summary>
      <div class="neden"><b>Girerken:</b> ${esc(c.neden_girdi)}</div><div class="neden"><b>Çıkarken:</b> ${esc(c.neden_cikti)}</div></details>`).join("")
      : '<div class="bos">Henüz kapanmış işlem yok; ilk satıştan sonra burada sonuçlar görünür.</div>'}
  </section>

  ${gunlukler.length ? `<h2>Ajanın defteri</h2><section class="kart akis">${gunlukler.map((gn, i) => `<details ${i === 0 ? "open" : ""}>
    <summary><span class="nokta"></span><b class="mono">${esc(kisaTarih(gn.ad))}</b> <span class="muted">${esc(gn.ozet || "")}</span></summary>
    <div class="md">${md(gn.ozet ? gn.metin.replace(/^>.*\n?/m, "") : gn.metin)}</div></details>`).join("")}</section>` : ""}

  ${v.dersler ? `<h2>Ajanın dersleri</h2><section class="kart md">${md(v.dersler)}</section>` : ""}
  ${v.rapor ? `<h2>Haftalık rapor · ${esc(v.rapor.ad)}</h2><section class="kart"><details><summary>Raporu aç</summary><div class="md">${md(v.rapor.metin)}</div></details></section>` : ""}

  <h2>Tüm işlemler</h2>
  <section class="kart">${v.islemler.length ? `<details><summary>${v.islemler.length} işlem</summary>${v.islemler.map(i => `<div class="kalem">
    <span class="tag">${ISLEM[i.islem] || esc(i.islem)}</span><b>${esc(i.hisse)}</b>
    <span class="mono">${esc(i.adet)} adet @ ${tl(i.fiyat)}</span> <span class="muted small">· ${esc(i.tarih)}</span>
    <div class="neden">${esc(i.gerekce)}</div></div>`).join("")}</details>` : '<div class="bos">Henüz işlem yok.</div>'}</section>

  <p class="not" style="margin-top:28px">Sanal para, gerçek fiyatlar. Yatırım tavsiyesi değildir.</p>`;

  $("#cikis").onclick = async () => { await depo("sil").catch(() => {}); location.reload(); };

  let secili = hisseler.includes(v.pozisyonlar[0]?.kod) ? v.pozisyonlar[0].kod : hisseler[0];
  const hepsiniCiz = () => {
    anaGrafik(v);
    for (const el of document.querySelectorAll("[data-mini]")) miniGrafik(el, v, el.dataset.mini);
    if (secili) hisseGrafik(v, secili);
  };
  for (const bt of document.querySelectorAll("[data-sekme]")) bt.onclick = () => { secili = bt.dataset.sekme; hisseGrafik(v, secili); };
  for (const bt of document.querySelectorAll(".poz")) bt.onclick = () => {
    if (!fiyatlar[bt.dataset.kod]) return;
    secili = bt.dataset.kod; hisseGrafik(v, secili); $("#g-hisse").scrollIntoView({ behavior: "smooth", block: "center" });
  };
  hepsiniCiz();
  let zaman; addEventListener("resize", () => { clearTimeout(zaman); zaman = setTimeout(hepsiniCiz, 150); });
}

function anaGrafik(v) {
  const g = v.gecmis, t = g.map(r => r.t);
  const dg = Object.fromEntries((v.dagilim || []).map(d => [d.t, d]));
  const al = k => t.map(x => dg[x] ? dg[x][k] : null);
  grafik($("#g-ana"), {
    t, H: 240, etiket: "Ajan, BIST100 ve rastgele portföy dağılımı",
    fmt: (d, ip) => ip ? tl(d) + " TL" : tl(d, 0),
    bantlar: [{ alt: al("p5"), ust: al("p95"), renk: "var(--bulut)", saydam: 0.18 },
              { alt: al("p25"), ust: al("p75"), renk: "var(--bulut)", saydam: 0.28 }],
    seriler: [{ ad: "Rastgele ortanca", renk: "var(--bulut)", d: g.map(r => r.rastgele), kalin: 1.2, kesik: true, noktasiz: true },
              { ad: "BIST100", renk: "var(--s2)", d: g.map(r => r.endeks) },
              { ad: "Ajan", renk: "var(--s1)", d: g.map(r => r.ajan), kalin: 2.6 }],
    ipucuEk: i => `<div class="h muted">Şans ölçer: %${tl(g[i].gecti, 0)}</div>` +
      (dg[t[i]] ? `<div class="h muted">Bulut: ${tl(dg[t[i]].p5, 0)}–${tl(dg[t[i]].p95, 0)}</div>` : ""),
  });
  const dusus = d => { let tepe = -Infinity; return d.map(x => { tepe = Math.max(tepe, x); return (x / tepe - 1) * 100; }); };
  if (t.length < 2) { $("#g-dusus").innerHTML = '<div class="bos small">İkinci kapanıştan sonra çizilir.</div>'; return; }
  grafik($("#g-dusus"), {
    t, H: 110, etiket: "Tepeden düşüş yüzdesi", ustSinir: 0,
    fmt: (d, ip) => ip ? yzI(d) : tl(d, 1) + "%",
    yatay: [{ deger: 0, renk: "var(--line)" }],
    seriler: [{ ad: "BIST100", renk: "var(--s2)", d: dusus(g.map(r => r.endeks)), kalin: 1.5 },
              { ad: "Ajan", renk: "var(--s1)", d: dusus(g.map(r => r.ajan)) }],
  });
}

function hisseVerisi(v, kod, gunSiniri) {
  const f = v.fiyatlar[kod]; if (!f) return null;
  let t = f.t, c = f.c;
  if (gunSiniri && t.length > gunSiniri) { t = t.slice(-gunSiniri); c = c.slice(-gunSiniri); }
  const islemler = v.islemler.filter(i => i.hisse === kod);
  const isaretler = islemler.map(i => ({ i: t.indexOf(i.tarih), deger: +i.fiyat, alis: ALIS.has(i.islem),
    baslik: `${ISLEM[i.islem] || i.islem} ${i.adet} adet @ ${tl(i.fiyat)}`, metin: i.gerekce })).filter(k => k.i >= 0);
  const p = v.pozisyonlar.find(x => x.kod === kod);
  const emir = v.bekleyen.filter(e => e.kod === kod);
  const yatay = [];
  if (p && p.ort) yatay.push({ deger: p.ort, renk: "var(--muted)", etiket: "ort " + tl(p.ort), kesik: true });
  for (const e of emir) {
    if (e.stop != null) yatay.push({ deger: e.stop, renk: "var(--down)", etiket: "stop " + tl(e.stop), kesik: true });
    if (e.limit != null) yatay.push({ deger: e.limit, renk: "var(--up)", etiket: "limit " + tl(e.limit), kesik: true });
  }
  return { t, c, isaretler, yatay, islemler };
}

function miniGrafik(el, v, kod) {
  const h = hisseVerisi(v, kod, 60); if (!h) return;
  const yukselis = h.c[h.c.length - 1] >= h.c[0];
  grafik(el, { t: h.t, H: 56, mini: true, seriler: [{ ad: kod, renk: `var(--${yukselis ? "up" : "down"})`, d: h.c, kalin: 1.6 }],
    yatay: h.yatay, isaretler: h.isaretler });
}

function hisseGrafik(v, kod) {
  for (const bt of document.querySelectorAll("[data-sekme]")) bt.classList.toggle("secili", bt.dataset.sekme === kod);
  const h = hisseVerisi(v, kod); if (!h) return;
  grafik($("#g-hisse"), { t: h.t, H: 220, etiket: kod + " fiyatı ve işlemler", fmt: (d, ip) => ip ? tl(d) + " TL" : tl(d, d < 100 ? 1 : 0),
    seriler: [{ ad: kod, renk: "var(--s1)", d: h.c }], yatay: h.yatay, isaretler: h.isaretler });
  $("#hisse-islem").innerHTML = h.islemler.length ? h.islemler.map(i => `<div class="kalem">
    <span class="tag ${ALIS.has(i.islem) ? "up" : "down"}">${ISLEM[i.islem] || esc(i.islem)}</span>
    <span class="mono">${esc(i.adet)} adet @ ${tl(i.fiyat)}</span> <span class="muted small">· ${esc(i.tarih)}</span>
    <div class="neden">${esc(i.gerekce)}</div></div>`).join("") : '<div class="bos small">Bu hissede işlem yok.</div>';
}
