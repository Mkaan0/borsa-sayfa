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

function ciz(v) {
  const g = v.gecmis, son = g[g.length - 1], b = v.butce, o = v.ozet;
  const getiri = (o.ozkaynak / b - 1) * 100;
  const endeksGetiri = son ? (son.endeks / b - 1) * 100 : 0;
  const fark = son ? getiri - endeksGetiri : 0;
  const gun = g.length;
  const sansNot = !son ? "Henüz kapanış verisi yok."
    : gun < 20 ? `${gun} işlem günü: şanstan ayırt etmek için çok erken (en az 20 gün).`
    : son.gecti >= 95 ? "Rastgele portföylerin çok gerisinde bırakıyor." : son.gecti >= 50 ? "Ortalamanın üstünde ama şans aralığında." : "Rastgele seçimin ortalamasının altında.";

  $("#ana").innerHTML = `
    <div class="top"><h1>Borsa ajanı</h1>
      <span class="muted small">${new Date(v.guncelleme).toLocaleString("tr-TR", { dateStyle: "medium", timeStyle: "short" })} · <button id="cikis">kilitle</button></span></div>
    <div class="card">
      <div class="muted small">Özkaynak (başlangıç ${tl(b, 0)} TL)</div>
      <div class="hero-num">${tl(o.ozkaynak)} TL</div>
      <div class="hero-sub">
        <span class="${getiri >= 0 ? "up" : "down"}">${yuzde(getiri)}</span>
        ${son ? `<span class="muted">BIST100'e göre <b class="${fark >= 0 ? "up" : "down"}">${(fark >= 0 ? "+" : "") + tl(fark)} puan</b></span>` : ""}
      </div>
    </div>
    <div class="tiles">
      <div class="tile"><span class="muted small">Şans ölçer</span><b>${son ? "%" + tl(son.gecti, 0) : "–"}</b>
        <div class="meter"><i style="width:${son ? son.gecti : 0}%"></i></div>
        <div class="muted small" style="margin-top:6px">rastgele portföylerin geçtiği kısmı</div></div>
      <div class="tile"><span class="muted small">Nakit</span><b class="${o.nakit < 0 ? "down" : ""}">${tl(o.nakit)}</b>
        <span class="muted small">${o.nakit < 0 ? "borç" : "TL"}</span></div>
      <div class="tile"><span class="muted small">Kaldıraç</span><b>${o.kaldirac == null ? "–" : tl(o.kaldirac) + "x"}</b>
        <span class="muted small">sınır ${o.kaldirac_sinir}x</span></div>
      <div class="tile"><span class="muted small">Masraf</span><b>${tl(o.komisyon + o.faiz)}</b>
        <span class="muted small">komisyon ${tl(o.komisyon)} · faiz ${tl(o.faiz)}</span></div>
    </div>
    <p class="muted small" style="margin:10px 2px 0">${sansNot}</p>

    <h2>Değer, gün gün</h2>
    <div class="card">
      <div class="legend"><span style="--c:var(--s1)">Ajan</span><span style="--c:var(--s2)">BIST100'de bekleseydi</span><span style="--c:var(--s3)">Rastgele portföy ortancası</span></div>
      <div class="chart" id="grafik"></div>
      <details style="margin-top:10px"><summary>Tablo olarak gör</summary>
        <table><tr><th>Tarih</th><th class="r">Ajan</th><th class="r">BIST100</th><th class="r">Rastgele</th><th class="r">Şans</th></tr>
        ${g.slice().reverse().map(r => `<tr><td>${r.t}</td><td class="r">${tl(r.ajan)}</td><td class="r">${tl(r.endeks)}</td><td class="r">${tl(r.rastgele)}</td><td class="r">%${tl(r.gecti, 0)}</td></tr>`).join("")}
        </table></details>
    </div>

    <h2>Pozisyonlar</h2>
    <div class="card">${v.pozisyonlar.length ? `<table>
      <tr><th>Kod</th><th class="r">Adet</th><th class="r">Fiyat</th><th class="r">Değer</th><th class="r">K/Z</th></tr>
      ${v.pozisyonlar.map(p => `<tr><td>${esc(p.kod)}${p.yon === "açığa" ? ' <span class="tag">açığa</span>' : ""}</td>
        <td class="r">${p.adet}</td><td class="r">${tl(p.fiyat)}</td><td class="r">${tl(p.deger)}</td>
        <td class="r ${p.kz >= 0 ? "up" : "down"}">${(p.kz >= 0 ? "+" : "") + tl(p.kz)}</td></tr>`).join("")}</table>`
      : '<div class="bos">Pozisyon yok, hepsi nakitte.</div>'}</div>

    ${v.bekleyen.length ? `<h2>Bekleyen emirler</h2><div class="card">${v.bekleyen.map(e => `<div class="item">
      <span class="tag">${ISLEM[e.islem] || esc(e.islem)}</span><b>${esc(e.kod)}</b> · ${esc(e.miktar)}
      <div class="why">${esc(e.gerekce)}</div></div>`).join("")}</div>` : ""}

    <h2>Son işlemler</h2>
    <div class="card">${v.islemler.length ? v.islemler.map(i => `<div class="item">
      <span class="tag">${ISLEM[i.islem] || esc(i.islem)}</span><b>${esc(i.hisse)}</b>
      · ${esc(i.adet)} adet @ ${tl(i.fiyat)} <span class="muted small">· ${esc(i.tarih)}</span>
      <div class="why">${esc(i.gerekce)}</div></div>`).join("") : '<div class="bos">Henüz işlem yok.</div>'}</div>

    ${v.gunluk ? `<h2>Ajanın son notu · ${esc(v.gunluk.ad)}</h2><div class="card md">${md(v.gunluk.metin)}</div>` : ""}
    ${v.dersler ? `<h2>Ajanın dersleri</h2><div class="card md">${md(v.dersler)}</div>` : ""}
    ${v.rapor ? `<h2>Son haftalık rapor · ${esc(v.rapor.ad)}</h2><div class="card md">${md(v.rapor.metin)}</div>` : ""}
    <p class="muted small" style="margin-top:24px">Sanal para, gerçek fiyatlar. Yatırım tavsiyesi değildir.</p>`;

  $("#cikis").onclick = async () => { await depo("sil").catch(() => {}); location.reload(); };
  grafik(g);
  addEventListener("resize", () => grafik(g));
}

function grafik(g) {
  const kutu = $("#grafik");
  if (!g.length) { kutu.innerHTML = '<div class="bos">İlk kapanıştan sonra grafik çıkar.</div>'; return; }
  const W = Math.max(300, kutu.clientWidth), H = 220, m = { l: 52, r: 12, t: 10, b: 24 };
  const seriler = [["ajan", "--s1", "Ajan"], ["endeks", "--s2", "BIST100"], ["rastgele", "--s3", "Rastgele"]];
  const deger = g.flatMap(r => seriler.map(([k]) => r[k]));
  let lo = Math.min(...deger), hi = Math.max(...deger);
  const pay = Math.max((hi - lo) * 0.15, hi * 0.005); lo -= pay; hi += pay;
  const x = i => m.l + (g.length === 1 ? (W - m.l - m.r) / 2 : i * (W - m.l - m.r) / (g.length - 1));
  const y = d => m.t + (hi - d) * (H - m.t - m.b) / (hi - lo);
  const adim = (hi - lo) / 4;
  let svg = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Ajan, BIST100 ve rastgele portföy değerleri">`;
  for (let i = 0; i <= 4; i++) {
    const d = lo + adim * i;
    svg += `<line x1="${m.l}" x2="${W - m.r}" y1="${y(d)}" y2="${y(d)}" stroke="var(--grid)" stroke-width="1"/>
      <text x="${m.l - 8}" y="${y(d) + 4}" text-anchor="end" font-size="11" fill="var(--faint)">${tl(d, 0)}</text>`;
  }
  const etiketler = g.length <= 6 ? g.map((_, i) => i) : [0, Math.floor((g.length - 1) / 2), g.length - 1];
  for (const i of etiketler)
    svg += `<text x="${x(i)}" y="${H - 6}" text-anchor="${g.length === 1 ? "middle" : i === 0 ? "start" : i === g.length - 1 ? "end" : "middle"}" font-size="11" fill="var(--faint)">${g[i].t.slice(5).split("-").reverse().join(".")}</text>`;
  // önce arkadakiler, ajan en üstte
  for (const [k, c] of seriler.slice().reverse()) {
    if (g.length > 1) svg += `<polyline fill="none" stroke="var(${c})" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"
      points="${g.map((r, i) => x(i) + "," + y(r[k])).join(" ")}"/>`;
    const sonI = g.length - 1;
    svg += `<circle cx="${x(sonI)}" cy="${y(g[sonI][k])}" r="4" fill="var(${c})" stroke="var(--surface)" stroke-width="2"/>`;
  }
  svg += `<line id="kursor" y1="${m.t}" y2="${H - m.b}" stroke="var(--muted)" stroke-width="1" stroke-dasharray="3 3" visibility="hidden"/>
    <rect x="${m.l}" y="0" width="${W - m.l - m.r}" height="${H}" fill="transparent" id="alan"/></svg><div class="tip" id="ipucu"></div>`;
  kutu.innerHTML = svg;
  const alan = $("#alan", kutu), kursor = $("#kursor", kutu), ipucu = $("#ipucu", kutu);
  const goster = e => {
    const r = kutu.getBoundingClientRect(), px = (e.touches ? e.touches[0].clientX : e.clientX) - r.left;
    const olcek = W / r.width;
    const i = g.length === 1 ? 0 : Math.max(0, Math.min(g.length - 1, Math.round((px * olcek - m.l) / ((W - m.l - m.r) / (g.length - 1)))));
    const satir = g[i];
    kursor.setAttribute("x1", x(i)); kursor.setAttribute("x2", x(i)); kursor.setAttribute("visibility", "visible");
    ipucu.innerHTML = `<div class="h"><b>${satir.t}</b></div>` +
      seriler.map(([k, c, ad]) => `<div style="--c:var(${c})">${ad}: ${tl(satir[k])} TL</div>`).join("") +
      `<div class="h muted">Şans ölçer: %${tl(satir.gecti, 0)}</div>`;
    ipucu.style.display = "block";
    const sol = x(i) / olcek;
    ipucu.style.left = Math.min(Math.max(0, sol - ipucu.offsetWidth / 2), r.width - ipucu.offsetWidth) + "px";
    ipucu.style.top = "4px";
  };
  const gizle = () => { ipucu.style.display = "none"; kursor.setAttribute("visibility", "hidden"); };
  alan.addEventListener("pointermove", goster); alan.addEventListener("pointerdown", goster);
  alan.addEventListener("pointerleave", gizle);
}
