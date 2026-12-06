// Portal Daftar HP Julfikar.Com Wifi (APP-NET) — backend Cloudflare Pages Functions + D1
// Versi 4 cabang: APP-BHP (bhp), APP-KHL2 (khl2), APP-BSI (bsi), RAYON A BSI (rayona).
// Binding: DB (D1). Secrets: ADMIN_PASSWORD, SYNC_KEY.
//
// Cabang dipilih lewat header "x-cabang" (panel web) atau "?cabang=" (router MikroTik).
// Kalau tidak disebut, dianggap "bhp" — jadi router BHP yang lama tetap jalan tanpa diubah.
// Data lama (sebelum versi cabang) otomatis menjadi data APP-BHP.

const TOKEN_TTL_MS = 12 * 60 * 60 * 1000;
// Router lapor tiap ±10 detik. Supaya tidak boros "rows written" D1, pemakaian ditampung dulu
// di snapshot (1 baris) dan baru ditulis ke tabel pemakaian tiap FLUSH_MS atau saat ganti hari.
const FLUSH_MS = 10 * 60 * 1000;
const MAX_PENDING = 300;
const STATUSES = ["aktif", "menunggu", "nonaktif"];
const KATEGORI = ["pelanggan", "pribadi", "keluarga"]; // jenis HP
const normKat = (v) => (KATEGORI.includes(String(v || "").toLowerCase()) ? String(v).toLowerCase() : "pelanggan");
const TZ_OFFSET = "+8 hours"; // WITA
const enc = new TextEncoder();

const CABANG = { bhp: "APP-BHP", khl2: "APP-KHL2", bsi: "APP-BSI", rayona: "RAYON A BSI" };
// Interface pelanggan di router tiap cabang (dipakai script router untuk ARP). Cabang yang tidak disebut memakai AP-KUOTA.
const IFACE_CAB = { rayona: "GET-MAC" };
const CABANG_IDS = Object.keys(CABANG);
const CABANG_DEFAULT = "bhp";

// ---------- Voucher (berlaku di semua cabang) ----------
// HP yang didaftarkan lewat voucher disimpan di tabel perangkat dengan cabang = "semua" dan grup = "v:KODE",
// sehingga ikut dikirim ke router BHP, KHL2, dan BSI sekaligus.
const SEMUA = "semua";
const VC_ABC = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"; // tanpa 0/O, 1/I/L supaya tidak tertukar
const VC_LEN = 8;
const GB = 1024 ** 3;
const normKode = (v) => String(v || "").toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 16);
const newKode = () => [...crypto.getRandomValues(new Uint8Array(VC_LEN))].map((x) => VC_ABC[x % VC_ABC.length]).join("");
// Status voucher sebenarnya: baru / aktif / habis / nonaktif
function vStatus(v) {
  if (!v) return null;
  if (v.status === "nonaktif" || v.status === "habis" || v.status === "baru") return v.status;
  if (v.sampai && Date.parse(v.sampai) <= Date.now()) return "habis";
  if (v.kuota > 0 && v.terpakai >= v.kuota) return "habis";
  return "aktif";
}

const DEFAULT_PAKET = [
  ["2GB 1 Hari", 5000, 1], ["5GB 7 Hari", 25000, 7], ["10GB 14 Hari", 50000, 14],
  ["15GB 20 Hari", 75000, 20], ["20GB 1 Bulan", 100000, 30], ["50GB 1 Bulan", 175000, 30],
  ["100GB 1 Bulan", 300000, 30],
];

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" } });
const text = (body, status = 200) =>
  new Response(body, { status, headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" } });

// ---------- Bantuan ----------
export function normMac(s) {
  const hex = String(s || "").toUpperCase().replace(/[^0-9A-F]/g, "");
  if (hex.length !== 12 || hex === "000000000000" || hex === "FFFFFFFFFFFF") return null;
  return hex.match(/../g).join(":");
}
const isRandomMac = (mac) => (parseInt(mac[1], 16) & 2) === 2;
function clean(s, max = 60) {
  return String(s ?? "").replace(/[\u0000-\u001f\u007f;"\\$]/g, " ").replace(/\s+/g, " ").trim().slice(0, max);
}
const asciiName = (s) => clean(s, 40).replace(/[^A-Za-z0-9 ._\-]/g, "").replace(/\s+/g, " ").trim() || "tanpa-nama";
const int = (v, def = 0) => { const n = Math.round(Number(v)); return Number.isFinite(n) ? n : def; };
// Masa aktif dalam hari, boleh pecahan (mis. 3 jam = 0.125 hari)
const hariNum = (v) => { const n = Number(v); return Number.isFinite(n) && n > 0 ? Math.round(n * 10000) / 10000 : 0; };
function safeEqual(a, b) {
  a = String(a); b = String(b);
  let r = a.length ^ b.length;
  for (let i = 0; i < Math.max(a.length, b.length); i++) r |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  return r === 0;
}
const toHex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
async function hmac(key, msg) {
  const k = await crypto.subtle.importKey("raw", enc.encode(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return toHex(await crypto.subtle.sign("HMAC", k, enc.encode(msg)));
}
const newId = () => toHex(crypto.getRandomValues(new Uint8Array(6)));
const now = () => new Date().toISOString();
const validIso = (s) => typeof s === "string" && !isNaN(Date.parse(s));

// Kode cabang dari teks bebas. null = tidak dikenal.
const normCab = (v) => { const c = String(v ?? "").trim().toLowerCase(); return CABANG_IDS.includes(c) ? c : null; };
// Daftar cabang tersimpan sebagai teks "bhp,khl2". Kosong = akun lama = hanya BHP.
const parseCabList = (s) => { const l = String(s || "").split(",").map(normCab).filter(Boolean); return l.length ? [...new Set(l)] : [CABANG_DEFAULT]; };
const cleanCabList = (arr) => (Array.isArray(arr) ? [...new Set(arr.map(normCab).filter(Boolean))] : []);

// ---------- Akun login ----------
// Akun utama "admin" memakai ADMIN_PASSWORD (tidak bisa dihapus) dan boleh masuk ke semua cabang.
// Akun lain disimpan di tabel pengguna, masing-masing dengan daftar cabang yang boleh dibuka.
const ROLES = ["admin", "operator", "lihat"];
const RANK = { lihat: 1, operator: 2, admin: 3 };
const b64u = (str) => btoa(unescape(encodeURIComponent(str))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64u = (s) => decodeURIComponent(escape(atob(s.replace(/-/g, "+").replace(/_/g, "/"))));
const cleanUser = (u) => String(u || "").trim().toLowerCase().replace(/[^a-z0-9._-]/g, "").slice(0, 30);
async function hashPassword(password, saltHex) {
  const salt = saltHex || toHex(crypto.getRandomValues(new Uint8Array(16)));
  const key = await crypto.subtle.importKey("raw", enc.encode(String(password)), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: enc.encode(salt), iterations: 10000 }, key, 256);
  return salt + ":" + toHex(bits);
}
async function makeToken(secret, username) {
  const exp = String(Date.now() + TOKEN_TTL_MS);
  const u = b64u(username);
  return u + "." + exp + "." + (await hmac(secret, "u:" + username + ":" + exp));
}
async function readToken(request, secret) {
  if (!secret) return null;
  const t = (request.headers.get("authorization") || "").replace(/^Bearer\s+/i, "");
  const [u, exp, sig] = t.split(".");
  if (!u || !exp || !sig || Number(exp) < Date.now()) return null;
  let username; try { username = unb64u(u); } catch { return null; }
  return safeEqual(sig, await hmac(secret, "u:" + username + ":" + exp)) ? username : null;
}
async function readBody(req) { try { return await req.json(); } catch { return {}; } }

// HP dianggap "habis" kalau punya masa aktif, putus otomatis menyala, dan tanggalnya sudah lewat
const expired = (d) => !!d.aktif_sampai && !!d.putus_otomatis && Date.parse(d.aktif_sampai) <= Date.now();
const row = (r) => r && { ...r, acak: !!r.acak, putus_otomatis: !!r.putus_otomatis, habis: expired(r) };

// Kecepatan "upload/download" seperti MikroTik: 2M/5M, 512k/1M. "" = ikut default, "0/0" = tanpa batas.
function normRate(v) {
  const s = String(v ?? "").trim().replace(/\s+/g, "").replace(/mbps/gi, "M").replace(/kbps/gi, "k");
  if (!s) return "";
  const m = s.match(/^(\d+(?:\.\d+)?)([kKmMgG]?)\/(\d+(?:\.\d+)?)([kKmMgG]?)$/);
  if (!m) return null;
  const u = (x) => (x === "k" || x === "K" ? "k" : x.toUpperCase());
  if (Number(m[1]) === 0 && Number(m[3]) === 0) return "0/0";
  return m[1] + u(m[2]) + "/" + m[3] + u(m[4]);
}
const RATE_ERR = "Format kecepatan salah. Contoh: 2M/5M (upload/download), 512k/1M, atau 0/0 untuk tanpa batas.";

let schemaReady = false;
async function ensureSchema(db) {
  if (schemaReady) return;
  await db.prepare(`CREATE TABLE IF NOT EXISTS perangkat (
      id TEXT PRIMARY KEY, mac TEXT UNIQUE NOT NULL, nama TEXT, hp TEXT, ket TEXT,
      status TEXT NOT NULL, acak INTEGER DEFAULT 0, dibuat TEXT, diubah TEXT)`).run();
  for (const sql of [
    "ALTER TABLE perangkat ADD COLUMN aktif_sampai TEXT",
    "ALTER TABLE perangkat ADD COLUMN putus_otomatis INTEGER DEFAULT 1",
    "ALTER TABLE perangkat ADD COLUMN kecepatan TEXT",
  ]) { try { await db.prepare(sql).run(); } catch {} }
  await db.prepare(`CREATE TABLE IF NOT EXISTS paket (
      id TEXT PRIMARY KEY, nama TEXT NOT NULL, harga INTEGER NOT NULL DEFAULT 0,
      hari INTEGER NOT NULL DEFAULT 0, urutan INTEGER DEFAULT 0)`).run();
  await db.prepare(`CREATE TABLE IF NOT EXISTS pembayaran (
      id TEXT PRIMARY KEY, perangkat_id TEXT, mac TEXT, nama TEXT, paket TEXT,
      harga INTEGER NOT NULL DEFAULT 0, hari INTEGER DEFAULT 0, tanggal TEXT NOT NULL,
      dari TEXT, sampai TEXT, catatan TEXT)`).run();
  try { await db.prepare("ALTER TABLE paket ADD COLUMN kecepatan TEXT").run(); } catch {}
  try { await db.prepare("ALTER TABLE pembayaran ADD COLUMN kecepatan TEXT").run(); } catch {}
  try { await db.prepare("ALTER TABLE pembayaran ADD COLUMN status TEXT").run(); } catch {}
  try { await db.prepare("ALTER TABLE pembayaran ADD COLUMN tanggal_lunas TEXT").run(); } catch {}
  await db.prepare("UPDATE pembayaran SET status = 'lunas', tanggal_lunas = tanggal WHERE status IS NULL OR status = ''").run();
  await db.prepare("CREATE TABLE IF NOT EXISTS pengaturan (kunci TEXT PRIMARY KEY, nilai TEXT)").run();
  await db.prepare(`CREATE TABLE IF NOT EXISTS pengguna (username TEXT PRIMARY KEY, nama TEXT, password TEXT NOT NULL,
      role TEXT NOT NULL, aktif INTEGER DEFAULT 1, dibuat TEXT, login_terakhir TEXT)`).run();
  try { await db.prepare("ALTER TABLE pembayaran ADD COLUMN oleh TEXT").run(); } catch {}
  try { await db.prepare("ALTER TABLE perangkat ADD COLUMN oleh TEXT").run(); } catch {}
  // --- Versi cabang: semua data lama otomatis menjadi data APP-BHP ---
  for (const t of ["perangkat", "pembayaran", "paket"]) {
    try { await db.prepare(`ALTER TABLE ${t} ADD COLUMN cabang TEXT DEFAULT '${CABANG_DEFAULT}'`).run(); } catch {}
    await db.prepare(`UPDATE ${t} SET cabang = '${CABANG_DEFAULT}' WHERE cabang IS NULL OR cabang = ''`).run();
    try { await db.prepare(`CREATE INDEX IF NOT EXISTS idx_${t}_cabang ON ${t}(cabang)`).run(); } catch {}
  }
  try { await db.prepare("ALTER TABLE pengguna ADD COLUMN cabang TEXT").run(); } catch {}
  try { await db.prepare("ALTER TABLE perangkat ADD COLUMN kategori TEXT DEFAULT 'pelanggan'").run(); } catch {}
  await db.prepare("UPDATE perangkat SET kategori = 'pelanggan' WHERE kategori IS NULL OR kategori = ''").run();
  // Grup: beberapa HP milik satu pelanggan (Paket 2/3/4 HP) berbagi status, masa aktif, dan kecepatan
  try { await db.prepare("ALTER TABLE perangkat ADD COLUMN grup TEXT").run(); } catch {}
  try { await db.prepare("ALTER TABLE pembayaran ADD COLUMN grup TEXT").run(); } catch {}
  // Pemakaian kuota per HP per hari (WITA), dijumlah dari laporan router (ditulis tiap ±10 menit)
  await db.prepare(`CREATE TABLE IF NOT EXISTS pemakaian (cabang TEXT NOT NULL, tanggal TEXT NOT NULL, mac TEXT NOT NULL,
      up INTEGER NOT NULL DEFAULT 0, down INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (cabang, tanggal, mac))`).run();
  // Voucher: kuota & terpakai dalam byte (0 = tanpa batas kuota), hari boleh pecahan
  await db.prepare(`CREATE TABLE IF NOT EXISTS voucher (kode TEXT PRIMARY KEY, paket TEXT, harga INTEGER DEFAULT 0,
      hari REAL DEFAULT 0, kuota INTEGER DEFAULT 0, maks_hp INTEGER DEFAULT 1, kecepatan TEXT, status TEXT NOT NULL DEFAULT 'baru',
      dibuat TEXT, oleh TEXT, cabang_buat TEXT, dipakai TEXT, sampai TEXT, terpakai INTEGER DEFAULT 0, nama TEXT, hp TEXT, catatan TEXT)`).run();
  try { await db.prepare("CREATE INDEX IF NOT EXISTS idx_perangkat_grup ON perangkat(grup)").run(); } catch {}
  const { n } = await db.prepare("SELECT COUNT(*) AS n FROM paket").first();
  if (!n) {
    await db.batch(DEFAULT_PAKET.map(([nama, harga, hari], i) =>
      db.prepare("INSERT INTO paket (id,nama,harga,hari,urutan,cabang) VALUES (?,?,?,?,?,?)").bind(newId(), nama, harga, hari, i, CABANG_DEFAULT)));
  }
  schemaReady = true;
}

const PERANGKAT_COLS = ["id", "mac", "nama", "hp", "ket", "status", "acak", "dibuat", "diubah", "aktif_sampai", "putus_otomatis", "kecepatan", "oleh", "cabang", "kategori", "grup"];
const PAKET_COLS = ["id", "nama", "harga", "hari", "urutan", "kecepatan", "cabang"];
const BAYAR_COLS = ["id", "perangkat_id", "mac", "nama", "paket", "harga", "hari", "tanggal", "dari", "sampai", "catatan", "kecepatan", "status", "tanggal_lunas", "oleh", "cabang", "grup"];
const insertSql = (table, cols, orIgnore = false) => `INSERT${orIgnore ? " OR IGNORE" : ""} INTO ${table} (${cols.join(",")}) VALUES (${cols.map(() => "?").join(",")})`;

// Pengaturan per cabang. Cabang BHP memakai kunci lama (tanpa akhiran) supaya data lama tetap terbaca.
const kunci = (k, cab) => (cab === CABANG_DEFAULT ? k : k + ":" + cab);
const PENGATURAN_CABANG = ["online", "kecepatan_default", "kecepatan_list"];

// Script router contoh. Ganti "bhp" dengan kode cabang router itu (bhp / khl2 / bsi / rayona) dan AP-KUOTA dengan interface pelanggan.
// Jalankan lewat scheduler interval=10s. Ada kunci "webmacJalan" supaya tidak jalan dobel kalau satu putaran lambat.
const routerScript = (cab) => ":global webmacJalan;\n:global webmacTunggu;\n:if ([:typeof $webmacTunggu] != \"num\") do={ :set webmacTunggu 0; };\n:if ($webmacJalan = true && $webmacTunggu < 6) do={ :set webmacTunggu ($webmacTunggu + 1); :error \"[WEBMAC] putaran sebelumnya masih jalan\"; };\n:set webmacJalan true;\n:set webmacTunggu 0;\n:local base \"https://portal-mac.pages.dev/api\";\n:local key \"bambangdk1993\";\n:local cabang \"" + cab + "\";\n:local tag \"WEBMAC\";\n:local res;\n:do { :set res [/tool fetch url=($base . \"/mikrotik?key=\" . $key . \"&cabang=\" . $cabang) check-certificate=no output=user as-value]; } on-error={ :log warning \"[WEBMAC] gagal mengambil daftar\"; :set webmacJalan false; :error \"fetch gagal\"; };\n:if (($res->\"status\") != \"finished\") do={ :log warning \"[WEBMAC] fetch gagal\"; :set webmacJalan false; :error \"fetch gagal\"; };\n:local data ($res->\"data\");\n:if ([:typeof [:find $data \"END\"]] = \"nil\" || [:typeof [:find $data \"ERROR\"]] != \"nil\") do={ :log warning \"[WEBMAC] data tidak valid\"; :set webmacJalan false; :error \"data tidak valid\"; };\n:local wanted \",\";\n:local rates [:toarray \"\"];\n:local pos 0;\n:local total [:len $data];\n:while ($pos < $total) do={ :local nl [:find $data \"\\n\" ($pos - 1)]; :if ([:typeof $nl] = \"nil\") do={ :set nl $total; }; :local line [:pick $data $pos $nl]; :set pos ($nl + 1); :if ([:len $line] > 0 && [:pick $line ([:len $line] - 1)] = \"\\r\") do={ :set line [:pick $line 0 ([:len $line] - 1)]; }; :if ([:len $line] > 17 && [:pick $line 17 18] = \";\") do={ :local mac [:pick $line 0 17]; :local rest [:pick $line 18 [:len $line]]; :local rate \"\"; :local sc [:find $rest \";\"]; :if ([:typeof $sc] != \"nil\") do={ :set rate [:pick $rest ($sc + 1) [:len $rest]]; }; :set wanted ($wanted . $mac . \",\"); :set ($rates->$mac) $rate; }; };\n:local okArp \",\";\n:local qwanted \",\";\n:local report \"\";\n:local blocked 0;\n:foreach l in=[/ip dhcp-server lease find where status=bound dynamic=yes] do={ :local m [/ip dhcp-server lease get $l mac-address]; :local ip [:tostr [/ip dhcp-server lease get $l address]]; :local hn [/ip dhcp-server lease get $l host-name]; :if ([:typeof [:find $wanted (\",\" . $m . \",\")]] = \"nil\") do={ :do { /ip dhcp-server lease remove $l; } on-error={}; :set blocked ($blocked + 1); } else={ :set okArp ($okArp . $ip . \",\"); :local a [/ip arp find where address=$ip]; :if ([:len $a] = 0) do={ /ip arp add address=$ip mac-address=$m interface=" + (IFACE_CAB[cab] || "AP-KUOTA") + " comment=$tag; } else={ :local am [/ip arp get [:pick $a 0] mac-address]; :local ac [:tostr [/ip arp get [:pick $a 0] comment]]; :if ($ac = $tag && $am != $m) do={ /ip arp set [:pick $a 0] mac-address=$m; }; }; :local by \"\"; :local r ($rates->$m); :if ([:typeof $r] = \"str\" && [:len $r] > 0) do={ :local qn ($tag . \"-\" . $m); :set qwanted ($qwanted . $qn . \",\"); :local t ($ip . \"/32\"); :local q [/queue simple find where name=$qn]; :if ([:len $q] = 0) do={ :local first [/queue simple find]; :if ([:len $first] > 0) do={ /queue simple add name=$qn target=$t max-limit=$r comment=$tag place-before=[:pick $first 0]; } else={ /queue simple add name=$qn target=$t max-limit=$r comment=$tag; }; } else={ :if ([/queue simple get $q max-limit] != $r) do={ /queue simple set $q max-limit=$r; }; :if ([:tostr [/queue simple get $q target]] != $t) do={ /queue simple set $q target=$t; }; :set by [:tostr [/queue simple get $q bytes]]; }; }; :set report ($report . $m . \";\" . $ip . \";\" . $hn . \";\" . $by . \"\\n\"); }; };\n:foreach a in=[/ip arp find where comment=$tag] do={ :local ip [:tostr [/ip arp get $a address]]; :if ([:typeof [:find $okArp (\",\" . $ip . \",\")]] = \"nil\") do={ /ip arp remove $a; }; };\n:foreach q in=[/queue simple find where name~(\"^\" . $tag . \"-\")] do={ :local n [/queue simple get $q name]; :if ([:typeof [:find $qwanted (\",\" . $n . \",\")]] = \"nil\") do={ /queue simple remove $q; }; };\n:if ([:len $report] = 0) do={ :set report \"-\"; };\n:do { /tool fetch url=($base . \"/online?key=\" . $key . \"&cabang=\" . $cabang) check-certificate=no http-method=post http-header-field=\"Content-Type: text/plain\" http-data=$report output=none; } on-error={ :log warning \"[WEBMAC] gagal kirim user aktif\"; };\n:if ($blocked > 0) do={ :log info (\"[WEBMAC] HP tidak terdaftar ditolak: \" . $blocked); };\n:set webmacJalan false;\n";

// ---------- Handler utama ----------
export async function onRequest({ request, env }) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/^\/api/, "").replace(/\/+$/, "") || "/";
  const method = request.method.toUpperCase();
  const db = env.DB;
  const pw = env.ADMIN_PASSWORD || "";
  if (!db) return json({ ok: false, pesan: "Database belum disambungkan (binding DB)." }, 500);

  // Cabang permintaan ini: header x-cabang (panel) atau ?cabang= (router). Kosong = BHP.
  const cabRaw = request.headers.get("x-cabang") || url.searchParams.get("cabang") || "";
  const cab = cabRaw ? normCab(cabRaw) : CABANG_DEFAULT;
  if (!cab) return path === "/mikrotik" || path === "/online" || path === "/script"
    ? text("ERROR cabang tidak dikenal\n", 400)
    : json({ ok: false, pesan: "Cabang tidak dikenal." }, 400);
  const namaCab = CABANG[cab];

  try {
    await ensureSchema(db);
    const byMac = (mac) => db.prepare("SELECT * FROM perangkat WHERE mac = ?").bind(mac).first();
    const byId = (id) => db.prepare("SELECT * FROM perangkat WHERE id = ? AND cabang = ?").bind(id, cab).first();
    const perangkatStmt = (d) => db.prepare(insertSql("perangkat", PERANGKAT_COLS))
      .bind(...PERANGKAT_COLS.map((c) => c === "acak" || c === "putus_otomatis" ? (d[c] ? 1 : 0) : (d[c] ?? null)));
    const insertPerangkat = (d) => perangkatStmt(d).run();
    const getSet = async (k) => ((await db.prepare("SELECT nilai FROM pengaturan WHERE kunci = ?").bind(kunci(k, cab)).first()) || {}).nilai;
    const putSet = (k, v) => db.prepare("INSERT INTO pengaturan (kunci, nilai) VALUES (?, ?) ON CONFLICT(kunci) DO UPDATE SET nilai = excluded.nilai").bind(kunci(k, cab), v).run();

    const getDefaultRate = async () => (await getSet("kecepatan_default")) || "";
    const rateOf = (d, def) => { const r = d.kecepatan || def || ""; return r === "0/0" ? "" : r; };
    const macDipakai = (d) => "MAC ini sudah terdaftar" + (d.cabang === SEMUA ? " lewat voucher " + String(d.grup || "").slice(2)
      : d.cabang && d.cabang !== cab ? " di cabang " + (CABANG[d.cabang] || d.cabang) : "") + " atas nama " + (d.nama || "-") + ".";

    // ===== Untuk MikroTik: HP aktif cabang ini + HP voucher, yang belum habis masa aktifnya =====
    if (path === "/mikrotik" && method === "GET") {
      const key = env.SYNC_KEY || "";
      if (!key || !safeEqual(url.searchParams.get("key") || "", key)) return text("ERROR kunci salah\n", 403);
      const { results } = await db.prepare("SELECT * FROM perangkat WHERE status = 'aktif' AND cabang IN (?, ?) ORDER BY mac").bind(cab, SEMUA).all();
      const def = await getDefaultRate();
      const seen = new Set();
      // HP voucher selalu diberi queue (kalau tidak ada batas: 1G/1G) supaya pemakaian kuotanya terhitung
      const lines = results.filter((d) => !expired(d) && !seen.has(d.mac) && seen.add(d.mac))
        .map((d) => d.mac + ";" + asciiName(d.nama) + ";" + (d.cabang === SEMUA ? rateOf(d, def) || "1G/1G" : rateOf(d, def)));
      return text(lines.join("\n") + "\nEND\n");
    }

    // ===== Dari MikroTik: laporan HP yang sedang tersambung di cabang ini =====
    // Isi (text): satu baris per HP "MAC;IP;nama-host;bytes-upload/bytes-download"
    if (path === "/online" && method === "POST") {
      const key = env.SYNC_KEY || "";
      if (!key || !safeEqual(url.searchParams.get("key") || "", key)) return text("ERROR kunci salah\n", 403);
      const raw = (await request.text()).slice(0, 200000);
      const list = [];
      for (const line of raw.split(/\r?\n/)) {
        const parts = line.split(";");
        const mac = normMac(parts[0]);
        if (!mac) continue;
        const ip = /^\d{1,3}(\.\d{1,3}){3}$/.test(parts[1] || "") ? parts[1] : "";
        const host = clean(parts.slice(2, parts.length > 3 ? -1 : undefined).join(";"), 40);
        const bm = String(parts.length > 3 ? parts[parts.length - 1] : "").match(/^(\d+)\/(\d+)$/);
        list.push({ mac, ip, host, up: bm ? Number(bm[1]) : null, down: bm ? Number(bm[2]) : null });
        if (list.length >= 2000) break;
      }
      // Hitung tambahan pemakaian sejak laporan sebelumnya, lalu jumlahkan ke tabel pemakaian (per hari)
      let prev = null;
      try { const v = await getSet("online"); if (v) prev = JSON.parse(v); } catch {}
      const prevBy = Object.fromEntries(((prev && prev.list) || []).map((o) => [o.mac, o]));
      const tgl = new Date(Date.now() + 8 * 3600e3).toISOString().slice(0, 10); // tanggal WITA
      const MAXD = 2e12; // pengaman angka aneh
      // tunda = pemakaian yang belum ditulis ke tabel: { tgl, sejak, by: { mac: [up, down] } }
      let tunda = prev && prev.tunda && prev.tunda.by ? prev.tunda : { tgl, sejak: now(), by: {} };
      const stmts = [];
      const flushed = []; // pemakaian yang ditulis di putaran ini (untuk menambah kuota terpakai voucher)
      const flush = (t) => {
        flushed.push(t.by || {});
        for (const [mac, [u, d]] of Object.entries(t.by || {})) if (u > 0 || d > 0) stmts.push(db.prepare(
          "INSERT INTO pemakaian (cabang, tanggal, mac, up, down) VALUES (?,?,?,?,?) ON CONFLICT(cabang, tanggal, mac) DO UPDATE SET up = up + excluded.up, down = down + excluded.down")
          .bind(cab, t.tgl, mac, u, d));
      };
      if (tunda.tgl !== tgl) { flush(tunda); tunda = { tgl, sejak: now(), by: {} }; } // ganti hari
      for (const o of list) {
        if (o.up == null || o.down == null) continue;
        const p = prevBy[o.mac];
        let du, dd;
        if (p && p.up != null && p.down != null) {
          // counter queue reset (HP konek ulang / router reboot) -> pakai angka baru
          du = o.up >= p.up ? o.up - p.up : o.up;
          dd = o.down >= p.down ? o.down - p.down : o.down;
        } else if (prev) { du = o.up; dd = o.down; } // HP baru tersambung: queue baru dibuat
        else continue; // laporan pertama: jadikan patokan saja
        if ((du > 0 || dd > 0) && du < MAXD && dd < MAXD) {
          const a = tunda.by[o.mac] || [0, 0];
          tunda.by[o.mac] = [a[0] + du, a[1] + dd];
        }
      }
      if (Date.now() - Date.parse(tunda.sejak) >= FLUSH_MS) { flush(tunda); tunda = { tgl, sejak: now(), by: {} }; }
      // Voucher: tambah kuota terpakai, tandai habis kalau kuota sudah lewat, dan bersihkan HP voucher lama.
      // Hanya jalan saat flush (±10 menit sekali) supaya hemat baca/tulis D1.
      if (flushed.length) {
        const { results: vd } = await db.prepare("SELECT mac, grup FROM perangkat WHERE cabang = ?").bind(SEMUA).all();
        const gm = Object.fromEntries(vd.map((x) => [x.mac, x.grup]));
        const add = {};
        for (const by of flushed) for (const [mac, [u, d]] of Object.entries(by)) {
          const g = gm[mac];
          if (g && g.startsWith("v:") && (u > 0 || d > 0)) add[g.slice(2)] = (add[g.slice(2)] || 0) + u + d;
        }
        for (const [k, n] of Object.entries(add)) stmts.push(db.prepare("UPDATE voucher SET terpakai = terpakai + ? WHERE kode = ?").bind(n, k));
        if (Object.keys(add).length) {
          const habisQ = "SELECT 'v:' || kode FROM voucher WHERE status = 'aktif' AND kuota > 0 AND terpakai >= kuota";
          stmts.push(db.prepare(`UPDATE perangkat SET status = 'nonaktif', diubah = ? WHERE cabang = ? AND status = 'aktif' AND grup IN (${habisQ})`).bind(now(), SEMUA));
          stmts.push(db.prepare("UPDATE voucher SET status = 'habis' WHERE status = 'aktif' AND kuota > 0 AND terpakai >= kuota"));
        }
        // HP voucher yang sudah habis lebih dari 3 hari dihapus, supaya MAC-nya bebas dan daftar router tetap ringan
        const lalu = new Date(Date.now() - 3 * 86400000).toISOString();
        stmts.push(db.prepare(`DELETE FROM perangkat WHERE cabang = ? AND ((aktif_sampai IS NOT NULL AND aktif_sampai < ?)
          OR (status != 'aktif' AND diubah < ? AND grup IN (SELECT 'v:' || kode FROM voucher WHERE status = 'habis')))`).bind(SEMUA, lalu, lalu));
      }
      stmts.push(db.prepare("INSERT INTO pengaturan (kunci, nilai) VALUES (?, ?) ON CONFLICT(kunci) DO UPDATE SET nilai = excluded.nilai")
        .bind(kunci("online", cab), JSON.stringify({ waktu: now(), list, tunda })));
      await db.batch(stmts);
      return text("OK " + namaCab + " " + list.length + "\n");
    }

    // ===== Script router (diunduh MikroTik), sudah berisi kode cabang =====
    if (path === "/script" && method === "GET") {
      const key = env.SYNC_KEY || "";
      if (!key || !safeEqual(url.searchParams.get("key") || "", key)) return text("ERROR kunci salah\n", 403);
      return text(routerScript(cab));
    }

    // ===== Publik =====
    if (path === "/daftar" && method === "POST") {
      return json({ ok: false, pesan: "Pendaftaran hanya dilakukan oleh admin. Silakan hubungi admin." }, 403);
    }
    if (path === "/daftar-lama" && method === "POST") {
      const b = await readBody(request);
      const mac = normMac(b.mac);
      const nama = clean(b.nama, 50);
      if (!mac) return json({ ok: false, pesan: "Format MAC Address tidak valid. Contoh: A4:5E:60:12:34:56" }, 400);
      if (nama.length < 2) return json({ ok: false, pesan: "Nama wajib diisi." }, 400);
      const ada = await byMac(mac);
      if (ada) return json({ ok: true, pesan: "MAC ini sudah terdaftar dengan status: " + ada.status.toUpperCase() + ".", status: ada.status });
      const { n } = await db.prepare("SELECT COUNT(*) AS n FROM perangkat WHERE status = 'menunggu'").first();
      if (n >= MAX_PENDING) return json({ ok: false, pesan: "Antrian pendaftaran penuh. Silakan hubungi admin." }, 429);
      await insertPerangkat({ id: newId(), mac, nama, hp: clean(b.hp, 20), ket: clean(b.ket, 80), status: "menunggu",
        acak: isRandomMac(mac), dibuat: now(), diubah: now(), aktif_sampai: null, putus_otomatis: true, cabang: cab, kategori: "pelanggan" });
      return json({ ok: true, pesan: "Pendaftaran terkirim. Tunggu persetujuan admin.", status: "menunggu" });
    }

    if (path === "/cek" && method === "GET") {
      const mac = normMac(url.searchParams.get("mac"));
      if (!mac) return json({ ok: false, pesan: "Format MAC Address tidak valid." }, 400);
      const d = await byMac(mac);
      if (!d) return json({ ok: true, mac, status: "tidak-terdaftar" });
      return json({ ok: true, mac, status: expired(d) ? "habis" : d.status, aktif_sampai: d.aktif_sampai || null, cabang: CABANG[d.cabang] || d.cabang });
    }

    // ===== Pelanggan voucher (tanpa akun): masuk pakai kode voucher, daftarkan / hapus HP sendiri =====
    const getVoucher = (kode) => db.prepare("SELECT * FROM voucher WHERE kode = ?").bind(kode).first();
    const vDevs = async (kode) => (await db.prepare("SELECT id, mac, nama, status, dibuat, acak FROM perangkat WHERE grup = ? AND cabang = ? ORDER BY dibuat")
      .bind("v:" + kode, SEMUA).all()).results;
    // Pemakaian yang belum ditulis ke tabel (masih di snapshot tiap router), supaya sisa kuota terlihat real-time
    const vPending = async (macs) => {
      if (!macs.length) return 0;
      const keys = CABANG_IDS.map((c) => kunci("online", c));
      const { results } = await db.prepare(`SELECT nilai FROM pengaturan WHERE kunci IN (${keys.map(() => "?").join(",")})`).bind(...keys).all();
      let n = 0;
      for (const r of results) {
        try { const by = (JSON.parse(r.nilai).tunda || {}).by || {}; for (const m of macs) if (by[m]) n += (by[m][0] || 0) + (by[m][1] || 0); } catch {}
      }
      return n;
    };
    const vPublik = async (v) => {
      const hp = await vDevs(v.kode);
      const st = vStatus(v);
      const terpakai = (v.terpakai || 0) + (st === "aktif" ? await vPending(hp.map((h) => h.mac)) : 0);
      return {
        voucher: { kode: v.kode, paket: v.paket, status: st, harga: v.harga, hari: v.hari, kuota: v.kuota || 0, terpakai, maks_hp: v.maks_hp,
          kecepatan: v.kecepatan || "", dipakai: v.dipakai || null, sampai: v.sampai || null, nama: v.nama || "" },
        hp: hp.map((h) => ({ mac: h.mac, nama: h.nama, dibuat: h.dibuat, acak: !!h.acak })),
      };
    };
    if (path.startsWith("/v/") && method === "POST") {
      const b = await readBody(request);
      const kode = normKode(b.kode);
      const v = kode.length >= 6 ? await getVoucher(kode) : null;
      if (!v) {
        await new Promise((r) => setTimeout(r, 700));
        return json({ ok: false, pesan: "Kode voucher tidak ditemukan. Periksa lagi huruf dan angkanya." }, 404);
      }
      const st = vStatus(v);
      if (path === "/v/masuk") return json({ ok: true, ...(await vPublik(v)) });

      if (path === "/v/tambah") {
        if (st === "nonaktif") return json({ ok: false, pesan: "Voucher ini sedang diblokir. Silakan hubungi admin." }, 403);
        if (st === "habis") return json({ ok: false, pesan: "Voucher ini sudah habis (masa aktif atau kuota). Silakan beli voucher baru." }, 410);
        const mac = normMac(b.mac);
        if (!mac) return json({ ok: false, pesan: "Format MAC Address tidak valid. Contoh: A4:5E:60:12:34:56" }, 400);
        const hp = await vDevs(kode);
        if (hp.some((h) => h.mac === mac)) return json({ ok: false, pesan: "HP ini sudah terdaftar di voucher ini." }, 409);
        if (hp.length >= v.maks_hp) return json({ ok: false, pesan: "Voucher ini maksimal " + v.maks_hp + " HP. Hapus salah satu HP dulu kalau mau ganti HP." }, 400);
        const stmts = [];
        const ada = await byMac(mac);
        if (ada) {
          // MAC milik voucher lain yang sudah habis boleh dipakai lagi
          let bebas = false;
          if (ada.cabang === SEMUA && String(ada.grup || "").startsWith("v:")) {
            const lama = await getVoucher(ada.grup.slice(2));
            bebas = !lama || vStatus(lama) === "habis" || expired(ada);
          }
          if (!bebas) return json({ ok: false, pesan: macDipakai(ada) + " Hubungi admin kalau ini HP Anda." }, 409);
          stmts.push(db.prepare("DELETE FROM perangkat WHERE id = ?").bind(ada.id));
        }
        const t = now();
        const nama = v.nama || clean(b.nama, 40);
        const nohp = v.hp || clean(b.hp, 20);
        let sampai = v.sampai || null;
        const dev = { id: newId(), mac, hp: nohp, ket: "Voucher " + kode, status: "aktif", acak: isRandomMac(mac), dibuat: t, diubah: t,
          putus_otomatis: true, kecepatan: v.kecepatan || "", oleh: "voucher", cabang: SEMUA, kategori: "pelanggan", grup: "v:" + kode };
        if (st === "baru") {
          sampai = v.hari > 0 ? new Date(Date.now() + Math.round(v.hari * 86400000)).toISOString() : null;
          stmts.push(db.prepare("UPDATE voucher SET status = 'aktif', dipakai = ?, sampai = ?, nama = ?, hp = ? WHERE kode = ? AND status = 'baru'")
            .bind(t, sampai, nama, nohp, kode));
          // Penjualan voucher dicatat LUNAS di cabang tempat voucher dibuat, saat pertama kali dipakai
          const bayar = { id: newId(), perangkat_id: dev.id, mac, nama: nama || "Voucher " + kode, paket: "Voucher " + (v.paket || ""), harga: v.harga || 0,
            hari: v.hari || 0, tanggal: t, dari: t, sampai, catatan: "Kode voucher " + kode, kecepatan: v.kecepatan || "", status: "lunas",
            tanggal_lunas: t, oleh: "voucher", cabang: normCab(v.cabang_buat) || cab, grup: "v:" + kode };
          stmts.push(db.prepare(insertSql("pembayaran", BAYAR_COLS)).bind(...BAYAR_COLS.map((c) => bayar[c] ?? null)));
        }
        dev.aktif_sampai = sampai;
        dev.nama = clean(b.nama_hp, 30) || ((nama || "Voucher " + kode) + (v.maks_hp > 1 ? " HP" + (hp.length + 1) : ""));
        stmts.push(perangkatStmt(dev));
        await db.batch(stmts);
        return json({ ok: true, pesan: (st === "baru" ? "Voucher berhasil diaktifkan. " : "") + "HP " + mac + " sudah terdaftar. Sambungkan WiFi dalam ±10 detik.",
          ...(await vPublik(await getVoucher(kode))) });
      }

      if (path === "/v/hapus") {
        if (st === "nonaktif") return json({ ok: false, pesan: "Voucher ini sedang diblokir. Silakan hubungi admin." }, 403);
        const mac = normMac(b.mac);
        const d = mac ? await byMac(mac) : null;
        if (!d || d.cabang !== SEMUA || d.grup !== "v:" + kode) return json({ ok: false, pesan: "HP itu tidak ada di voucher ini." }, 404);
        await db.prepare("DELETE FROM perangkat WHERE id = ?").bind(d.id).run();
        return json({ ok: true, pesan: "HP " + mac + " dihapus dari voucher.", ...(await vPublik(v)) });
      }
      return json({ ok: false, pesan: "Alamat tidak dikenal." }, 404);
    }

    // Data akun dari database (null = tidak ada / diblokir)
    const akun = async (username) => {
      if (username === "admin") return { username: "admin", nama: "Admin Utama", role: "admin", utama: true, cabang: [...CABANG_IDS] };
      const u = await db.prepare("SELECT * FROM pengguna WHERE username = ?").bind(username).first();
      if (!u || !u.aktif) return null;
      return { username: u.username, nama: u.nama, role: u.role, cabang: parseCabList(u.cabang), _hash: u.password };
    };
    const publik = (u) => { const { _hash, ...rest } = u; return rest; };
    const tanpaAkses = (u) => "Akun " + u.username + " tidak punya akses ke cabang " + namaCab + ".";

    if (path === "/login" && method === "POST") {
      if (!pw) return json({ ok: false, pesan: "ADMIN_PASSWORD belum diatur di Cloudflare." }, 500);
      const b = await readBody(request);
      const username = cleanUser(b.username) || "admin";
      const u = await akun(username);
      let okLogin = false;
      if (u && u.utama) okLogin = safeEqual(b.password || "", pw);
      else if (u) { const [salt] = String(u._hash).split(":"); okLogin = safeEqual(await hashPassword(b.password || "", salt), u._hash); }
      if (!okLogin) {
        await new Promise((r) => setTimeout(r, 800));
        return json({ ok: false, pesan: "Username atau password salah." }, 401);
      }
      if (!u.cabang.includes(cab)) return json({ ok: false, pesan: tanpaAkses(u) }, 403);
      if (!u.utama) await db.prepare("UPDATE pengguna SET login_terakhir = ? WHERE username = ?").bind(now(), username).run();
      return json({ ok: true, token: await makeToken(pw, username), user: publik(u) });
    }

    // ===== Semua di bawah ini perlu login =====
    const tokUser = await readToken(request, pw);
    const me = tokUser ? await akun(tokUser) : null;
    if (!me) {
      const known = ["/voucher", "/kecepatan", "/saya", "/pengguna", "/lunas", "/perangkat", "/paket", "/bayar", "/pembayaran", "/keuangan", "/backup", "/restore", "/pengaturan", "/online", "/pemakaian"];
      if (known.some((p) => path === p || path.startsWith(p + "/"))) return json({ ok: false, pesan: "Sesi habis, silakan login lagi." }, 401);
      return json({ ok: false, pesan: "Alamat tidak dikenal." }, 404);
    }
    // /saya boleh dari cabang mana saja (panel memakainya untuk tahu cabang mana yang boleh dibuka)
    if (path === "/saya") return json({ ok: true, user: publik(me) });
    // Penjaga utama: akun hanya boleh membaca/mengubah data cabang yang diizinkan
    if (!me.cabang.includes(cab)) return json({ ok: false, pesan: tanpaAkses(me) }, 403);

    const seg = path.split("/");
    const id = seg[2];

    // ----- Hak akses -----
    const butuh = (role) => (RANK[me.role] || 0) >= RANK[role];
    const tolak = () => json({ ok: false, pesan: "Akun Anda (" + me.role + ") tidak punya izin untuk ini." }, 403);
    const hanyaAdmin = seg[1] === "pengguna" || (path === "/kecepatan" && method !== "GET") || path === "/restore" || path === "/backup"
      || (path === "/pengaturan" && method !== "GET") || (method === "DELETE");
    if (hanyaAdmin && !butuh("admin")) return tolak();
    if (method !== "GET" && !butuh("operator")) return tolak();

    // ----- Pengguna (akun login, berlaku untuk semua cabang) -----
    if (seg[1] === "pengguna") {
      // Hanya akun utama yang boleh mengatur akun lain, supaya admin satu cabang tidak bisa memberi dirinya akses ke cabang lain
      if (!me.utama) return json({ ok: false, pesan: "Hanya akun utama yang bisa mengatur pengguna." }, 403);
      if (!id && method === "GET") {
        const { results } = await db.prepare("SELECT username, nama, role, aktif, dibuat, login_terakhir, cabang FROM pengguna ORDER BY dibuat").all();
        return json({ ok: true, data: [{ username: "admin", nama: "Admin Utama", role: "admin", aktif: 1, utama: true, cabang: [...CABANG_IDS] },
          ...results.map((u) => ({ ...u, cabang: parseCabList(u.cabang) }))] });
      }
      if (!id && method === "POST") {
        const b = await readBody(request);
        const username = cleanUser(b.username);
        if (username.length < 3) return json({ ok: false, pesan: "Username minimal 3 huruf (a-z, 0-9, titik, strip)." }, 400);
        if (username === "admin") return json({ ok: false, pesan: "Username 'admin' sudah dipakai akun utama." }, 409);
        if (String(b.password || "").length < 6) return json({ ok: false, pesan: "Password minimal 6 karakter." }, 400);
        const role = ROLES.includes(b.role) ? b.role : "operator";
        const cabList = cleanCabList(b.cabang);
        if (!cabList.length) return json({ ok: false, pesan: "Pilih minimal 1 cabang untuk akun ini." }, 400);
        if (await db.prepare("SELECT 1 FROM pengguna WHERE username = ?").bind(username).first()) return json({ ok: false, pesan: "Username sudah ada." }, 409);
        await db.prepare("INSERT INTO pengguna (username, nama, password, role, aktif, dibuat, cabang) VALUES (?, ?, ?, ?, 1, ?, ?)")
          .bind(username, clean(b.nama, 40) || username, await hashPassword(b.password), role, now(), cabList.join(",")).run();
        return json({ ok: true, pesan: "Pengguna " + username + " dibuat (" + cabList.map((c) => CABANG[c]).join(", ") + ")." });
      }
      const uname = cleanUser(decodeURIComponent(id || ""));
      if (uname === "admin") return json({ ok: false, pesan: "Akun utama 'admin' diatur lewat ADMIN_PASSWORD di Cloudflare." }, 400);
      const u = await db.prepare("SELECT * FROM pengguna WHERE username = ?").bind(uname).first();
      if (!u) return json({ ok: false, pesan: "Pengguna tidak ditemukan." }, 404);
      if (method === "PATCH") {
        const b = await readBody(request);
        if (b.role !== undefined) { if (!ROLES.includes(b.role)) return json({ ok: false, pesan: "Hak akses tidak valid." }, 400); u.role = b.role; }
        if (b.nama !== undefined) u.nama = clean(b.nama, 40) || u.nama;
        if (b.aktif !== undefined) u.aktif = b.aktif ? 1 : 0;
        if (b.cabang !== undefined) {
          const cabList = cleanCabList(b.cabang);
          if (!cabList.length) return json({ ok: false, pesan: "Pilih minimal 1 cabang untuk akun ini." }, 400);
          u.cabang = cabList.join(",");
        }
        if (b.password) {
          if (String(b.password).length < 6) return json({ ok: false, pesan: "Password minimal 6 karakter." }, 400);
          u.password = await hashPassword(b.password);
        }
        await db.prepare("UPDATE pengguna SET nama=?, role=?, aktif=?, password=?, cabang=? WHERE username=?")
          .bind(u.nama, u.role, u.aktif, u.password, u.cabang ?? null, u.username).run();
        return json({ ok: true, pesan: "Pengguna " + u.username + " diperbarui." });
      }
      if (method === "DELETE") {
        await db.prepare("DELETE FROM pengguna WHERE username = ?").bind(u.username).run();
        return json({ ok: true, pesan: "Pengguna " + u.username + " dihapus." });
      }
    }

    // ----- Voucher (admin). Voucher berlaku di semua cabang; cabang_buat = cabang yang mencatat penjualannya -----
    if (seg[1] === "voucher") {
      if (!id && method === "GET") {
        const { results: vs } = await db.prepare("SELECT * FROM voucher ORDER BY dibuat DESC LIMIT 3000").all();
        const { results: ds } = await db.prepare("SELECT id, mac, nama, grup, dibuat, acak FROM perangkat WHERE cabang = ?").bind(SEMUA).all();
        const G = {};
        for (const d of ds) (G[d.grup] = G[d.grup] || []).push({ mac: d.mac, nama: d.nama, dibuat: d.dibuat, acak: !!d.acak });
        return json({ ok: true, data: vs.map((v) => ({ ...v, status: vStatus(v), devs: G["v:" + v.kode] || [] })) });
      }
      if (!id && method === "POST") {
        const b = await readBody(request);
        const jumlah = Math.min(200, Math.max(1, int(b.jumlah, 1)));
        const kecepatan = normRate(b.kecepatan);
        if (kecepatan === null) return json({ ok: false, pesan: RATE_ERR }, 400);
        const kuotaGb = Math.max(0, Number(b.kuota_gb) || 0);
        const dasar = { paket: clean(b.paket, 40) || "Voucher", harga: Math.max(0, int(b.harga)), hari: hariNum(b.hari),
          kuota: Math.round(kuotaGb * GB), maks_hp: Math.min(10, Math.max(1, int(b.maks_hp, 1))), kecepatan, status: "baru",
          dibuat: now(), oleh: me.username, cabang_buat: cab, terpakai: 0, catatan: clean(b.catatan, 80) };
        if (!dasar.hari && !dasar.kuota) return json({ ok: false, pesan: "Isi masa aktif atau kuota (tidak boleh dua-duanya tanpa batas)." }, 400);
        const cols = ["kode", "paket", "harga", "hari", "kuota", "maks_hp", "kecepatan", "status", "dibuat", "oleh", "cabang_buat", "terpakai", "catatan"];
        const jadi = [];
        for (let coba = 0; coba < 5 && jadi.length < jumlah; coba++) {
          const kodes = [...new Set(Array.from({ length: jumlah - jadi.length }, newKode))];
          const res = await db.batch(kodes.map((k) => db.prepare(insertSql("voucher", cols, true)).bind(...cols.map((c) => (c === "kode" ? k : dasar[c])))));
          res.forEach((r, i) => { if (r.meta && r.meta.changes) jadi.push(kodes[i]); });
        }
        return json({ ok: true, kode: jadi, pesan: jadi.length + " voucher dibuat (" + dasar.paket + ")." });
      }
      const kode = normKode(decodeURIComponent(id || ""));
      const v = await db.prepare("SELECT * FROM voucher WHERE kode = ?").bind(kode).first();
      if (!v) return json({ ok: false, pesan: "Voucher tidak ditemukan." }, 404);
      if (method === "PATCH") {
        const b = await readBody(request);
        if (b.status === "nonaktif") {
          await db.batch([
            db.prepare("UPDATE voucher SET status = 'nonaktif' WHERE kode = ?").bind(kode),
            db.prepare("UPDATE perangkat SET status = 'nonaktif', diubah = ? WHERE grup = ? AND cabang = ?").bind(now(), "v:" + kode, SEMUA),
          ]);
          return json({ ok: true, pesan: "Voucher " + kode + " diblokir. HP-nya terputus dalam ±10 detik." });
        }
        if (b.status === "aktif") {
          if (v.status !== "nonaktif") return json({ ok: false, pesan: "Voucher tidak sedang diblokir." }, 400);
          const kembali = !v.dipakai ? "baru" : v.kuota > 0 && v.terpakai >= v.kuota ? "habis" : "aktif";
          await db.batch([
            db.prepare("UPDATE voucher SET status = ? WHERE kode = ?").bind(kembali, kode),
            db.prepare("UPDATE perangkat SET status = ?, diubah = ? WHERE grup = ? AND cabang = ?").bind(kembali === "aktif" ? "aktif" : "nonaktif", now(), "v:" + kode, SEMUA),
          ]);
          return json({ ok: true, pesan: "Voucher " + kode + " dibuka lagi." });
        }
        return json({ ok: false, pesan: "Perubahan tidak dikenal." }, 400);
      }
      if (method === "DELETE") {
        await db.batch([
          db.prepare("DELETE FROM perangkat WHERE grup = ? AND cabang = ?").bind("v:" + kode, SEMUA),
          db.prepare("DELETE FROM voucher WHERE kode = ?").bind(kode),
        ]);
        return json({ ok: true, pesan: "Voucher " + kode + " dihapus. Catatan penjualannya tetap ada di Pembayaran." });
      }
    }

    // ----- Perangkat -----
    if (seg[1] === "perangkat") {
      if (!id && method === "GET") {
        const { results } = await db.prepare("SELECT * FROM perangkat WHERE cabang = ? ORDER BY dibuat DESC").bind(cab).all();
        const { results: ut } = await db.prepare("SELECT perangkat_id, SUM(harga) AS t, COUNT(*) AS n FROM pembayaran WHERE status = 'utang' AND cabang = ? GROUP BY perangkat_id").bind(cab).all();
        const { results: lb } = await db.prepare("SELECT perangkat_id, MAX(tanggal) AS tgl FROM pembayaran WHERE cabang = ? GROUP BY perangkat_id").bind(cab).all();
        const U = Object.fromEntries(ut.map((x) => [x.perangkat_id, x])), LB = Object.fromEntries(lb.map((x) => [x.perangkat_id, x.tgl]));
        const G = {}, GB = {};
        for (const r of results) if (r.grup) { G[r.grup] = (G[r.grup] || 0) + 1; const t = LB[r.id]; if (t && (!GB[r.grup] || t > GB[r.grup])) GB[r.grup] = t; }
        return json({ ok: true, data: results.map((r) => ({ ...row(r), grup_n: r.grup ? G[r.grup] : 1, utang: U[r.id]?.t || 0, utang_n: U[r.id]?.n || 0, bayar_terakhir: (r.grup ? GB[r.grup] : LB[r.id]) || null })),
          kecepatan_default: await getDefaultRate() });
      }
      if (!id && method === "POST") {
        const b = await readBody(request);
        // satu HP: {mac}; beberapa HP satu pelanggan: {macs:[...]}
        const raw = Array.isArray(b.macs) && b.macs.length ? b.macs : [b.mac];
        if (raw.length > 10) return json({ ok: false, pesan: "Maksimal 10 HP sekaligus." }, 400);
        const macs = raw.map(normMac);
        const banyak = macs.length > 1;
        const ke = (i) => (banyak ? "HP ke-" + (i + 1) + ": " : "");
        for (let i = 0; i < macs.length; i++) if (!macs[i]) return json({ ok: false, pesan: ke(i) + "Format MAC tidak valid." }, 400);
        if (new Set(macs).size !== macs.length) return json({ ok: false, pesan: "Ada MAC yang sama dimasukkan dua kali." }, 400);
        for (let i = 0; i < macs.length; i++) { const ada = await byMac(macs[i]); if (ada) return json({ ok: false, pesan: ke(i) + macDipakai(ada) }, 409); }
        const kecepatan = normRate(b.kecepatan);
        if (kecepatan === null) return json({ ok: false, pesan: RATE_ERR }, 400);
        const nama = clean(b.nama, 44) || "tanpa nama", grup = banyak ? newId() : null;
        const items = macs.map((mac, i) => ({ id: newId(), mac, nama: banyak ? nama + " HP" + (i + 1) : nama, hp: clean(b.hp, 20), ket: clean(b.ket, 80),
          status: STATUSES.includes(b.status) ? b.status : "aktif", acak: isRandomMac(mac), dibuat: now(), diubah: now(),
          aktif_sampai: validIso(b.aktif_sampai) ? new Date(b.aktif_sampai).toISOString() : null, putus_otomatis: b.putus_otomatis !== false,
          kecepatan, oleh: me.username, cabang: cab, kategori: normKat(b.kategori), grup }));
        await db.batch(items.map(perangkatStmt));
        return json({ ok: true, data: row(items[0]), items: items.map(row), grup });
      }
      const d = await byId(id);
      if (!d) return json({ ok: false, pesan: "Data tidak ditemukan di cabang " + namaCab + "." }, 404);
      if (method === "PATCH") {
        const b = await readBody(request);
        if (b.status !== undefined) {
          if (!STATUSES.includes(b.status)) return json({ ok: false, pesan: "Status tidak valid." }, 400);
          d.status = b.status;
        }
        if (b.nama !== undefined) d.nama = clean(b.nama, 50) || d.nama;
        if (b.hp !== undefined) d.hp = clean(b.hp, 20);
        if (b.ket !== undefined) d.ket = clean(b.ket, 80);
        if (b.kategori !== undefined) d.kategori = normKat(b.kategori);
        if (b.aktif_sampai !== undefined) d.aktif_sampai = validIso(b.aktif_sampai) ? new Date(b.aktif_sampai).toISOString() : null;
        if (b.putus_otomatis !== undefined) d.putus_otomatis = b.putus_otomatis ? 1 : 0;
        if (b.kecepatan !== undefined) { const r = normRate(b.kecepatan); if (r === null) return json({ ok: false, pesan: RATE_ERR }, 400); d.kecepatan = r; }
        d.diubah = now();
        await db.prepare("UPDATE perangkat SET status=?, nama=?, hp=?, ket=?, aktif_sampai=?, putus_otomatis=?, kecepatan=?, kategori=?, diubah=? WHERE id=? AND cabang=?")
          .bind(d.status, d.nama, d.hp, d.ket, d.aktif_sampai, d.putus_otomatis ? 1 : 0, d.kecepatan ?? "", normKat(d.kategori), d.diubah, d.id, cab).run();
        if (d.grup && ["status", "aktif_sampai", "putus_otomatis", "kecepatan"].some((k) => b[k] !== undefined))
          await db.prepare("UPDATE perangkat SET status=?, aktif_sampai=?, putus_otomatis=?, kecepatan=?, diubah=? WHERE grup=? AND cabang=? AND id!=?")
            .bind(d.status, d.aktif_sampai, d.putus_otomatis ? 1 : 0, d.kecepatan ?? "", d.diubah, d.grup, cab, d.id).run();
        return json({ ok: true, data: row(d) });
      }
      if (method === "DELETE") {
        await db.prepare("DELETE FROM perangkat WHERE id = ? AND cabang = ?").bind(id, cab).run();
        return json({ ok: true });
      }
    }

    // ----- Paket -----
    if (seg[1] === "paket") {
      if (!id && method === "GET") {
        const { results } = await db.prepare("SELECT * FROM paket WHERE cabang = ? ORDER BY urutan, harga").bind(cab).all();
        return json({ ok: true, data: results });
      }
      if (!id && method === "POST") {
        const b = await readBody(request);
        const nama = clean(b.nama, 40);
        if (!nama) return json({ ok: false, pesan: "Nama paket wajib diisi." }, 400);
        const item = { id: newId(), nama, harga: Math.max(0, int(b.harga)), hari: Math.max(0, int(b.hari)), urutan: int(b.urutan, 99), kecepatan: normRate(b.kecepatan), cabang: cab };
        if (item.kecepatan === null) return json({ ok: false, pesan: RATE_ERR }, 400);
        await db.prepare(insertSql("paket", PAKET_COLS)).bind(...PAKET_COLS.map((c) => item[c])).run();
        return json({ ok: true, data: item });
      }
      const p = await db.prepare("SELECT * FROM paket WHERE id = ? AND cabang = ?").bind(id, cab).first();
      if (!p) return json({ ok: false, pesan: "Paket tidak ditemukan." }, 404);
      if (method === "PATCH") {
        const b = await readBody(request);
        if (b.nama !== undefined) p.nama = clean(b.nama, 40) || p.nama;
        if (b.harga !== undefined) p.harga = Math.max(0, int(b.harga));
        if (b.hari !== undefined) p.hari = Math.max(0, int(b.hari));
        if (b.kecepatan !== undefined) { const r = normRate(b.kecepatan); if (r === null) return json({ ok: false, pesan: RATE_ERR }, 400); p.kecepatan = r; }
        await db.prepare("UPDATE paket SET nama=?, harga=?, hari=?, kecepatan=? WHERE id=? AND cabang=?").bind(p.nama, p.harga, p.hari, p.kecepatan ?? "", p.id, cab).run();
        return json({ ok: true, data: p });
      }
      if (method === "DELETE") {
        await db.prepare("DELETE FROM paket WHERE id = ? AND cabang = ?").bind(id, cab).run();
        return json({ ok: true });
      }
    }

    // ----- Catat pembayaran (memperpanjang masa aktif) -----
    if (path === "/bayar" && method === "POST") {
      const b = await readBody(request);
      const d = await byId(b.perangkat_id);
      if (!d) return json({ ok: false, pesan: "Perangkat tidak ditemukan di cabang " + namaCab + "." }, 404);
      let kecepatan = "";
      let paketNama = clean(b.paket, 40) || "Pembayaran", harga = Math.max(0, int(b.harga)), hari = hariNum(b.hari);
      if (b.paket_id) {
        const p = await db.prepare("SELECT * FROM paket WHERE id = ? AND cabang = ?").bind(b.paket_id, cab).first();
        if (!p) return json({ ok: false, pesan: "Paket tidak ditemukan." }, 404);
        paketNama = p.nama; harga = p.harga; hari = p.hari; kecepatan = p.kecepatan || "";
        if (b.harga !== undefined && b.harga !== "") harga = Math.max(0, int(b.harga)); // boleh diskon
      }
      if (b.kecepatan !== undefined && b.kecepatan !== null) { const r = normRate(b.kecepatan); if (r === null) return json({ ok: false, pesan: RATE_ERR }, 400); if (r) kecepatan = r; }
      const kecBaru = kecepatan || d.kecepatan || "";
      const tanggal = validIso(b.tanggal) ? new Date(b.tanggal).toISOString() : now();
      const stBayar = b.status === "utang" ? "utang" : "lunas";
      let dari = null, sampai = d.aktif_sampai || null;
      if (hari > 0) {
        const base = d.aktif_sampai && Date.parse(d.aktif_sampai) > Date.now() ? Date.parse(d.aktif_sampai) : Date.now();
        dari = new Date(base).toISOString();
        sampai = new Date(base + Math.round(hari * 86400000)).toISOString();
      }
      const bayar = { id: newId(), perangkat_id: d.id, mac: d.mac, nama: d.nama, paket: paketNama, harga, hari, tanggal, dari, sampai, catatan: clean(b.catatan, 80), kecepatan: kecBaru,
        status: stBayar, tanggal_lunas: stBayar === "lunas" ? tanggal : null, oleh: me.username, cabang: cab, grup: d.grup || null };
      const nGrup = d.grup ? ((await db.prepare("SELECT COUNT(*) AS n FROM perangkat WHERE grup = ? AND cabang = ?").bind(d.grup, cab).first()) || {}).n || 1 : 1;
      await db.batch([
        db.prepare(insertSql("pembayaran", BAYAR_COLS)).bind(...BAYAR_COLS.map((c) => bayar[c])),
        db.prepare("UPDATE perangkat SET status='aktif', aktif_sampai=?, kecepatan=?, diubah=? WHERE cabang=? AND (id=? OR (grup IS NOT NULL AND grup=?))").bind(sampai, kecBaru, now(), cab, d.id, d.grup || ""),
      ]);
      return json({ ok: true, data: bayar, pesan: (stBayar === "utang" ? "Dicatat sebagai UTANG." : "Pembayaran LUNAS dicatat.") + (sampai ? " Aktif sampai " + new Date(sampai).toLocaleString("id-ID", { timeZone: "Asia/Makassar", day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" }) + "." : "") + (kecepatan ? " Kecepatan " + kecepatan + "." : "") + (nGrup > 1 ? " Berlaku untuk " + nGrup + " HP." : "") });
    }

    // ----- Lunasi semua utang satu pelanggan -----
    if (path === "/lunas" && method === "POST") {
      const b = await readBody(request);
      const { t, n } = await db.prepare("SELECT COALESCE(SUM(harga),0) AS t, COUNT(*) AS n FROM pembayaran WHERE status = 'utang' AND perangkat_id = ? AND cabang = ?").bind(b.perangkat_id, cab).first();
      if (!n) return json({ ok: false, pesan: "Tidak ada utang." }, 400);
      await db.prepare("UPDATE pembayaran SET status = 'lunas', tanggal_lunas = ? WHERE status = 'utang' AND perangkat_id = ? AND cabang = ?").bind(now(), b.perangkat_id, cab).run();
      return json({ ok: true, pesan: "Lunas. Rp " + Number(t).toLocaleString("id-ID") + " masuk pendapatan hari ini." });
    }

    // ----- Riwayat pembayaran -----
    if (seg[1] === "pembayaran") {
      if (!id && method === "GET") {
        const bulan = url.searchParams.get("bulan"); // YYYY-MM (WITA)
        const st = url.searchParams.get("status");
        const m = (col) => `strftime('%Y-%m', datetime(${col}, '${TZ_OFFSET}'))`;
        let q;
        if (st === "utang") q = db.prepare("SELECT * FROM pembayaran WHERE status = 'utang' AND cabang = ?1 ORDER BY tanggal DESC").bind(cab);
        else if (/^\d{4}-\d{2}$/.test(bulan || "")) q = db.prepare(`SELECT * FROM pembayaran WHERE cabang = ?2 AND (${m("tanggal")} = ?1 OR (status = 'lunas' AND ${m("tanggal_lunas")} = ?1)) ORDER BY tanggal DESC`).bind(bulan, cab);
        else q = db.prepare("SELECT * FROM pembayaran WHERE cabang = ?1 ORDER BY tanggal DESC LIMIT 2000").bind(cab);
        const { results } = await q.all();
        return json({ ok: true, data: results });
      }
      if (id && method === "PATCH") {
        const b = await readBody(request);
        const x = await db.prepare("SELECT * FROM pembayaran WHERE id = ? AND cabang = ?").bind(id, cab).first();
        if (!x) return json({ ok: false, pesan: "Pembayaran tidak ditemukan." }, 404);
        if (b.status === "lunas") {
          const harga = b.harga !== undefined && b.harga !== "" ? Math.max(0, int(b.harga)) : x.harga;
          await db.prepare("UPDATE pembayaran SET status = 'lunas', tanggal_lunas = ?, harga = ? WHERE id = ? AND cabang = ?").bind(now(), harga, id, cab).run();
          return json({ ok: true, pesan: "Lunas. " + harga.toLocaleString("id-ID") + " masuk pendapatan hari ini." });
        }
        if (b.status === "utang") {
          await db.prepare("UPDATE pembayaran SET status = 'utang', tanggal_lunas = NULL WHERE id = ? AND cabang = ?").bind(id, cab).run();
          return json({ ok: true, pesan: "Dikembalikan menjadi utang." });
        }
        return json({ ok: false, pesan: "Status tidak valid." }, 400);
      }
      if (id && method === "DELETE") {
        await db.prepare("DELETE FROM pembayaran WHERE id = ? AND cabang = ?").bind(id, cab).run();
        return json({ ok: true, pesan: "Catatan pembayaran dihapus. Masa aktif HP tidak berubah; ubah lewat Edit bila perlu." });
      }
    }

    // ----- Ringkasan keuangan (per cabang) -----
    if (path === "/keuangan" && method === "GET") {
      const L = `strftime(%F, datetime(tanggal_lunas, '${TZ_OFFSET}'))`;
      const at = (f) => L.replace("%F", f);
      const skr = (f, extra = "") => `strftime(${f}, datetime('now', '${TZ_OFFSET}'${extra}))`;
      const sum = (cond) => db.prepare(`SELECT COALESCE(SUM(harga),0) AS t, COUNT(*) AS n FROM pembayaran WHERE status = 'lunas' AND cabang = ? AND ${cond}`).bind(cab).first();
      const hari_ini = await sum(`${at("'%Y-%m-%d'")} = ${skr("'%Y-%m-%d'")}`);
      const bulan_ini = await sum(`${at("'%Y-%m'")} = ${skr("'%Y-%m'")}`);
      const bulan_lalu = await sum(`${at("'%Y-%m'")} = ${skr("'%Y-%m'", ", 'start of month', '-1 month'")}`);
      const total = await sum("1=1");
      const utang = await db.prepare("SELECT COALESCE(SUM(harga),0) AS t, COUNT(*) AS n FROM pembayaran WHERE status = 'utang' AND cabang = ?").bind(cab).first();
      const { results: per_bulan } = await db.prepare(
        `SELECT ${at("'%Y-%m'")} AS bulan, SUM(harga) AS total, COUNT(*) AS jumlah FROM pembayaran WHERE status = 'lunas' AND cabang = ? GROUP BY bulan ORDER BY bulan DESC LIMIT 12`).bind(cab).all();
      const { results: utang_list } = await db.prepare(
        "SELECT perangkat_id, mac, nama, SUM(harga) AS total, COUNT(*) AS jumlah FROM pembayaran WHERE status = 'utang' AND cabang = ? GROUP BY perangkat_id ORDER BY total DESC LIMIT 50").bind(cab).all();
      const { results: semua } = await db.prepare("SELECT * FROM perangkat WHERE cabang = ?").bind(cab).all();
      const in7 = Date.now() + 7 * 86400000;
      const hampir = semua.filter((d) => d.status === "aktif" && d.aktif_sampai && !expired(d) && Date.parse(d.aktif_sampai) <= in7)
        .map(row).sort((x, y) => x.aktif_sampai.localeCompare(y.aktif_sampai));
      return json({ ok: true, data: {
        hari_ini, bulan_ini, bulan_lalu, total, utang, utang_list, per_bulan: per_bulan.reverse(),
        jumlah_habis: semua.filter((d) => d.status === "aktif" && expired(d)).length, hampir_habis: hampir,
      } });
    }

    // ----- User aktif (laporan terakhir dari router cabang ini) -----
    if (path === "/online" && method === "GET") {
      let rep = { waktu: null, list: [] };
      try { const v = await getSet("online"); if (v) rep = JSON.parse(v); } catch {}
      const { results } = await db.prepare("SELECT * FROM perangkat WHERE cabang IN (?, ?)").bind(cab, SEMUA).all();
      const def = await getDefaultRate();
      const byM = Object.fromEntries(results.map((d) => [d.mac, d]));
      const data = rep.list.map((o) => {
        const d = byM[o.mac];
        const vc = d && d.cabang === SEMUA ? String(d.grup || "").slice(2) : null;
        return { ...o, terdaftar: !!d, id: d && !vc ? d.id : null, voucher: vc, nama: d?.nama || null, hp: d?.hp || null, kategori: d ? normKat(d.kategori) : null,
          status: d ? (expired(d) ? "habis" : d.status) : null, aktif_sampai: d?.aktif_sampai || null,
          kecepatan: d ? (rateOf(d, def) || "") : "" };
      });
      return json({ ok: true, waktu: rep.waktu, data });
    }

    // ----- Pemakaian kuota: hari ini, bulan ini, total, per hari, per bulan, per pelanggan -----
    if (path === "/pemakaian" && method === "GET") {
      const hariIni = new Date(Date.now() + 8 * 3600e3).toISOString().slice(0, 10);
      const bulanIni = hariIni.slice(0, 7);
      const bulan = /^\d{4}-\d{2}$/.test(url.searchParams.get("bulan") || "") ? url.searchParams.get("bulan") : bulanIni;
      const sum = (where, ...args) => db.prepare(`SELECT COALESCE(SUM(up),0) AS up, COALESCE(SUM(down),0) AS down, COUNT(DISTINCT mac) AS hp FROM pemakaian WHERE cabang = ? ${where}`).bind(cab, ...args).first();
      const hari_ini = await sum("AND tanggal = ?", hariIni);
      const bulan_ini = await sum("AND substr(tanggal,1,7) = ?", bulanIni);
      const total = await sum("");
      const mulai = ((await db.prepare("SELECT MIN(tanggal) AS t FROM pemakaian WHERE cabang = ?").bind(cab).first()) || {}).t || null;
      const per_hari = (await db.prepare("SELECT tanggal, SUM(up) AS up, SUM(down) AS down, COUNT(DISTINCT mac) AS hp FROM pemakaian WHERE cabang = ? AND substr(tanggal,1,7) = ? GROUP BY tanggal ORDER BY tanggal DESC").bind(cab, bulan).all()).results;
      const per_bulan = (await db.prepare("SELECT substr(tanggal,1,7) AS bulan, SUM(up) AS up, SUM(down) AS down, COUNT(DISTINCT mac) AS hp FROM pemakaian WHERE cabang = ? GROUP BY bulan ORDER BY bulan DESC LIMIT 24").bind(cab).all()).results;
      const pel = (await db.prepare(`SELECT mac,
          SUM(CASE WHEN tanggal = ? THEN up + down ELSE 0 END) AS hari,
          SUM(CASE WHEN substr(tanggal,1,7) = ? THEN up + down ELSE 0 END) AS bulan,
          SUM(up + down) AS total FROM pemakaian WHERE cabang = ? GROUP BY mac`).bind(hariIni, bulan, cab).all()).results;
      const { results: devs } = await db.prepare("SELECT mac, nama, kategori FROM perangkat WHERE cabang IN (?, ?)").bind(cab, SEMUA).all();
      const nm = Object.fromEntries(devs.map((d) => [d.mac, d]));
      const per_pelanggan = pel.map((r) => ({ ...r, nama: nm[r.mac]?.nama || null, kategori: nm[r.mac] ? normKat(nm[r.mac].kategori) : null }));
      // Tambahkan pemakaian yang belum ditulis (masih di snapshot) supaya angka tetap real-time
      let td = null; try { const v = await getSet("online"); if (v) td = JSON.parse(v).tunda; } catch {}
      const P = td && td.tgl === hariIni && td.by ? td.by : {};
      let mulaiX = mulai;
      for (const [mac, [u, d]] of Object.entries(P)) {
        if (!(u > 0 || d > 0)) continue;
        if (!mulaiX) mulaiX = hariIni;
        let x = per_pelanggan.find((r) => r.mac === mac);
        const baruHariIni = !x || !x.hari;
        if (baruHariIni) hari_ini.hp++;
        for (const r of [hari_ini, bulan_ini, total]) { r.up += u; r.down += d; }
        if (bulan === bulanIni) {
          let h = per_hari.find((r) => r.tanggal === hariIni);
          if (!h) { h = { tanggal: hariIni, up: 0, down: 0, hp: 0 }; per_hari.unshift(h); }
          h.up += u; h.down += d; if (baruHariIni) h.hp++;
        }
        let bl = per_bulan.find((r) => r.bulan === bulanIni);
        if (!bl) { bl = { bulan: bulanIni, up: 0, down: 0, hp: 0 }; per_bulan.unshift(bl); }
        bl.up += u; bl.down += d;
        if (!x) { x = { mac, hari: 0, bulan: 0, total: 0, nama: nm[mac]?.nama || null, kategori: nm[mac] ? normKat(nm[mac].kategori) : null }; per_pelanggan.push(x); }
        x.hari += u + d; x.total += u + d; if (bulan === bulanIni) x.bulan += u + d;
      }
      return json({ ok: true, hari_ini: hariIni, bulan, bulan_ini: bulanIni, mulai: mulaiX, ringkas: { hari_ini, bulan_ini, total }, per_hari, per_bulan, per_pelanggan });
    }

    // ----- Daftar pilihan kecepatan (per cabang) -----
    if (path === "/kecepatan") {
      const getList = async () => { try { return JSON.parse((await getSet("kecepatan_list")) || "[]"); } catch { return []; } };
      if (method === "GET") return json({ ok: true, data: await getList(), kecepatan_default: await getDefaultRate() });
      if (method === "PUT") {
        const b = await readBody(request);
        if (!Array.isArray(b.data)) return json({ ok: false, pesan: "Data tidak valid." }, 400);
        const list = [];
        for (const x of b.data.slice(0, 50)) {
          const nama = clean(x && x.nama, 30), r = normRate(x && x.rate);
          if (!nama) return json({ ok: false, pesan: "Nama kecepatan wajib diisi." }, 400);
          if (!r || r === "0/0") return json({ ok: false, pesan: "Kecepatan '" + nama + "': " + RATE_ERR }, 400);
          list.push({ nama, rate: r });
        }
        await putSet("kecepatan_list", JSON.stringify(list));
        return json({ ok: true, data: list, pesan: "Daftar kecepatan disimpan." });
      }
    }

    // ----- Pengaturan (kecepatan default, per cabang) -----
    if (path === "/pengaturan") {
      if (method === "GET") return json({ ok: true, data: { kecepatan_default: await getDefaultRate() } });
      if (method === "PATCH") {
        const b = await readBody(request);
        const r = normRate(b.kecepatan_default);
        if (r === null) return json({ ok: false, pesan: RATE_ERR }, 400);
        await putSet("kecepatan_default", r);
        return json({ ok: true, data: { kecepatan_default: r }, pesan: r && r !== "0/0" ? "Kecepatan default: " + r : "Kecepatan default: tanpa batas" });
      }
    }

    // ----- Backup & restore (per cabang) -----
    // Backup berisi data cabang yang dipilih saja. Akun login tidak ikut di-restore (diatur di menu Pengguna).
    if (path === "/backup" && method === "GET") {
      const all = async (t) => (await db.prepare(`SELECT * FROM ${t} WHERE cabang = ?`).bind(cab).all()).results;
      const pengaturan = [];
      for (const k of PENGATURAN_CABANG) { const v = await getSet(k); if (v !== undefined && v !== null) pengaturan.push({ kunci: k, nilai: v }); }
      return json({ aplikasi: "portal-mac", versi: 5, cabang: cab, nama_cabang: namaCab, dibuat: now(), pengaturan,
        perangkat: await all("perangkat"), paket: await all("paket"), pembayaran: await all("pembayaran"),
        // Voucher berlaku untuk semua cabang, jadi ikut di setiap file backup
        voucher: (await db.prepare("SELECT * FROM voucher").all()).results,
        perangkat_voucher: (await db.prepare("SELECT * FROM perangkat WHERE cabang = ?").bind(SEMUA).all()).results });
    }
    if (path === "/restore" && method === "POST") {
      const b = await readBody(request);
      if (b.aplikasi !== "portal-mac" || !Array.isArray(b.perangkat)) return json({ ok: false, pesan: "File backup tidak dikenali." }, 400);
      if (b.cabang && normCab(b.cabang) && normCab(b.cabang) !== cab)
        return json({ ok: false, pesan: "File ini backup cabang " + (CABANG[normCab(b.cabang)]) + ", bukan " + namaCab + ". Pilih cabang yang sesuai dulu." }, 400);
      const pick = (o, cols) => cols.map((c) => (o[c] === undefined ? null : o[c]));
      const stmts = [
        db.prepare("DELETE FROM perangkat WHERE cabang = ?").bind(cab),
        db.prepare("DELETE FROM paket WHERE cabang = ?").bind(cab),
        db.prepare("DELETE FROM pembayaran WHERE cabang = ?").bind(cab),
      ];
      if (Array.isArray(b.pengaturan)) {
        for (const k of PENGATURAN_CABANG) stmts.push(db.prepare("DELETE FROM pengaturan WHERE kunci = ?").bind(kunci(k, cab)));
        for (const x of b.pengaturan) {
          // backup lama memakai kunci tanpa akhiran; ambil hanya pengaturan milik cabang
          const k = String((x && x.kunci) || "").split(":")[0];
          if (PENGATURAN_CABANG.includes(k)) stmts.push(db.prepare("INSERT OR REPLACE INTO pengaturan (kunci, nilai) VALUES (?, ?)").bind(kunci(k, cab), String(x.nilai ?? "")));
        }
      }
      // MAC yang sudah dipakai cabang lain dilewati (satu HP hanya boleh di satu cabang)
      const { results: lain } = await db.prepare("SELECT mac FROM perangkat WHERE cabang != ?").bind(cab).all();
      const macLain = new Set(lain.map((x) => x.mac));
      let nPerangkat = 0, dilewati = 0;
      const seen = new Set();
      for (const d of b.perangkat) {
        const mac = normMac(d.mac);
        if (!mac || !d.id || seen.has(mac)) continue;
        if (macLain.has(mac)) { dilewati++; continue; }
        seen.add(mac); nPerangkat++;
        stmts.push(db.prepare(insertSql("perangkat", PERANGKAT_COLS, true)).bind(...pick({ ...d, mac, cabang: cab,
          kategori: normKat(d.kategori), acak: d.acak ? 1 : 0, putus_otomatis: d.putus_otomatis === undefined ? 1 : (d.putus_otomatis ? 1 : 0),
          status: STATUSES.includes(d.status) ? d.status : "menunggu" }, PERANGKAT_COLS)));
      }
      for (const p of b.paket || []) if (p.id && p.nama) stmts.push(db.prepare(insertSql("paket", PAKET_COLS, true)).bind(...pick({ ...p, cabang: cab }, PAKET_COLS)));
      for (const p of b.pembayaran || []) if (p.id && p.tanggal) stmts.push(db.prepare(insertSql("pembayaran", BAYAR_COLS, true)).bind(...pick({ ...p, cabang: cab }, BAYAR_COLS)));
      // Voucher: hanya ditambahkan yang belum ada (voucher yang sudah ada tidak ditimpa)
      const VC_COLS = ["kode", "paket", "harga", "hari", "kuota", "maks_hp", "kecepatan", "status", "dibuat", "oleh", "cabang_buat", "dipakai", "sampai", "terpakai", "nama", "hp", "catatan"];
      for (const v of b.voucher || []) if (v.kode) stmts.push(db.prepare(insertSql("voucher", VC_COLS, true)).bind(...pick({ ...v, kode: normKode(v.kode) }, VC_COLS)));
      for (const d of b.perangkat_voucher || []) {
        const mac = normMac(d.mac);
        if (!mac || !d.id || seen.has(mac) || macLain.has(mac)) continue;
        seen.add(mac);
        stmts.push(db.prepare(insertSql("perangkat", PERANGKAT_COLS, true)).bind(...pick({ ...d, mac, cabang: SEMUA, acak: d.acak ? 1 : 0, putus_otomatis: 1 }, PERANGKAT_COLS)));
      }
      await db.batch(stmts);
      return json({ ok: true, pesan: `Restore ${namaCab} selesai: ${nPerangkat} perangkat, ${(b.paket || []).length} paket, ${(b.pembayaran || []).length} pembayaran.`
        + (dilewati ? ` ${dilewati} HP dilewati karena sudah terdaftar di cabang lain.` : "") });
    }

    return json({ ok: false, pesan: "Alamat tidak dikenal." }, 404);
  } catch (e) {
    return json({ ok: false, pesan: "Kesalahan server: " + e.message }, 500);
  }
}
