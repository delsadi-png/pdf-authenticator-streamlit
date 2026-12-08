"""
PDF Authenticator & Signer  -  VERSI 2 - Menambah QR code tanda tangan (buat dan baca)
Jalankan:  streamlit run app_v2_qr.py
"""
import base64
import hashlib
import io
import re
import time
from urllib.parse import parse_qs, urlencode, urlparse

import streamlit as st
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

try:  # pembuat QR
    import qrcode
    from qrcode.constants import ERROR_CORRECT_L, ERROR_CORRECT_M
except ImportError:
    qrcode = None
try:  # pembaca QR
    import cv2
    import numpy as np
except ImportError:
    cv2 = None

st.set_page_config(page_title="PDF Authenticator & Signer", page_icon="🔏", layout="centered")

HASH = hashes.SHA3_256()
SALT = HASH.digest_size  # 32 byte, standar umum untuk RSA-PSS


# ============================================================ KRIPTOGRAFI
def _pss():
    return padding.PSS(mgf=padding.MGF1(HASH), salt_length=SALT)


def generate_keys(bits: int):
    priv = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv_pem, pub_pem


def sign_data(data: bytes, priv_pem: bytes) -> bytes:
    key = serialization.load_pem_private_key(priv_pem, password=None)
    return key.sign(data, _pss(), HASH)


def verify_data(data: bytes, sig: bytes, pub_pem: bytes) -> bool:
    """True / False untuk tanda tangan; error format kunci dilempar ke pemanggil."""
    key = serialization.load_pem_public_key(pub_pem)
    try:
        key.verify(sig, data, _pss(), HASH)
        return True
    except InvalidSignature:
        return False


def sha3_hex(data: bytes) -> str:
    return hashlib.sha3_256(data).hexdigest()



# ============================================================ QR CODE
ALGO_LABEL = "RSA-PSS + SHA3-256"
MAX_QR_CHARS = 800   # di atas ini QR terlalu padat untuk dibaca andal


def build_payload(signer: str, digest: str, sig: bytes | None) -> str:
    lines = [
        "Status: CV ditandatangani digital (RSA-PSS)",
        f"Signer: {signer}",
        f"Algoritma: {ALGO_LABEL}",
        f"Fingerprint: {digest}",
    ]
    if sig is not None:
        lines.append("Signature: " + base64.b64encode(sig).decode())
    return "\n".join(lines)


def parse_payload(text: str) -> dict:
    info = {}
    for line in text.strip().splitlines():
        if ": " in line:
            k, v = line.split(": ", 1)
            info[k.strip()] = v.strip()
    return info


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _unb64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def normalize_base_url(raw: str) -> str:
    """Tambahkan http:// bila pengguna hanya mengetik alamat, lalu buang garis miring di ujung."""
    raw = raw.strip()
    if raw and not raw.lower().startswith(("http://", "https://")):
        raw = "http://" + raw
    return raw.rstrip("/")


def build_url(base_url: str, signer: str, digest: str, sig: bytes | None) -> str:
    """Tautan ke halaman verifikasi; data tanda tangan dibawa di parameter alamat."""
    params = {"s": signer, "f": _b64url(bytes.fromhex(digest))}   # 43 karakter, bukan 64 heksadesimal
    if sig is not None:
        params["g"] = _b64url(sig)
    return normalize_base_url(base_url) + "/?" + urlencode(params)


def build_qr_text(base_url: str, signer: str, digest: str, sig: bytes | None) -> str:
    """Isi QR: tautan bila alamat situs diisi, selain itu teks biasa."""
    if base_url.strip():
        return build_url(base_url, signer, digest, sig)
    return build_payload(signer, digest, sig)


def info_from_params(get) -> dict:
    """Ubah parameter alamat (s, f, a, g) menjadi kamus yang sama bentuknya dengan isi QR teks."""
    raw = get("f") or ""
    fp = ""
    if re.fullmatch(r"[0-9a-fA-F]{64}", raw):
        fp = raw.lower()
    elif re.fullmatch(r"[A-Za-z0-9_\-]{43}", raw):
        try:
            fp = _unb64url(raw).hex()
        except Exception:
            fp = ""
    if len(fp) != 64:
        return {}
    name = re.sub(r"[^\w .,'\-]", "", get("s") or "")[:80] or "Tanpa nama"
    info = {"Status": "CV ditandatangani digital (RSA-PSS)", "Signer": name,
            "Algoritma": ALGO_LABEL, "Fingerprint": fp}
    g = get("g")
    if g:
        try:
            info["Signature"] = base64.b64encode(_unb64url(g)).decode()
        except Exception:
            pass
    return info


def parse_any(text: str) -> dict:
    """Urai isi QR, baik berupa tautan maupun teks biasa."""
    t = text.strip()
    if t.lower().startswith(("http://", "https://")):
        q = parse_qs(urlparse(t).query)
        info = info_from_params(lambda k: (q.get(k) or [None])[0])
        if info:
            info["Alamat"] = t.split("?", 1)[0]
        return info
    return parse_payload(t)


def payload_preview(payload: str) -> str:
    """Teks yang ditampilkan ke pengguna (tanpa tanda tangan yang panjang)."""
    info = parse_any(payload)
    lines = [f"Tujuan saat dipindai: {info['Alamat']}"] if "Alamat" in info else []
    lines += [f"{k}: {info[k]}" for k in ("Status", "Signer", "Algoritma", "Fingerprint") if k in info]
    return "\n".join(lines)


def show_qr_info(info: dict):
    """Tampilkan isi QR dan kembalikan tanda tangan (byte) bila ada."""
    st.markdown("**Isi QR**")
    for label in ("Alamat", "Status", "Signer", "Algoritma", "Fingerprint"):
        if label in info:
            st.markdown(f"- **{label}:** `{info[label]}`")
    if "Signature" in info:
        try:
            return base64.b64decode(info["Signature"])
        except Exception:
            st.error("Bagian Signature di QR rusak.")
    return None


def make_qr_png(payload: str) -> bytes:
    """QR dengan piksel per modul cukup besar dan zona tenang 4 modul agar mudah dipindai."""
    level = ERROR_CORRECT_M if len(payload) < 300 else ERROR_CORRECT_L  # data panjang: L supaya QR tidak terlalu padat
    probe = qrcode.QRCode(error_correction=level, box_size=1, border=4)
    probe.add_data(payload)
    probe.make(fit=True)
    modules = probe.modules_count + 8
    box = max(10, -(-1600 // modules))          # lebar gambar minimal sekitar 1600 px
    qr = qrcode.QRCode(error_correction=level, box_size=box, border=4)
    qr.add_data(payload)
    qr.make(fit=True)
    buf = io.BytesIO()
    qr.make_image(fill_color="black", back_color="white").save(buf, format="PNG")
    return buf.getvalue()


def decode_qr(image_bytes: bytes) -> str:
    """Baca QR dengan beberapa percobaan (detektor, skala, ambang) agar QR padat tetap terbaca."""
    img = cv2.imdecode(np.frombuffer(image_bytes, np.uint8), cv2.IMREAD_COLOR)
    if img is None:
        return ""
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    gray = cv2.copyMakeBorder(gray, 40, 40, 40, 40, cv2.BORDER_CONSTANT, value=255)
    detectors = []
    if hasattr(cv2, "QRCodeDetectorAruco"):
        detectors.append(cv2.QRCodeDetectorAruco())
    detectors.append(cv2.QRCodeDetector())

    candidates = [gray]
    big = max(gray.shape) > 2000
    for scale in (0.5, 0.75, 1.5, 2.0):
        if scale > 1 and big:
            continue
        interp = cv2.INTER_AREA if scale < 1 else cv2.INTER_CUBIC
        candidates.append(cv2.resize(gray, None, fx=scale, fy=scale, interpolation=interp))
    candidates.append(cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)[1])

    for im in candidates:
        for det in detectors:
            try:
                text, _, _ = det.detectAndDecode(im)
            except cv2.error:
                continue
            if text:
                return text
    return ""


# ============================================================ GAYA
st.markdown(
    """
<style>
:root{ --g1:#0f766e; --g2:#115e59; --ink:#0f172a; --mute:#64748b; --line:#e2e8f0; }
.block-container{ padding-top:2rem; max-width:820px; }
.hero{ background:linear-gradient(135deg,#0f766e 0%,#134e4a 55%,#1e3a5f 100%);
       border-radius:18px; padding:30px 28px; color:#fff; margin-bottom:22px;
       box-shadow:0 10px 30px rgba(15,118,110,.25); position:relative; overflow:hidden; }
.hero:after{ content:"🔏"; position:absolute; right:22px; top:8px; font-size:96px; opacity:.13; }
.hero h1{ margin:0 0 6px 0; font-size:1.9rem; font-weight:800; letter-spacing:-.4px; color:#fff; }
.hero p{ margin:0; color:#ccfbf1; font-size:1rem; }
.chips{ margin-top:14px; }
.chip{ display:inline-block; background:rgba(255,255,255,.16); border:1px solid rgba(255,255,255,.28);
       border-radius:999px; padding:3px 12px; margin:0 6px 4px 0; font-size:.78rem; font-weight:600; }
.step{ display:flex; align-items:center; gap:10px; margin:6px 0 10px 0; }
.step b{ background:var(--g1); color:#fff; width:28px; height:28px; border-radius:50%;
         display:inline-flex; align-items:center; justify-content:center; font-size:.85rem; }
.step span{ font-weight:700; font-size:1.05rem; }
.note{ background:rgba(15,118,110,.08); border-left:4px solid var(--g1); border-radius:8px;
       padding:10px 14px; font-size:.9rem; margin:8px 0 14px 0; }
.result{ border-radius:14px; padding:18px 20px; margin-top:14px; }
.result h3{ margin:0 0 6px 0; font-size:1.2rem; }
.result p{ margin:0; font-size:.93rem; line-height:1.5; }
.result.ok{ background:#ecfdf5; border:1px solid #6ee7b7; border-left:6px solid #10b981; }
.result.ok h3,.result.ok p{ color:#065f46; }
.result.bad{ background:#fef2f2; border:1px solid #fca5a5; border-left:6px solid #ef4444; }
.result.bad h3,.result.bad p{ color:#991b1b; }
.mono{ font-family:ui-monospace,Menlo,Consolas,monospace; font-size:.76rem; word-break:break-all;
       background:rgba(100,116,139,.12); border-radius:8px; padding:8px 10px; margin-top:6px; }
.stTabs [data-baseweb="tab"]{ font-weight:600; }
div.stButton>button, div.stDownloadButton>button{ border-radius:10px; font-weight:600; }
div.stButton>button[kind="primary"]{ background:var(--g1); border-color:var(--g1); }
</style>
<div class="hero">
  <h1>PDF Authenticator &amp; Signer</h1>
  <p>Tanda tangan digital untuk biodata/CV. Buktikan keaslian, deteksi perubahan sekecil apa pun.</p>
  <div class="chips"><span class="chip">RSA-PSS</span><span class="chip">SHA3-256</span>
  <span class="chip">Salt 32 byte</span><span class="chip">MGF1</span></div>
</div>
""",
    unsafe_allow_html=True,
)


def step(n, text):
    st.markdown(f'<div class="step"><b>{n}</b><span>{text}</span></div>', unsafe_allow_html=True)


def note(text):
    st.markdown(f'<div class="note">{text}</div>', unsafe_allow_html=True)


link_info = info_from_params(lambda k: st.query_params.get(k))
if link_info:
    st.info(f"Anda membuka tautan verifikasi dari sebuah QR code. Penanda tangan: {link_info['Signer']}. "
            "Buka tab Verifikasi, pilih Tautan dari QR, lalu unggah dokumen dan kunci publik untuk memeriksa keasliannya.")

tab1, tab2, tab3 = st.tabs(["🔑 Kunci", "✍️ Tanda Tangan", "🔍 Verifikasi"])

# ============================================================ TAB 1
with tab1:
    step(1, "Buat pasangan kunci RSA")
    note("<b>Kunci privat</b> dipakai untuk menandatangani dan harus dirahasiakan. "
         "<b>Kunci publik</b> boleh dibagikan agar orang lain bisa memverifikasi.")
    bits = st.select_slider("Ukuran kunci (bit)", options=[2048, 3072, 4096], value=2048)

    if st.button("Buat kunci baru", type="primary"):
        with st.spinner("Membuat kunci..."):
            t = time.perf_counter()
            priv_pem, pub_pem = generate_keys(bits)
            st.session_state.update(priv=priv_pem, pub=pub_pem, key_bits=bits,
                                    key_time=time.perf_counter() - t)

    if "priv" in st.session_state:
        st.success(f"Kunci {st.session_state['key_bits']}-bit siap "
                   f"({st.session_state['key_time']:.2f} detik).")
        c1, c2 = st.columns(2)
        c1.download_button("📥 Kunci privat (.pem)", st.session_state["priv"],
                           "private_key.pem", "application/x-pem-file", use_container_width=True)
        c2.download_button("📥 Kunci publik (.pem)", st.session_state["pub"],
                           "public_key.pem", "application/x-pem-file", use_container_width=True)
        st.caption("Kunci privat ini tidak dienkripsi. Di dunia nyata, lindungi dengan kata sandi.")

# ============================================================ TAB 2
with tab2:
    step(2, "Tandatangani dokumen")
    note("Yang ditandatangani adalah <b>hash SHA3-256</b> dari isi file. "
         "Hasilnya berupa file <code>.sig</code> dan <b>QR code</b> yang bisa ditempel di CV.")
    signer = st.text_input("Nama penanda tangan:")
    base_url = st.text_input("Alamat situs verifikasi (opsional):",
                             help="Isi alamat aplikasi ini bila sudah bisa dibuka dari internet atau dari jaringan Wi-Fi yang sama. "
                                  "QR yang dipindai akan membuka halaman verifikasi di alamat itu. "
                                  "Kosongkan untuk QR berisi teks biasa.")
    doc = st.file_uploader("Dokumen biodata (PDF atau file apa pun)", key="sign_doc")
    pk = st.file_uploader("Kunci privat (.pem)", type=["pem"], key="sign_key")
    with_sig = st.checkbox("Sertakan tanda tangan di dalam QR (QR lebih padat dan lebih sulit dipindai)", value=False,
                           help="Bawaan: mati, supaya QR sederhana dan mudah dipindai kamera ponsel atau Google Lens. "
                                "Tanda tangan tetap diunduh sebagai berkas .sig untuk verifikasi.")

    if doc and pk:
        data, key_bytes = doc.getvalue(), pk.getvalue()
        if st.button("Tandatangani sekarang", type="primary"):
            try:
                t = time.perf_counter()
                sig = sign_data(data, key_bytes)
                ms = (time.perf_counter() - t) * 1000
                digest = sha3_hex(data)
                payload = build_qr_text(base_url, signer.strip() or "Tanpa nama", digest, sig if with_sig else None)
                qr_png, readable, fallback = None, None, False
                if qrcode:
                    qr_png = make_qr_png(payload)
                    if cv2 is not None:             # uji baca sendiri sebelum ditampilkan
                        readable = decode_qr(qr_png) == payload
                    too_dense = (readable is False) or (cv2 is None and len(payload) > MAX_QR_CHARS)
                    if with_sig and too_dense:      # QR terlalu padat: pakai versi ringkas (tanpa tanda tangan)
                        payload = build_qr_text(base_url, signer.strip() or "Tanpa nama", digest, None)
                        qr_png = make_qr_png(payload)
                        readable = (decode_qr(qr_png) == payload) if cv2 is not None else None
                        fallback = True
                st.session_state["sig_result"] = dict(
                    sig=sig, name=doc.name, ms=ms, digest=digest, size=len(data), payload=payload,
                    qr=qr_png, readable=readable, fallback=fallback, dense=len(payload) > 700)
            except Exception as e:
                st.session_state.pop("sig_result", None)
                st.error(f"Gagal menandatangani. Pastikan ini kunci privat yang benar. ({e})")

    r = st.session_state.get("sig_result")
    if r:
        st.success("Tanda tangan berhasil dibuat.")
        m1, m2, m3 = st.columns(3)
        m1.metric("Waktu", f"{r['ms']:.1f} ms")
        m2.metric("Tanda tangan", f"{len(r['sig'])} byte")
        m3.metric("Ukuran dokumen", f"{r['size']:,} B")
        st.caption("SHA3-256 dokumen (fingerprint)")
        st.markdown(f'<div class="mono">{r["digest"]}</div>', unsafe_allow_html=True)
        st.download_button("📥 Unduh tanda tangan (.sig)", r["sig"], f"{r['name']}.sig",
                           "application/octet-stream", use_container_width=True)

        st.subheader("QR code tanda tangan")
        if r["qr"]:
            if r["fallback"]:
                st.warning("Tanda tangan untuk kunci ini terlalu panjang untuk dimuat di satu QR yang bisa dibaca. "
                           "QR dibuat dalam versi ringkas (status, penanda tangan, algoritma, fingerprint). "
                           "Tanda tangan lengkap tetap ada di file .sig. Pakai kunci 2048-bit atau 3072-bit "
                           "jika ingin tanda tangan ikut di dalam QR.")
            if r["readable"] is False:
                st.error("QR ini gagal lolos uji baca otomatis. Coba buat ulang tanpa menyertakan tanda tangan.")
            elif r["readable"]:
                st.success("QR lolos uji baca otomatis.")
            if r["dense"]:
                st.info("QR ini padat karena memuat tanda tangan. Pindai dari file PNG yang diunduh "
                        "(layar penuh, terang) atau cetak cukup besar. Untuk QR yang lebih mudah dipindai, "
                        "matikan opsi menyertakan tanda tangan.")
            st.image(r["qr"], width=420 if r["dense"] else 360)
            if r["payload"].lower().startswith("http"):
                st.markdown("Tempel QR ini di CV (misalnya di pojok bawah). Saat dipindai, kamera ponsel akan "
                            "menawarkan membuka tautan ke halaman verifikasi, yang menampilkan informasi berikut:")
            else:
                st.markdown("Tempel QR ini di CV (misalnya di pojok bawah). "
                            "Siapa pun yang memindainya akan melihat informasi berikut:")
            st.code(payload_preview(r["payload"]), language=None)
            st.download_button("📥 Unduh QR (.png)", r["qr"], f"{r['name']}.qr.png",
                               "image/png", use_container_width=True)
            st.caption("Agar mudah dipindai: pakai berkas PNG hasil unduhan, tempel atau cetak dengan sisi minimal "
                       "3 cm, jaga latar tetap putih, dan hindari lipatan atau pantulan cahaya.")
            st.caption("Catatan: QR ditempel setelah CV ditandatangani. Tanda tangan dihitung dari file "
                       "aslinya, jadi tempelkan QR pada salinan, lalu bagikan file asli untuk diverifikasi.")
        else:
            st.warning("Pustaka QR belum terpasang. Jalankan: pip install \"qrcode[pil]\"")

# ============================================================ TAB 3
def show_result(ok: bool):
    if ok:
        st.balloons()
        st.markdown(
            '<div class="result ok"><h3>✅ Dokumen asli dan valid</h3>'
            "<p>Tanda tangan cocok dengan isi dokumen dan kunci publik ini. "
            "Dokumen tidak berubah sejak ditandatangani.</p></div>", unsafe_allow_html=True)
    else:
        st.markdown(
            '<div class="result bad"><h3>❌ Verifikasi gagal</h3>'
            "<p>Tanda tangan tidak cocok. Kemungkinannya: isi dokumen sudah diubah, "
            "tanda tangan rusak, atau kunci publik bukan pasangan dari kunci yang dipakai "
            "menandatangani. Secara matematis ketiganya tidak bisa dibedakan.</p></div>",
            unsafe_allow_html=True)


with tab3:
    step(3, "Verifikasi keaslian")
    modes = ["File .sig", "QR code"] + (["Tautan dari QR"] if link_info else [])
    mode = st.radio("Tanda tangan diberikan lewat", modes, horizontal=True,
                    index=len(modes) - 1 if link_info else 0)
    vdoc = st.file_uploader("Dokumen yang diperiksa", key="v_doc")

    qr_info, sig_bytes = {}, None
    if mode == "File .sig":
        vsig = st.file_uploader("File tanda tangan (.sig)", type=["sig"], key="v_sig")
        sig_bytes = vsig.getvalue() if vsig else None
    elif mode == "Tautan dari QR":
        note("Data di bawah berasal dari tautan yang Anda buka (hasil memindai QR).")
        qr_info = link_info
        sig_bytes = show_qr_info(qr_info)
        if sig_bytes is None:
            vsig_l = st.file_uploader("File tanda tangan (.sig)", type=["sig"], key="v_sig_link")
            sig_bytes = vsig_l.getvalue() if vsig_l else None
    else:
        note("Unggah foto atau tangkapan layar QR code.")
        qimg = st.file_uploader("Gambar QR code", type=["png", "jpg", "jpeg"], key="v_qr")
        text = ""
        if qimg:
            if cv2 is None:
                st.warning("Pembaca QR belum terpasang. Jalankan: pip install opencv-python-headless")
            else:
                text = decode_qr(qimg.getvalue())
                if not text:
                    st.error("QR tidak terbaca. Pakai file PNG hasil unduhan, atau foto yang tegak, terang, dan tidak buram.")
        qr_info = parse_any(text) if text else {}
        if qr_info:
            sig_bytes = show_qr_info(qr_info)
            if sig_bytes is None:
                vsig_q = st.file_uploader("File tanda tangan (.sig), opsional untuk bukti kriptografis",
                                          type=["sig"], key="v_sig_qr")
                sig_bytes = vsig_q.getvalue() if vsig_q else None

    vpub = st.file_uploader("Kunci publik (.pem)", type=["pem"], key="v_pub")

    if mode != "File .sig" and qr_info and vdoc and sig_bytes is None:
        match = qr_info.get("Fingerprint") == sha3_hex(vdoc.getvalue())
        st.markdown(
            f'<div class="result {"ok" if match else "bad"}"><h3>'
            f'{"✅ Fingerprint cocok" if match else "❌ Fingerprint tidak cocok"}</h3>'
            "<p>QR ini tidak memuat tanda tangan, jadi hanya fingerprint yang dibandingkan. "
            "Ini belum bukti kriptografis: untuk itu butuh file .sig atau QR yang memuat tanda tangan.</p></div>",
            unsafe_allow_html=True)
    elif vdoc and sig_bytes and vpub:
        if st.button("Periksa keaslian", type="primary"):
            data = vdoc.getvalue()
            try:
                ok = verify_data(data, sig_bytes, vpub.getvalue())
            except Exception as e:
                st.error(f"File kunci publik tidak bisa dibaca. Pastikan formatnya PEM. ({e})")
            else:
                show_result(ok)
                st.caption("SHA3-256 dokumen yang diperiksa")
                st.markdown(f'<div class="mono">{sha3_hex(data)}</div>', unsafe_allow_html=True)
                if qr_info.get("Fingerprint"):
                    same = qr_info["Fingerprint"] == sha3_hex(data)
                    st.write(f"{'✅' if same else '⚠️'} Fingerprint di QR "
                             f"{'sama' if same else 'berbeda'} dengan hash dokumen ini.")
