"""
PDF Authenticator & Signer  -  RSA-PSS + SHA3-256
Jalankan:  streamlit run app.py
"""
import base64
import hashlib
import io
import json
import os
import time

import streamlit as st
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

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


# --- Enkripsi kunci privat: scrypt (memory-hard) + AES-256-GCM (terautentikasi) ---
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2**17, 8, 1   # ~128 MiB memori per percobaan tebak kata sandi
BEGIN = b"-----BEGIN ENCRYPTED SIGNING KEY-----"
END = b"-----END ENCRYPTED SIGNING KEY-----"


def _derive(password: bytes, salt: bytes, n: int, r: int, p: int) -> bytes:
    return Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(password)


def encrypt_private(pem_plain: bytes, password: bytes) -> bytes:
    salt, nonce = os.urandom(16), os.urandom(12)
    head = {"v": 1, "kdf": "scrypt", "n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P,
            "salt": base64.b64encode(salt).decode(), "nonce": base64.b64encode(nonce).decode(),
            "cipher": "AES-256-GCM"}
    aad = json.dumps(head, sort_keys=True).encode()   # header ikut diautentikasi
    ct = AESGCM(_derive(password, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)).encrypt(nonce, pem_plain, aad)
    head["ct"] = base64.b64encode(ct).decode()
    body = base64.encodebytes(json.dumps(head).encode())
    return BEGIN + b"\n" + body + END + b"\n"


def decrypt_private(blob: bytes, password: bytes) -> bytes:
    """ValueError kalau kata sandi salah atau file rusak/diubah."""
    try:
        body = blob.replace(BEGIN, b"").replace(END, b"")
        head = json.loads(base64.b64decode(body))
        ct = base64.b64decode(head.pop("ct"))
        aad = json.dumps(head, sort_keys=True).encode()
        key = _derive(password, base64.b64decode(head["salt"]), head["n"], head["r"], head["p"])
        return AESGCM(key).decrypt(base64.b64decode(head["nonce"]), ct, aad)
    except Exception as e:
        raise ValueError("Kata sandi salah atau file kunci rusak.") from e


def generate_keys(bits: int, password: bytes | None = None):
    priv = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    priv_pem = priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption())
    if password:
        priv_pem = encrypt_private(priv_pem, password)
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return priv_pem, pub_pem


def is_encrypted(priv_pem: bytes) -> bool:
    return priv_pem.strip().startswith(BEGIN)


def sign_data(data: bytes, priv_pem: bytes, password: bytes | None = None) -> bytes:
    if is_encrypted(priv_pem):
        if not password:
            raise TypeError("kunci terenkripsi, kata sandi diperlukan")
        priv_pem = decrypt_private(priv_pem, password)
    key = serialization.load_pem_private_key(priv_pem, password=None)
    return key.sign(data, _pss(), HASH)


def key_fingerprint(pub_pem: bytes) -> str:
    """SHA3-256 dari kunci publik (DER). Pengenal kunci yang stabil untuk jangka panjang."""
    der = serialization.load_pem_public_key(pub_pem).public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha3_256(der).hexdigest()


def password_problem(pw: str) -> str | None:
    """None kalau kata sandi cukup kuat; selain itu alasan penolakannya."""
    if len(pw) < 12:
        return "Minimal 12 karakter."
    classes = sum([any(c.islower() for c in pw), any(c.isupper() for c in pw),
                   any(c.isdigit() for c in pw), any(not c.isalnum() for c in pw)])
    if len(pw) < 16 and classes < 3:
        return "Pakai minimal 16 karakter (frasa sandi), atau kombinasikan huruf besar, kecil, angka, dan simbol."
    if len(set(pw)) < 6:
        return "Terlalu banyak karakter yang sama."
    return None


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


def make_qr_png(payload: str) -> bytes:
    level = ERROR_CORRECT_M if len(payload) < 500 else ERROR_CORRECT_L
    qr = qrcode.QRCode(error_correction=level, box_size=8, border=4)
    qr.add_data(payload)
    qr.make(fit=True)
    buf = io.BytesIO()
    qr.make_image(fill_color="black", back_color="white").save(buf, format="PNG")
    return buf.getvalue()


def decode_qr(image_bytes: bytes) -> str:
    """Kembalikan teks di dalam QR, atau string kosong kalau tidak terbaca."""
    img = cv2.imdecode(np.frombuffer(image_bytes, np.uint8), cv2.IMREAD_COLOR)
    if img is None:
        return ""
    text, _, _ = cv2.QRCodeDetector().detectAndDecode(img)
    return text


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


tab1, tab2, tab3, tab4 = st.tabs(["🔑 Kunci", "✍️ Tanda Tangan", "🔍 Verifikasi", "📊 Eksperimen"])

# ============================================================ TAB 1
with tab1:
    step(1, "Buat pasangan kunci RSA")
    note("<b>Kunci privat</b> dipakai untuk menandatangani dan <b>dienkripsi dengan kata sandi</b> "
         "(scrypt yang boros memori + AES-256-GCM) agar aman disimpan jangka panjang. "
         "<b>Kunci publik</b> boleh dibagikan agar orang lain bisa memverifikasi.")
    bits = st.select_slider("Ukuran kunci (bit)", options=[2048, 3072, 4096], value=3072,
                            help="3072-bit direkomendasikan untuk pemakaian jangka panjang.")
    pw1 = st.text_input("Kata sandi kunci privat", type="password",
                        help="Simpan di pengelola kata sandi. Jika hilang, kunci tidak bisa dipulihkan.")
    pw2 = st.text_input("Ulangi kata sandi", type="password")
    problem = password_problem(pw1) if pw1 else None
    if pw1 and problem:
        st.warning(problem)
    elif pw1 and pw1 != pw2 and pw2:
        st.warning("Kedua kata sandi belum sama.")

    ready = bool(pw1) and not problem and pw1 == pw2
    if st.button("Buat kunci baru", type="primary", disabled=not ready):
        with st.spinner("Membuat dan mengenkripsi kunci..."):
            t = time.perf_counter()
            priv_pem, pub_pem = generate_keys(bits, pw1.encode())
            st.session_state.update(priv=priv_pem, pub=pub_pem, key_bits=bits,
                                    key_time=time.perf_counter() - t,
                                    key_fp=key_fingerprint(pub_pem))

    if "priv" in st.session_state:
        st.success(f"Kunci {st.session_state['key_bits']}-bit siap dan terenkripsi "
                   f"({st.session_state['key_time']:.2f} detik).")
        st.caption("Fingerprint kunci publik (SHA3-256), pengenal kunci ini")
        st.markdown(f'<div class="mono">{st.session_state["key_fp"]}</div>', unsafe_allow_html=True)
        c1, c2 = st.columns(2)
        c1.download_button("📥 Kunci privat terenkripsi (.pem)", st.session_state["priv"],
                           "private_key.pem", "application/x-pem-file", use_container_width=True)
        c2.download_button("📥 Kunci publik (.pem)", st.session_state["pub"],
                           "public_key.pem", "application/x-pem-file", use_container_width=True)
        with st.expander("Tips penyimpanan jangka panjang"):
            st.markdown(
                "- Simpan **kata sandi** di pengelola kata sandi, terpisah dari file kunci.\n"
                "- Buat **cadangan** `private_key.pem` di dua tempat (misalnya flashdisk dan penyimpanan terenkripsi).\n"
                "- Catat **fingerprint** di atas, lalu bagikan lewat jalur terpisah agar orang lain bisa memastikan "
                "kunci publik Anda asli.\n"
                "- Ganti kunci secara berkala (misalnya tiap 2 sampai 3 tahun) dan segera jika curiga bocor.\n"
                "- Jangan simpan kunci di folder yang tersinkron ke cloud tanpa perlindungan lain.")

# ============================================================ TAB 2
with tab2:
    step(2, "Tandatangani dokumen")
    note("Yang ditandatangani adalah <b>hash SHA3-256</b> dari isi file. "
         "Hasilnya berupa file <code>.sig</code> dan <b>QR code</b> yang bisa ditempel di CV.")
    signer = st.text_input("Nama penanda tangan", placeholder="Contoh: Varelino")
    doc = st.file_uploader("Dokumen biodata (PDF atau file apa pun)", key="sign_doc")
    pk = st.file_uploader("Kunci privat (.pem)", type=["pem"], key="sign_key")
    sign_pw = st.text_input("Kata sandi kunci privat", type="password", key="sign_pw",
                            help="Wajib jika kunci terenkripsi.")
    with_sig = st.checkbox("Sertakan tanda tangan di dalam QR (QR bisa diverifikasi mandiri)", value=True,
                           help="Kalau dimatikan, QR lebih sederhana dan mudah dipindai, "
                                "tetapi hanya memuat fingerprint.")

    if doc and pk:
        data, key_bytes = doc.getvalue(), pk.getvalue()
        if st.button("Tandatangani sekarang", type="primary"):
            try:
                t = time.perf_counter()
                sig = sign_data(data, key_bytes, sign_pw.encode() or None)
                ms = (time.perf_counter() - t) * 1000
                digest = sha3_hex(data)
                payload = build_payload(signer.strip() or "Tanpa nama", digest, sig if with_sig else None)
                st.session_state["sig_result"] = dict(
                    sig=sig, name=doc.name, ms=ms, digest=digest, size=len(data), payload=payload,
                    qr=make_qr_png(payload) if qrcode else None)
            except TypeError:
                st.session_state.pop("sig_result", None)
                st.error("Kunci ini terenkripsi. Isi kata sandi kunci privat.")
            except ValueError:
                st.session_state.pop("sig_result", None)
                st.error("Kata sandi salah, atau file bukan kunci privat yang valid.")
            except Exception as e:
                st.session_state.pop("sig_result", None)
                st.error(f"Gagal menandatangani. ({e})")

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
            qc1, qc2 = st.columns([1, 1.3])
            qc1.image(r["qr"], width=240)
            with qc2:
                st.markdown("Tempel QR ini di CV (misalnya di pojok bawah). "
                            "Siapa pun yang memindainya akan melihat informasi berikut:")
                st.code(r["payload"].split("Signature:")[0].strip(), language=None)
                st.download_button("📥 Unduh QR (.png)", r["qr"], f"{r['name']}.qr.png",
                                   "image/png", use_container_width=True)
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
    mode = st.radio("Tanda tangan diberikan lewat", ["File .sig", "QR code"], horizontal=True)
    vdoc = st.file_uploader("Dokumen yang diperiksa", key="v_doc")

    qr_info, sig_bytes = {}, None
    if mode == "File .sig":
        vsig = st.file_uploader("File tanda tangan (.sig)", type=["sig"], key="v_sig")
        sig_bytes = vsig.getvalue() if vsig else None
    else:
        note("Unggah foto atau tangkapan layar QR, atau tempel teks hasil pindaian.")
        qimg = st.file_uploader("Gambar QR code", type=["png", "jpg", "jpeg"], key="v_qr")
        qtext = st.text_area("atau tempel teks QR", height=110, key="v_qrtext")
        text = ""
        if qimg:
            if cv2 is None:
                st.warning("Pembaca QR belum terpasang. Jalankan: pip install opencv-python-headless")
            else:
                text = decode_qr(qimg.getvalue())
                if not text:
                    st.error("QR tidak terbaca. Coba gambar yang lebih jelas atau tempel teksnya.")
        text = text or qtext
        qr_info = parse_payload(text) if text else {}
        if qr_info:
            st.markdown("**Isi QR**")
            for label in ("Status", "Signer", "Algoritma", "Fingerprint"):
                if label in qr_info:
                    st.markdown(f"- **{label}:** `{qr_info[label]}`")
            if "Signature" in qr_info:
                try:
                    sig_bytes = base64.b64decode(qr_info["Signature"])
                except Exception:
                    st.error("Bagian Signature di QR rusak.")

    vpub = st.file_uploader("Kunci publik (.pem)", type=["pem"], key="v_pub")

    if mode == "QR code" and qr_info and vdoc and "Signature" not in qr_info:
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

# ============================================================ TAB 4
with tab4:
    step(4, "Eksperimen dan analisis")
    note("Mengukur kinerja RSA-PSS pada berbagai ukuran kunci, dan menguji bahwa "
         "perubahan 1 bit pada dokumen atau tanda tangan selalu ditolak.")
    sizes = st.multiselect("Ukuran kunci yang diuji", [1024, 2048, 3072, 4096], default=[1024, 2048])
    reps = st.slider("Pengulangan per ukuran (sign/verify)", 3, 30, 10)

    if st.button("Jalankan eksperimen", type="primary") and sizes:
        msg = b"BIODATA / CV\nNama: Contoh\nNIM: 0000000000\n"
        rows, prog = [], st.progress(0.0, text="Memulai...")
        for i, b in enumerate(sorted(sizes)):
            prog.progress(i / len(sizes), text=f"Menguji kunci {b}-bit...")
            t = time.perf_counter(); pr, pu = generate_keys(b); tk = time.perf_counter() - t
            t = time.perf_counter()
            for _ in range(reps): sig = sign_data(msg, pr)
            ts = (time.perf_counter() - t) / reps * 1000
            t = time.perf_counter()
            for _ in range(reps): verify_data(msg, sig, pu)
            tv = (time.perf_counter() - t) / reps * 1000
            rows.append({"Kunci (bit)": b, "Keygen (s)": round(tk, 2), "Sign (ms)": round(ts, 2),
                         "Verify (ms)": round(tv, 3), "Tanda tangan (B)": len(sig)})
        prog.empty()
        st.session_state["exp_rows"] = rows
        pr, pu = generate_keys(2048)
        sig = sign_data(msg, pr)
        bad_sig = bytes(sig[:-1]) + bytes([sig[-1] ^ 1])
        _, pu2 = generate_keys(2048)
        st.session_state["exp_sec"] = [
            ("Dokumen asli", verify_data(msg, sig, pu), True),
            ("Dokumen diubah 1 bit", verify_data(bytes([msg[0] ^ 1]) + msg[1:], sig, pu), False),
            ("Tanda tangan diubah 1 bit", verify_data(msg, bad_sig, pu), False),
            ("Kunci publik orang lain", verify_data(msg, sig, pu2), False),
            ("Dua tanda tangan dokumen sama identik?", sign_data(msg, pr) == sign_data(msg, pr), False),
        ]

    if "exp_rows" in st.session_state:
        st.subheader("Kinerja per ukuran kunci")
        st.dataframe(st.session_state["exp_rows"], hide_index=True, use_container_width=True)
        import pandas as pd
        df = pd.DataFrame(st.session_state["exp_rows"]).set_index("Kunci (bit)")[["Sign (ms)", "Verify (ms)"]]
        st.bar_chart(df, use_container_width=True)
        st.caption("Verifikasi jauh lebih cepat dari penandatanganan karena eksponen publik e = 65537 kecil.")

        st.subheader("Uji keamanan (kunci 2048-bit)")
        for label, got, expected in st.session_state["exp_sec"]:
            good = got == expected
            st.write(f"{'✅' if good else '⚠️'} **{label}** → `{got}`")
        st.caption("Dua tanda tangan untuk dokumen yang sama berbeda karena salt acak (sifat probabilistik PSS), "
                   "tetapi keduanya valid.")
