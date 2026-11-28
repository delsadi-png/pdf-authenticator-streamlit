import streamlit as st
import os
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature

st.set_page_config(page_title="PDF Authenticator & Signer", page_icon="🔒", layout="centered")

# --- FUNGSI KRIPTOGRAFI ---
def generate_keys_bytes(key_size=2048):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    public_key = private_key.public_key()
    
    priv_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    pub_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return priv_bytes, pub_bytes

def sign_data(data, private_key_bytes, hash_algo=hashes.SHA3_256()):
    private_key = serialization.load_pem_private_key(private_key_bytes, password=None)
    signature = private_key.sign(
        data,
        padding.PSS(mgf=padding.MGF1(hash_algo), salt_length=padding.PSS.MAX_LENGTH),
        hash_algo
    )
    return signature

def verify_data(data, signature, public_key_bytes, hash_algo=hashes.SHA3_256()):
    try:
        public_key = serialization.load_pem_public_key(public_key_bytes)
        public_key.verify(
            signature,
            data,
            padding.PSS(mgf=padding.MGF1(hash_algo), salt_length=padding.PSS.MAX_LENGTH),
            hash_algo
        )
        return True
    except Exception:
        return False

# --- UI STREAMLIT ---
st.markdown(""""
<div style="background-color: #2e7d32; padding: 20px; border-radius: 10px; text-align: center; color: white; margin-bottom: 25px;">
    <h1 style="margin: 0; font-size: 28px;">📄 PDF Authenticator & Signer</h1>
    <p style="margin: 5px 0 0 0; font-size: 15px; color: #e8f5e9;">Aplikasi Web Mandiri Keamanan Biodata (RSA-PSS & SHA3-256)</p>
</div>
""" , unsafe_allow_html=True)

tab1, tab2, tab3 = st.tabs(["🔑 Generate Keys", "✍️ Sign PDF", "🔍 Verify PDF"])

# TAB 1: GENERATE KEYS
with tab1:
    st.header("Pembangkitan Pasangan Kunci RSA")
    st.write("Gunakan menu ini untuk membuat Kunci Privat (untuk tanda tangan) dan Kunci Publik (untuk verifikasi).")
    key_size = st.selectbox("Ukuran Kunci (Bits)", [2048, 3072, 4096], index=0)
    
    if st.button("Buat Kunci Baru"):
        priv_b, pub_b = generate_keys_bytes(key_size)
        st.session_state['priv_key'] = priv_b
        st.session_state['pub_key'] = pub_b
        st.success("Pasangan kunci berhasil dibuat!")

    if 'priv_key' in st.session_state:
        st.download_button("📥 Unduh Kunci Privat (private_key.pem)", st.session_state['priv_key'], "private_key.pem", "application/x-pem-file")
        st.download_button("📥 Unduh Kunci Publik (public_key.pem)", st.session_state['pub_key'], "public_key.pem", "application/x-pem-file")

# TAB 2: SIGN PDF
with tab2:
    st.header("Penandatanganan Dokumen PDF")
    uploaded_pdf = st.file_uploader("Unggah file PDF Biodata Anda", type=["pdf"], key="sign_uploader")
    uploaded_priv_key = st.file_uploader("Unggah Kunci Privat Anda (.pem)", type=["pem"])

    if uploaded_pdf and uploaded_priv_key:
        pdf_bytes = uploaded_pdf.read()
        priv_key_bytes = uploaded_priv_key.read()
        
        if st.button("Proses Tanda Tangan Digital"):
            try:
                signature = sign_data(pdf_bytes, priv_key_bytes)
                st.success("Tanda tangan berhasil dibuat!")
                st.download_button("📥 Unduh Signature File (.sig)", signature, f"{uploaded_pdf.name}.sig", "application/octet-stream")
            except Exception as e:
                st.error(f"Gagal menandatangani: {str(e)}. Pastikan file Kunci Privat benar.")

# TAB 3: VERIFY PDF
with tab3:
    st.header("Verifikasi Keaslian & Deteksi Modifikasi")
    verify_pdf = st.file_uploader("Unggah file PDF yang ingin diverifikasi", type=["pdf"], key="verify_uploader")
    verify_sig = st.file_uploader("Unggah file Signature (.sig)", type=["sig"])
    verify_pub_key = st.file_uploader("Unggah Kunci Publik Pengirim (.pem)", type=["pem"], key="verify_pub")

    if verify_pdf and verify_sig and verify_pub_key:
        pdf_bytes = verify_pdf.read()
        sig_bytes = verify_sig.read()
        pub_key_bytes = verify_pub_key.read()
        
        if st.button("Mulai Verifikasi Keaslian"):
            is_valid = verify_data(pdf_bytes, sig_bytes, pub_key_bytes)
            if is_valid:
                st.balloons()
                st.markdown("""
                <div style="background-color: #d4edda; border-left: 5px solid #28a745; padding: 15px; border-radius: 4px;">
                    <h4 style="color: #155724; margin: 0 0 5px 0;">🟢 DOKUMEN ASLI & VALID</h4>
                    <p style="color: #155724; margin: 0; font-size: 14px;">
                        Verifikasi Sukses! Dokumen biodata ini terbukti otentik dan belum mengalami modifikasi apa pun.
                    </p>
                </div>
                """, unsafe_allow_html=True)
            else:
                st.markdown("""
                <div style="background-color: #f8d7da; border-left: 5px solid #dc3545; padding: 15px; border-radius: 4px;">
                    <h4 style="color: #721c24; margin: 0 0 5px 0;">🔴 VERIFIKASI GAGAL (MODIFIKASI TERDETEKSI!)</h4>
                    <p style="color: #721c24; margin: 0; font-size: 14px;">
                        Peringatan: Tanda tangan tidak valid atau dokumen telah mengalami perubahan setelah ditandatangani.
                    </p>
                </div>
                """, unsafe_allow_html=True)
