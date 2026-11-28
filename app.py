import streamlit as st
import os
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature

import ipywidgets as widgets
from IPython.display import display, HTML, clear_output
import os
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization

# --- 1. SECURE KEY MANAGEMENT IN MEMORY ---
try:
    _local_priv_key
except NameError:
    _local_priv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    _local_pub_key = _local_priv_key.public_key()

# --- RENDER PREMIUM EMERALD HEADER ---
display(HTML("""
<div style="background: linear-gradient(135deg, #1b5e20 0%, #2e7d32 100%); padding: 25px; border-radius: 12px; text-align: center; color: white; font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; box-shadow: 0 8px 16px rgba(0,0,0,0.1); margin-bottom: 25px;">
    <h2 style="margin: 0; font-size: 26px; font-weight: 700;">🔒 Secure PDF Authenticator & Signer (Local)</h2>
    <p style="margin: 6px 0 0 0; font-size: 14px; color: #a5d6a7; font-weight: 300;">
        Sistem Penjamin Keaslian Dokumen Mandiri (Kriptografi RSA-PSS & SHA3-256)
    </p>
</div>
"""))

# --- PREMIUM STYLE WIDGETS ---
uploader = widgets.FileUpload(
    accept='.pdf',
    multiple=False,
    description='📂 Unggah File PDF',
    style={'button_color': '#2e7d32'},
    layout=widgets.Layout(width='98%', height='45px')
)

btn_pdf_sign = widgets.Button(
    description='✍️ Tandatangani PDF',
    style={'button_color': '#1b5e20', 'text_color': 'white'},
    layout=widgets.Layout(width='48%', height='40px', margin='10px 1% 10px 0')
)

btn_pdf_verify = widgets.Button(
    description='🔍 Verifikasi Keaslian',
    style={'button_color': '#1565c0', 'text_color': 'white'},
    layout=widgets.Layout(width='48%', height='40px', margin='10px 0 10px 1%')
)

output_web_box = widgets.Output(
    layout=widgets.Layout(
        border='1px solid #e2e8f0',
        padding='20px',
        border_radius='12px',
        min_height='140px',
        background_color='#f8fafc'
    )
)

saved_pdf_path = "biodata_terunggah.pdf"
saved_sig_path = "biodata_signature.sig"

def dapatkan_konten_dan_nama_file():
    if not uploader.value:
        return None, None
    try:
        if isinstance(uploader.value, (list, tuple)):
            file_info = uploader.value[0]
            return file_info['content'], file_info['name']
        elif isinstance(uploader.value, dict):
            first_key = list(uploader.value.keys())[0]
            file_info = uploader.value[first_key]
            if 'content' in file_info:
                return file_info['content'], first_key
            else:
                return file_info['metadata']['content'], first_key
    except Exception as e:
        print(f"Error: {e}")
    return None, None

# --- BUTTON ACTION HANDLERS ---
def on_pdf_sign_clicked(b):
    with output_web_box:
        clear_output()
        file_content, file_name = dapatkan_konten_dan_nama_file()
        if file_content is None:
            display(HTML("<p style='color: #dc2626; font-weight: bold; font-family: sans-serif;'>☐ Kesalahan: Silakan unggah file PDF terlebih dahulu!</p>"))
            return

        with open(saved_pdf_path, "wb") as f:
            f.write(bytes(file_content))

        with open(saved_pdf_path, "rb") as f:
            data_to_sign = f.read()

        signature = _local_priv_key.sign(
            data_to_sign,
            padding.PSS(mgf=padding.MGF1(hashes.SHA3_256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA3_256()
        )

        with open(saved_sig_path, "wb") as f:
            f.write(signature)

        success_html = "<div style='background-color: #e8f5e9; border-left: 6px solid #2e7d32; padding: 20px; border-radius: 8px; font-family: sans-serif;'>"
        success_html += "<h4 style='color: #1b5e20; margin: 0 0 5px 0; font-weight: 700;'>✨ PDF Berhasil Ditandatangani!</h4>"
        success_html += "<p style='color: #333; margin: 0 0 10px 0; font-size: 14px;'>File <b>'" + str(file_name) + "'</b> telah sukses diverifikasi & ditandatangani menggunakan standar aman RSA-PSS.</p>"
        success_html += "<p style='color: #555; font-size: 12px; margin: 0; line-height: 1.5;'>"
        success_html += "📍 File disimpan sementara ke runtime: <code>" + saved_pdf_path + "</code><br>"
        success_html += "🔑 Kunci tanda tangan di memori berhasil mengamankan file!"
        success_html += "</p></div>"
        display(HTML(success_html))

def on_pdf_verify_clicked(b):
    with output_web_box:
        clear_output()
        if not os.path.exists(saved_pdf_path) or not os.path.exists(saved_sig_path):
            display(HTML("<p style='color: #dc2626; font-weight: bold; font-family: sans-serif;'>☐ Kesalahan: Tanda tangan belum dibuat. Silakan klik Tandatangani PDF terlebih dahulu!</p>"))
            return

        file_content, file_name = dapatkan_konten_dan_nama_file()
        if file_content is None:
            display(HTML("<p style='color: #dc2626; font-weight: bold; font-family: sans-serif;'>☐ Kesalahan: Silakan unggah file PDF yang ingin Anda verifikasi!</p>"))
            return

        temp_verify_path = "temp_verifikasi.pdf"
        with open(temp_verify_path, "wb") as f:
            f.write(bytes(file_content))

        with open(temp_verify_path, "rb") as f:
            data_to_verify = f.read()
        with open(saved_sig_path, "rb") as f:
            signature_to_verify = f.read()

        try:
            _local_pub_key.verify(
                signature_to_verify,
                data_to_verify,
                padding.PSS(mgf=padding.MGF1(hashes.SHA3_256()), salt_length=padding.PSS.MAX_LENGTH),
                hashes.SHA3_256()
            )
            is_valid = True
        except Exception:
            is_valid = False

        if os.path.exists(temp_verify_path):
            os.remove(temp_verify_path)

        if is_valid:
            res_html = "<div style='background-color: #d4edda; border-left: 6px solid #28a745; padding: 20px; border-radius: 8px; font-family: sans-serif;'>"
            res_html += "<h4 style='color: #155724; margin: 0 0 5px 0; font-weight: 700;'>✔ DOKUMEN ASLI & VALID</h4>"
            res_html += "<p style='color: #155724; margin: 0; font-size: 14px;'><b>Sukses!</b> Dokumen biodata <b>'" + str(file_name) + "'</b> terbukti asli 100% dan tidak mengalami modifikasi apa pun sejak ditandatangani.</p></div>"
        else:
            res_html = "<div style='background-color: #f8d7da; border-left: 6px solid #dc3545; padding: 20px; border-radius: 8px; font-family: sans-serif;'>"
            res_html += "<h4 style='color: #721c24; margin: 0 0 5px 0; font-weight: 700;'>✖ VERIFIKASI GAGAL (MODIFIKASI TERDETEKSI)</h4>"
            res_html += "<p style='color: #721c24; margin: 0; font-size: 14px;'><b>Peringatan Keamanan!</b> Isi dokumen <b>'" + str(file_name) + "'</b> tidak cocok dengan tanda tangan digital terdaftar! Dokumen mungkin telah dimanipulasi.</p></div>"
        display(HTML(res_html))

btn_pdf_sign.on_click(on_pdf_sign_clicked)
btn_pdf_verify.on_click(on_pdf_verify_clicked)

# --- DASHBOARD LAYOUT ---
display(widgets.VBox([
    widgets.HTML("<p style='font-family: sans-serif; margin-bottom: 5px; color: #475569;'><b>Langkah 1:</b> Pilih file PDF biodata Anda.</p>"),
    uploader,
    widgets.HTML("<p style='font-family: sans-serif; margin-top: 15px; margin-bottom: 5px; color: #475569;'><b>Langkah 2:</b> Pilih tindakan berikut.</p>"),
    widgets.HBox([btn_pdf_sign, btn_pdf_verify]),
    widgets.HTML("<p style='font-family: sans-serif; margin-top: 15px; margin-bottom: 5px; color: #475569;'><b>Status Keamanan Dokumen:</b></p>"),
    output_web_box
]))
