import streamlit as st
import hashlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
import os

st.set_page_config(page_title="Crypto-Command Suite", layout="centered")
st.title("🔐 Cryptographic Algorithms Implementation Suite")
st.write("A practical workspace exploring symmetric encryption, asymmetric encryption, and cryptographic hashing.")

# --- NAVIGATION ---
menu = ["SHA-256 Hashing", "AES Symmetric Encryption", "RSA Asymmetric Encryption"]
choice = st.sidebar.selectbox("Select Crypto Algorithm", menu)

# ==========================================
# 1. SHA-256 HASHING
# ==========================================
if choice == "SHA-256 Hashing":
    st.header("⏳ SHA-256 Data Integrity Hashing")
    st.write("Hashing is a one-way function that generates a fixed-size fingerprint of data. Used extensively for verifying data integrity and password storage.")
    
    input_text = st.text_area("Enter Text to Hash", "Secure this data string.")
    
    if st.button("Generate Hash"):
        # Calculate SHA-256 hash using hashlib
        hash_object = hashlib.sha256(input_text.encode())
        hex_dig = hash_object.hexdigest()
        
        st.success("Hash generated successfully!")
        st.code(f"SHA-256 Output Hash:\n{hex_dig}", language="text")

# ==========================================
# 2. AES SYMMETRIC ENCRYPTION
# ==========================================
elif choice == "AES Symmetric Encryption":
    st.header("🔑 AES-256 Symmetric Encryption (GCM Mode)")
    st.write("Symmetric encryption uses the *same secret key* for both encryption and decryption. AES-256 GCM provides high speed and authenticated data integrity.")
    
    secret_message = st.text_input("Plaintext Message", "Top Secret Intel")
    
    # Initialize or load an encryption key in session state
    if 'aes_key' not in st.session_state:
        st.session_state.aes_key = os.urandom(32) # Generate secure 256-bit key
        st.session_state.aes_nonce = os.urandom(12) # GCM mode requires a unique nonce
        
    st.info(f"Generated Session Secret Key (Hex): {st.session_state.aes_key.hex()[:16]}...")

    if st.button("Encrypt Message"):
        # Setup cipher architecture
        aes_cipher = Cipher(algorithms.AES(st.session_state.aes_key), modes.GCM(st.session_state.aes_nonce))
        encryptor = aes_cipher.encryptor()
        
        # Execute encryption
        ciphertext = encryptor.update(secret_message.encode()) + encryptor.finalize()
        auth_tag = encryptor.tag
        
        st.session_state.ciphertext = ciphertext
        st.session_state.auth_tag = auth_tag
        
        st.success("Encryption complete!")
        st.code(f"Ciphertext (Hex):\n{ciphertext.hex()}", language="text")

    if 'ciphertext' in st.session_state:
        if st.button("Decrypt Message"):
            try:
                # Setup matching cipher state for decryption
                aes_cipher = Cipher(algorithms.AES(st.session_state.aes_key), modes.GCM(st.session_state.aes_nonce, st.session_state.auth_tag))
                decryptor = aes_cipher.decryptor()
                
                # Execute decryption
                decrypted_bytes = decryptor.update(st.session_state.ciphertext) + decryptor.finalize()
                
                st.success("Decryption successful!")
                st.markdown(f"**Recovered Plaintext:** `{decrypted_bytes.decode()}`")
            except Exception as e:
                st.error(f"Decryption failed: Integrity check mismatch.")

# ==========================================
# 3. RSA ASYMMETRIC ENCRYPTION
# ==========================================
elif choice == "RSA Asymmetric Encryption":
    st.header("🔑 RSA Asymmetric Keypair Workspace")
    st.write("Asymmetric encryption utilizes a math-linked key pair: a **Public Key** to encrypt data, and a separate, secret **Private Key** to decrypt it.")

    if 'rsa_private_key' not in st.session_state:
        # Generate clean 2048-bit RSA key pair
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        st.session_state.rsa_private_key = private_key
        st.session_state.rsa_public_key = private_key.public_key()
        
    st.info("Secure 2048-bit RSA Public/Private Keypair initialized for this session.")

    rsa_message = st.text_input("Enter Data for Public Key Encryption", "Confidential Transmission Data")

    if st.button("Encrypt with Public Key"):
        # Encrypt data using the Public Key
        encrypted_data = st.session_state.rsa_public_key.encrypt(
            rsa_message.encode(),
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        st.session_state.rsa_ciphertext = encrypted_data
        st.success("Data secured via asymmetric public key distribution.")
        st.code(f"RSA Ciphertext Output (Hex):\n{encrypted_data.hex()[:128]}...", language="text")

    if 'rsa_ciphertext' in st.session_state:
        if st.button("Decrypt with Private Key"):
            # Decrypt data using the Private Key
            decrypted_data = st.session_state.rsa_private_key.decrypt(
                st.session_state.rsa_ciphertext,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            st.success("Private Key authentication passed.")
            st.markdown(f"**Decrypted String Data:** `{decrypted_data.decode()}`")
