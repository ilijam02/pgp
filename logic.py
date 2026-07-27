import base64
import hashlib
import os
import sqlite3
import time
import zlib
from os import write

from cryptography.hazmat.decrepit.ciphers import algorithms as decrepit_algorithms
from cryptography.hazmat.primitives import hashes, padding as sym_padding, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding, utils
from cryptography.hazmat.primitives.ciphers import algorithms, Cipher, modes
from datetime import datetime

DATABASE = "keys.db"
PU_EXPONENT = 65537
users = ("A", "B")
user_index = 0
user = "A"


def init_db():
    global users
    connection = sqlite3.connect(DATABASE)
    cursor = connection.cursor()

    for u in users:
        cursor.execute(f'''
        CREATE TABLE IF NOT EXISTS pu_ring_{u}(
            timestamp INTEGER NOT NULL,
            keyID TEXT PRIMARY KEY,
            publicKey BLOB NOT NULL,
            userID TEXT NOT NULL
        )
        ''')
        cursor.execute(f'''
        CREATE TABLE IF NOT EXISTS pr_ring_{u}(
            timestamp INTEGER NOT NULL,
            keyID TEXT PRIMARY KEY,
            publicKey BLOB NOT NULL,
            encPrivateKey BLOB NOT NULL,
            userID TEXT NOT NULL
        )
        ''')

    connection.commit()
    connection.close()


def store_key(name, email, pu, pr):
    timestamp = int(time.time())
    keyID = f"{pu.public_numbers().n & 0xFFFFFFFFFFFFFFFF:016X}"
    publicKey = pu.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    userID = f"{email} <{name}>"

    global user
    with sqlite3.connect(DATABASE) as connection:
        cursor = connection.cursor()
        if pr:
            cursor.execute(
                f"INSERT INTO pr_ring_{user} (timestamp, keyID, publicKey, encPrivateKey, userID) VALUES (?, ?, ?, ?, ?)",
                (timestamp, keyID, publicKey, pr, userID)
            )
        else:
            cursor.execute(
                f"INSERT INTO pu_ring_{user} (timestamp, keyID, publicKey, userID) VALUES (?, ?, ?, ?)",
                (timestamp, keyID, publicKey, userID)
            )


def get_all_private_keys():
    connection = sqlite3.connect(DATABASE)
    cursor = connection.cursor()
    cursor.execute(f"SELECT userID, keyID, timestamp FROM pr_ring_{user} ORDER BY userID")
    keys = cursor.fetchall()
    connection.close()
    return keys


def get_all_public_keys():
    connection = sqlite3.connect(DATABASE)
    cursor = connection.cursor()
    cursor.execute(f"SELECT userID, keyID, timestamp FROM pu_ring_{user} ORDER BY userID")
    keys = cursor.fetchall()
    connection.close()
    return keys


def get_pr(keyID):
    connection = sqlite3.connect(DATABASE)
    cursor = connection.cursor()
    cursor.execute(f"SELECT encPrivateKey FROM pr_ring_{user} WHERE keyID = ?", (keyID,))
    row = cursor.fetchone()
    connection.close()
    if not row:
        return None
    return row[0]


def get_pu_from_pr_ring(keyID):
    connection = sqlite3.connect(DATABASE)
    cursor = connection.cursor()
    cursor.execute(f"SELECT publicKey FROM pr_ring_{user} WHERE keyID = ?", (keyID,))
    row = cursor.fetchone()
    connection.close()
    if not row:
        return None
    return serialization.load_der_public_key(row[0])


def get_pr_info(keyID):
    connection = sqlite3.connect(DATABASE)
    cursor = connection.cursor()
    cursor.execute(f"SELECT userID FROM pr_ring_{user} WHERE keyID = ?", (keyID,))
    row = cursor.fetchone()
    connection.close()
    if not row:
        return None
    return row[0]


def get_pu(keyID):
    connection = sqlite3.connect(DATABASE)
    cursor = connection.cursor()
    cursor.execute(f"SELECT publicKey FROM pu_ring_{user} WHERE keyID = ?", (keyID,))
    row = cursor.fetchone()
    connection.close()
    if not row:
        return None
    return serialization.load_der_public_key(row[0])


def get_pu_info(keyID):
    connection = sqlite3.connect(DATABASE)
    cursor = connection.cursor()
    cursor.execute(f"SELECT userID FROM pu_ring_{user} WHERE keyID = ?", (keyID,))
    row = cursor.fetchone()
    connection.close()
    if not row:
        return None
    return row[0]


def export_pu(keyId, destination, from_private_ring):
    try:
        if from_private_ring:
            public_key = get_pu_from_pr_ring(keyId)
        else:
            public_key = get_pu(keyId)
        if not public_key:
            return False, f"Key {keyId} not found"

        pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

        with open(destination, "wb") as f:
            f.write(pem)
        return True, None
    except Exception as e:
        return False, f"Error during public key exporting:\n{e}"


def export_key_pair(keyId, password, destination):
    try:
        encrypted_pr = get_pr(keyId)
        if not encrypted_pr:
            return False, f"Key {keyId} not found"
        private_key = pr_decrypt(encrypted_pr, password)
        public_key = private_key.public_key()

        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(password.encode("utf-8"))
        )

        with open(destination, "wb") as f:
            f.write(public_pem)
            f.write(b"\n")
            f.write(private_pem)
        return True, None
    except Exception as e:
        return False, f"Error during key pair exporting:\n{e}"


def import_key(name, email, password, pem):
    if b"BEGIN ENCRYPTED PRIVATE KEY" not in pem:
        public_key = serialization.load_pem_public_key(pem)
        keyId = f"{public_key.public_numbers().n & 0xFFFFFFFFFFFFFFFF:016X}"
        if public_exists(keyId):
            return "Public key already exists"
        else:
            store_key(name, email, public_key, None)
    else:
        pem_sep = pem.index(b"-----END PUBLIC KEY-----") + len(b"-----END PUBLIC KEY-----")
        public_pem = pem[:pem_sep]
        private_pem = pem[pem_sep:].strip()
        public_key = serialization.load_pem_public_key(public_pem)
        private_key = serialization.load_pem_private_key(private_pem, password=password.encode("utf-8"))
        encrypted_pr = pr_encrypt(private_key, password)

        keyId = f"{public_key.public_numbers().n & 0xFFFFFFFFFFFFFFFF:016X}"
        pu_exists = public_exists(keyId)
        pr_exists = private_exists(keyId)
        if pu_exists and pr_exists:
            return "Key pair already exists"
        if not pu_exists:
            store_key(name, email, public_key, None)
        if not pr_exists:
            store_key(name, email, public_key, encrypted_pr)
    return None


def public_exists(keyID):
    with sqlite3.connect(DATABASE) as connection:
        cursor = connection.cursor()
        cursor.execute(f"SELECT 1 FROM pu_ring_{user} WHERE keyID = ?", (keyID,))
        return cursor.fetchone() is not None


def private_exists(keyID):
    with sqlite3.connect(DATABASE) as connection:
        cursor = connection.cursor()
        cursor.execute(f"SELECT 1 FROM pr_ring_{user} WHERE keyID = ?", (keyID,))
        return cursor.fetchone() is not None


def delete_key(keyID, isPrivate):
    with sqlite3.connect(DATABASE) as connection:
        cursor = connection.cursor()
        if isPrivate:
            cursor.execute(f"DELETE FROM pr_ring_{user} WHERE keyID = ?", (keyID,))
        else:
            cursor.execute(f"DELETE FROM pu_ring_{user} WHERE keyID = ?", (keyID,))


def generate_key(name, email, size, password):
    private_key = rsa.generate_private_key(
        public_exponent=PU_EXPONENT,
        key_size=size
    )
    public_key = private_key.public_key()
    private_key = pr_encrypt(private_key, password)

    store_key(name, email, public_key, private_key)
    store_key(name, email, public_key, None)


def pr_encrypt(private_key, password):
    pr_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(pr_bytes) + padder.finalize()

    aes_key = hashlib.sha1(password.encode("utf-8")).digest()[:16]
    encryptor = Cipher(
        algorithms.AES128(aes_key),
        modes.ECB()
    ).encryptor()
    encrypted_pr = encryptor.update(padded) + encryptor.finalize()
    return encrypted_pr


def pr_decrypt(encrypted_pr, password):
    aes_key = hashlib.sha1(password.encode("utf-8")).digest()[:16]
    decryptor = Cipher(
        algorithms.AES128(aes_key),
        modes.ECB()
    ).decryptor()
    pr_bytes = decryptor.update(encrypted_pr) + decryptor.finalize()

    unpadder = sym_padding.PKCS7(128).unpadder()
    pr_bytes = unpadder.update(pr_bytes) + unpadder.finalize()
    decrypted_pr = serialization.load_der_private_key(pr_bytes, password=None)
    return decrypted_pr


def encode_message(filename, plaintext, pr_id, password, pu_id, algorithm, compression, radix64):
    try:
        ciphertext = plaintext.encode("utf-8")
        timestamp = int(time.time()).to_bytes(4, byteorder="big")
        filename = filename.encode("utf-8")
        ciphertext = len(filename).to_bytes() + filename + timestamp + ciphertext
    except Exception as e:
        return False, f"Error during message preparation:\n{e}"

    # Signing
    if pr_id:
        try:
            private_key = get_pr(pr_id)
            if not private_key:
                return False, f"Private key {pr_id} not found"
            try:
                private_key = pr_decrypt(private_key, password)
            except Exception as e:
                return False, f"Error during private key decryption:\n{e}"

            digest = hashlib.sha1(ciphertext).digest()
            digest_prefix = digest[:2]
            digest = private_key.sign(
                digest,
                asym_padding.PKCS1v15(),
                utils.Prehashed(hashes.SHA1())
            )
            key_id = bytes.fromhex(pr_id)
            ciphertext = timestamp + key_id + digest_prefix + digest + ciphertext
        except Exception as e:
            return False, f"Error during message signing:\n{e}"

    # Compression
    if compression:
        try:
            ciphertext = zlib.compress(ciphertext)
        except Exception as e:
            return False, f"Error during compression:\n{e}"

    # Encryption
    if pu_id:
        try:
            if algorithm == 1:
                session_key = os.urandom(16)
                iv = os.urandom(16)
                padder = sym_padding.PKCS7(128).padder()
                ciphertext = padder.update(ciphertext) + padder.finalize()
                encryptor = Cipher(
                    algorithms.AES128(session_key),
                    modes.CBC(iv)
                ).encryptor()
            elif algorithm == 2:
                session_key = os.urandom(24)
                iv = os.urandom(8)
                padder = sym_padding.PKCS7(64).padder()
                ciphertext = padder.update(ciphertext) + padder.finalize()
                encryptor = Cipher(
                    decrepit_algorithms.TripleDES(session_key),
                    modes.CBC(iv)
                ).encryptor()
            else:
                return False, "Invalid Encryption Algorithm"

            ciphertext = encryptor.update(ciphertext) + encryptor.finalize()
        except Exception as e:
            return False, f"Error during message encryption:\n{e}"

        try:
            public_key = get_pu(pu_id)
            if not public_key:
                return False, f"Public key {pu_id} not found"
            encoded_session_key = public_key.encrypt(
                session_key + iv,
                asym_padding.PKCS1v15()
            )
            key_id = bytes.fromhex(pu_id)
            ciphertext = key_id + encoded_session_key + ciphertext
        except Exception as e:
            return False, f"Error during session key encryption:\n{e}"

    # Radix-64
    if radix64:
        try:
            ciphertext = base64.b64encode(ciphertext)
        except Exception as e:
            return False, f"Error during conversion to radix-64:\n{e}"

    return True, ciphertext


def decode_message_1(ciphertext):
    # Flags
    try:
        flags, ciphertext = ciphertext.split(b"\n", 1)
    except Exception as e:
        return False, f"Error during service flag parsing:\n{e}"

    # Radix-64
    try:
        if flags[3:4] == b"1":
            ciphertext = base64.b64decode(ciphertext)
    except Exception as e:
        return False, f"Error during radix-64 decoding:\n{e}"

    # Key extraction
    try:
        key_id = None
        if flags[1:2] != b"0":
            key_id = ciphertext[:8].hex().upper()
            ciphertext = ciphertext[8:]
        return True, (ciphertext, flags, key_id)
    except Exception as e:
        return False, f"Error during private key extraction:\n{e}"


def decode_message_2(ciphertext, flags, key_id, password):
    plaintext = ciphertext
    # Decryption
    try:
        algorithm = flags[1:2]
        if algorithm != b"0":
            try:
                private_key = get_pr(key_id)
                if not private_key:
                    return False, f"Private key {key_id} not found"
                try:
                    private_key = pr_decrypt(private_key, password)
                except Exception as e:
                    return False, f"Error during private key decryption:\n{e}"

                rsa_size = private_key.key_size // 8
                encoded_session_key = plaintext[:rsa_size]
                plaintext = plaintext[rsa_size:]
                decoded_session_key = private_key.decrypt(
                    encoded_session_key,
                    asym_padding.PKCS1v15()
                )

                if algorithm == b"1":
                    session_key = decoded_session_key[:16]
                    iv = decoded_session_key[16:32]
                    decryptor = Cipher(
                        algorithms.AES128(session_key),
                        modes.CBC(iv)
                    ).decryptor()
                    unpadder = sym_padding.PKCS7(128).unpadder()
                elif algorithm == b"2":
                    session_key = decoded_session_key[:24]
                    iv = decoded_session_key[24:32]
                    decryptor = Cipher(
                        decrepit_algorithms.TripleDES(session_key),
                        modes.CBC(iv)
                    ).decryptor()
                    unpadder = sym_padding.PKCS7(64).unpadder()
                else:
                    return False, "Invalid Decryption Algorithm"
            except Exception as e:
                return False, f"Error during session key decryption:\n{e}"

            plaintext = decryptor.update(plaintext) + decryptor.finalize()
            plaintext = unpadder.update(plaintext) + unpadder.finalize()
    except Exception as e:
        return False, f"Error during message decryption:\n{e}"

    # Decompression
    try:
        if flags[2:3] == b"1":
            plaintext = zlib.decompress(plaintext)
    except Exception as e:
        return False, f"Error during decompression:\n{e}"

    # Verification
    key_id = None
    valid = None
    try:
        if flags[0:1] == b"1":
            timestamp = int.from_bytes(plaintext[:4], byteorder="big")
            plaintext = plaintext[4:]
            key_id = plaintext[:8].hex().upper()
            plaintext = plaintext[8:]
            digest_prefix = plaintext[:2]
            plaintext = plaintext[2:]

            public_key = get_pu(key_id)
            if not public_key:
                return False, f"Public key {key_id} not found"
            rsa_size = public_key.key_size // 8
            signature = plaintext[:rsa_size]
            plaintext = plaintext[rsa_size:]
            digest = hashlib.sha1(plaintext).digest()
            if digest[:2] != digest_prefix:
                valid = False
            else:
                try:
                    public_key.verify(
                        signature,
                        digest,
                        asym_padding.PKCS1v15(),
                        utils.Prehashed(hashes.SHA1())
                    )
                    valid = True
                except Exception as e:
                    valid = False
    except Exception as e:
        return False, f"Error during signature verification:\n{e}"

    # Header
    try:
        filename_len = plaintext[0]
        plaintext = plaintext[1:]
        filename = plaintext[:filename_len].decode("utf-8")
        plaintext = plaintext[filename_len:]
        timestamp = int.from_bytes(plaintext[:4], byteorder="big")
        plaintext = plaintext[4:]
        plaintext = plaintext.decode("utf-8")
    except Exception as e:
        return False, f"Error during message parsing:\n{e}"

    return True, (plaintext, valid, key_id)


def switch_user():
    global users, user, user_index
    user_index = (user_index + 1) % len(users)
    user = users[user_index]
