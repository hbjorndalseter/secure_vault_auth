import os
import hmac
import hashlib
import time
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import random
import copy

# --- Terminal Colors ---
class Colors:
    DEVICE = '\033[94m'   # Blue
    SERVER = '\033[92m'   # Green
    SYSTEM = '\033[95m'   # Magenta
    WARNING = '\033[93m'  # Yellow
    METRIC = '\033[96m'   # Cyan
    ENDC = '\033[0m'
    BOLD = '\033[1m'

# --- Helper Functions ---
def xor_bytes(b1, b2):
    return bytes(a ^ b for a, b in zip(b1, b2))

def generate_nonce(length=16):
    return os.urandom(length)

def format_hex(b_data, show_length=8):
    """Formats bytes into a readable hex string: e.g., 'a1b2c3d4...'"""
    hex_str = b_data.hex()
    if len(hex_str) > show_length * 2:
        return f"{hex_str[:show_length]}...{hex_str[-show_length:]}"
    return hex_str

# --- Vault Class ---
class SecureVault:
    def __init__(self, n_keys=10, key_size=16):
        self.n_keys = n_keys
        self.key_size = key_size
        self.keys = [generate_nonce(key_size) for _ in range(n_keys)]

    def get_derived_key(self, challenge_indices):
        derived_key = bytes(self.key_size)
        for idx in challenge_indices:
            derived_key = xor_bytes(derived_key, self.keys[idx])
        return derived_key

    def rotate_vault(self, exchanged_data):
        vault_state = b"".join(self.keys)
        h = hmac.new(exchanged_data, vault_state, hashlib.sha256).digest()
        h_trimmed = h[:self.key_size]
        for i in range(self.n_keys):
            self.keys[i] = xor_bytes(self.keys[i], h_trimmed)

# --- Encryption Wrapper ---
def aes_encrypt(key, data):
    cipher = AES.new(key, AES.MODE_CBC)
    ct_bytes = cipher.encrypt(pad(data, AES.block_size))
    return bytes(cipher.iv) + ct_bytes

def aes_decrypt(key, cipher_text):
    iv = cipher_text[:16]
    ct = cipher_text[16:]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ct), AES.block_size)

# --- Entity Classes ---
class IoTServer:
    def __init__(self):
        self.vault = SecureVault()
        self.registered_devices = {"device_123": True}
        self.p_size = 3

    def process_M1(self, device_id, session_id):
        print(f"{Colors.SERVER}[Server] Receiving M1 Request...{Colors.ENDC}")
        if device_id not in self.registered_devices:
            raise Exception("Unauthorized Device")
        
        self.c1 = random.sample(range(self.vault.n_keys), self.p_size)
        self.r1 = generate_nonce()
        
        print(f"         ↳ Authenticated ID: {device_id}")
        print(f"         ↳ Generated Challenge C1: {self.c1}")
        print(f"         ↳ Generated Nonce r1:     [{format_hex(self.r1)}]")
        return {"C1": self.c1, "r1": self.r1}

    def process_M3(self, m3_encrypted):
        print(f"\n{Colors.SERVER}[Server] Receiving M3 (Encrypted Payload: [{format_hex(m3_encrypted)}]){Colors.ENDC}")
        
        k1 = self.vault.get_derived_key(self.c1)
        print(f"         ↳ Reconstructed derived key k1: [{format_hex(k1)}]")
        
        decrypted_m3 = aes_decrypt(k1, m3_encrypted)
        
        received_r1 = decrypted_m3[:16]
        if received_r1 != self.r1:
            raise Exception("Authentication Failed: r1 mismatch")
            
        self.t1 = decrypted_m3[16:32]
        self.r2 = decrypted_m3[32:48]
        self.c2 = list(decrypted_m3[48:])

        print(f"         ↳ Decryption Successful. Verified r1.")
        print(f"         ↳ Extracted Counter-Challenge C2: {self.c2}")
        print(f"         ↳ Extracted Device Contrib t1:    [{format_hex(self.t1)}]")
        
        self.t2 = generate_nonce()
        k2 = self.vault.get_derived_key(self.c2)
        m4_key = xor_bytes(k2, self.t1)
        
        print(f"         ↳ Derived k2 from C2:             [{format_hex(k2)}]")
        print(f"         ↳ M4 Encryption Key (k2 \u2295 t1):    [{format_hex(m4_key)}]")
        
        m4_payload = self.r2 + self.t2
        m4_encrypted = aes_encrypt(m4_key, m4_payload)
        
        self.session_key = xor_bytes(self.t1, self.t2)
        exchanged_data = self.r1 + self.t1 + self.r2 + self.t2
        self.vault.rotate_vault(exchanged_data)
        
        return m4_encrypted

class IoTDevice:
    def __init__(self, shared_vault):
        self.device_id = "device_123"
        self.vault = shared_vault 
        self.p_size = 3

    def generate_M1(self):
        self.session_id = generate_nonce(4).hex()
        print(f"{Colors.DEVICE}[Device] Initiating Authentication (M1)...{Colors.ENDC}")
        print(f"         ↳ Device ID:  {self.device_id}")
        print(f"         ↳ Session ID: {self.session_id}")
        return self.device_id, self.session_id

    def process_M2(self, m2_data):
        print(f"\n{Colors.DEVICE}[Device] Receiving M2 (Challenge)...{Colors.ENDC}")
        c1 = m2_data["C1"]
        self.r1 = m2_data["r1"]
        
        k1 = self.vault.get_derived_key(c1)
        print(f"         ↳ Derived encryption key k1: [{format_hex(k1)}]")
        
        self.c2 = random.sample(range(self.vault.n_keys), self.p_size)
        self.r2 = generate_nonce()
        self.t1 = generate_nonce()
        
        m3_payload = self.r1 + self.t1 + self.r2 + bytes(self.c2)
        m3_encrypted = aes_encrypt(k1, m3_payload)
        
        print(f"         ↳ Generated Counter-Challenge C2: {self.c2}")
        print(f"         ↳ Generated Device Contrib t1:    [{format_hex(self.t1)}]")
        return m3_encrypted

    def process_M4(self, m4_encrypted):
        print(f"\n{Colors.DEVICE}[Device] Receiving M4 (Encrypted Payload: [{format_hex(m4_encrypted)}]){Colors.ENDC}")
        
        k2 = self.vault.get_derived_key(self.c2)
        m4_key = xor_bytes(k2, self.t1)
        
        decrypted_m4 = aes_decrypt(m4_key, m4_encrypted)
        received_r2 = decrypted_m4[:16]
        
        if received_r2 != self.r2:
            raise Exception("Authentication Failed: r2 mismatch")
            
        self.t2 = decrypted_m4[16:32]
        print(f"         ↳ Decryption Successful. Verified r2.")
        print(f"         ↳ Extracted Server Contrib t2: [{format_hex(self.t2)}]")
        
        self.session_key = xor_bytes(self.t1, self.t2)
        exchanged_data = self.r1 + self.t1 + self.r2 + self.t2
        self.vault.rotate_vault(exchanged_data)

# --- Simulation Runner with Timing ---
if __name__ == "__main__":
    print(f"{Colors.BOLD}{Colors.SYSTEM}{'='*70}")
    print("           SECURE VAULT AUTHENTICATION SIMULATION")
    print(f"{'='*70}{Colors.ENDC}\n")
    
    server = IoTServer()
    device_vault = copy.deepcopy(server.vault)
    device = IoTDevice(device_vault)

    print(f"{Colors.SYSTEM}[System] Initializing Vaults...{Colors.ENDC}")
    print(f"         ↳ Server Vault Key 0: [{format_hex(server.vault.keys[0])}]")
    print(f"         ↳ Device Vault Key 0: [{format_hex(device.vault.keys[0])}]\n")

    # 1. Handshake M1
    start_m1 = time.perf_counter()
    dev_id, sess_id = device.generate_M1()
    end_m1 = time.perf_counter()

    # 2. Handshake M2
    start_m2 = time.perf_counter()
    m2 = server.process_M1(dev_id, sess_id)
    end_m2 = time.perf_counter()

    # 3. Handshake M3
    start_m3 = time.perf_counter()
    m3 = device.process_M2(m2)
    end_m3 = time.perf_counter()

    # 4. Handshake M4
    start_m4 = time.perf_counter()
    m4 = server.process_M3(m3)
    end_m4 = time.perf_counter()

    # 5. Final Verification
    start_verify = time.perf_counter()
    device.process_M4(m4)
    end_verify = time.perf_counter()
    
    print(f"\n{Colors.BOLD}{Colors.SYSTEM}{'-'*30} HANDSHAKE COMPLETE {'-'*30}{Colors.ENDC}")
    
    if device.session_key == server.session_key:
        print(f"{Colors.SYSTEM}► SESSION KEYS MATCH:{Colors.ENDC}   [{Colors.WARNING}{format_hex(device.session_key, 16)}{Colors.ENDC}]")
    
    if device.vault.keys[0] == server.vault.keys[0]:
        print(f"{Colors.SYSTEM}► VAULTS SYNCHRONIZED:{Colors.ENDC}  [{format_hex(device.vault.keys[0])}] (Rotated via HMAC)")

    # --- Print Performance Metrics ---
    print(f"\n{Colors.BOLD}{Colors.METRIC}--- PERFORMANCE METRICS ---{Colors.ENDC}")
    print(f"{Colors.METRIC}Device M1 Generation:    {((end_m1 - start_m1) * 1000):>8.4f} ms")
    print(f"Server M2 Processing:    {((end_m2 - start_m2) * 1000):>8.4f} ms")
    print(f"Device M3 Processing:    {((end_m3 - start_m3) * 1000):>8.4f} ms")
    print(f"Server M4 Processing:    {((end_m4 - start_m4) * 1000):>8.4f} ms")
    print(f"Device M4 Verification:  {((end_verify - start_verify) * 1000):>8.4f} ms{Colors.ENDC}\n")