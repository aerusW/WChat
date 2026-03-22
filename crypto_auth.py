import base64
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.exceptions import InvalidSignature

def generate_keypair():
    """Generates an RSA private/public key pair in standard PEM format."""
    # Using 2048-bit RSA to match the browser client
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    public_key = private_key.public_key()
    
    # Serialize keys to strings so they can be easily sent over JSON or saved to a file
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ).decode('utf-8')

    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode('utf-8')
    
    print(f"[+] Generated new RSA key pair.\n Private Key (PEM):\n{private_pem}\nPublic Key (PEM):\n{public_pem}")

    return private_pem, public_pem

def sign_message(private_key_pem, message_string):
    """Signs a string message using RSA and SHA-256, returning Base64."""
    private_key = serialization.load_pem_private_key(
        private_key_pem.encode('utf-8'),
        password=None
    )
    
    # Generate the raw bytes signature using PKCS1v15 and SHA256
    signature_bytes = private_key.sign(
        message_string.encode('utf-8'),
        padding.PKCS1v15(),
        hashes.SHA256()
    )
    
    # Convert to Base64 string for safe JSON transmission
    return base64.b64encode(signature_bytes).decode('utf-8')

def verify_signature(public_key_pem, message_string, signature_b64):
    """
    The Bouncer: Verifies that the message was signed by the owner of the public key.
    Returns True if valid, False if it was forged or tampered with.
    """
    try:
        public_key = serialization.load_pem_public_key(
            public_key_pem.encode('utf-8')
        )
        signature_bytes = base64.b64decode(signature_b64)
        
        # Verify using the exact same padding and hashing as the JS client
        public_key.verify(
            signature_bytes,
            message_string.encode('utf-8'),
            padding.PKCS1v15(),
            hashes.SHA256()
        )
        return True
    
    except InvalidSignature:
        return False
    except Exception as e:
        # Catches badly formatted base64 or mangled PEM keys
        print(f"[-] Verification error: {e}")
        return False