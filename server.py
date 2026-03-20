import socket
import threading
import json
import os
import base64

# Import our Bouncer
from crypto_auth import verify_signature

# --- SERVER CONFIGURATION ---
HOST = '127.0.0.1'
PORT = 5555

# --- STATE MANAGEMENT ---
active_clients = {}   # Maps: public_key_pem -> client_socket
message_history = []  # Stores encrypted broadcast messages

def broadcast(message_dict):
    """Blindly sends a JSON message to all connected clients."""
    json_data = json.dumps(message_dict).encode('utf-8')
    for pub_key, client_socket in list(active_clients.items()):
        try:
            client_socket.send(json_data)
        except:
            pass 

def handle_client(client_socket, address):
    """Authenticates the client, then acts as a blind router."""
    public_key_pem = None

    try:
        # ==========================================
        # 1. THE CRYPTOGRAPHIC HANDSHAKE (The Bouncer)
        # ==========================================
        initial_data = client_socket.recv(4096).decode('utf-8')
        user_info = json.loads(initial_data)
        
        public_key_pem = user_info.get("public_key")
        if not public_key_pem:
            client_socket.send(json.dumps({"error": "Public key required", "status": 400}).encode('utf-8'))
            client_socket.close()
            return

        # Server sends a random challenge
        challenge_bytes = os.urandom(32)
        challenge_b64 = base64.b64encode(challenge_bytes).decode('utf-8')
        client_socket.send(json.dumps({"type": "challenge", "content": challenge_b64}).encode('utf-8'))

        # Client signs the challenge
        auth_data = client_socket.recv(4096).decode('utf-8')
        auth_response = json.loads(auth_data)
        signature = auth_response.get("signature")

        # Verify the signature
        if not signature or not verify_signature(public_key_pem, challenge_b64, signature):
            print(f"[-] Auth failed for {address}")
            client_socket.send(json.dumps({"error": "Auth failed", "status": 403}).encode('utf-8'))
            client_socket.close()
            return
        
        # Create a tiny ID just so the server terminal isn't totally silent
        server_log_id = public_key_pem.strip().split('\n')[-2][-8:]
        active_clients[public_key_pem] = client_socket
        print(f"[+] Connection {server_log_id} authenticated. Server is blind to identity.")

        # ==========================================
        # 2. HISTORY & INTRODUCTIONS
        # ==========================================
        # Send the encrypted history
        for old_msg in message_history:
             client_socket.send(json.dumps(old_msg).encode('utf-8'))

        # Alert the room that a new Public Key has arrived.
        # (The existing clients will use this key to secretly send the new guy the Room Key)
        join_msg = {
            "type": "user_joined", 
            "public_key": public_key_pem
        }
        broadcast(join_msg)

        # ==========================================
        # 3. THE BLIND ROUTER LOOP
        # ==========================================
        while True:
            data = client_socket.recv(4096)
            if not data:
                break 

            message_dict = json.loads(data.decode('utf-8'))
            
            # FORCE the sender key to prevent spoofing
            message_dict['sender_key'] = public_key_pem
            
            # ROUTING LOGIC: Is this a direct message or a broadcast?
            if message_dict.get('type') == 'direct' and 'target_key' in message_dict:
                # Direct Message (Used for secretly passing the Room Key)
                target = message_dict['target_key']
                if target in active_clients:
                    active_clients[target].send(json.dumps(message_dict).encode('utf-8'))
                    print(f"[*] Routed encrypted direct message from {server_log_id}")
            else:
                # Standard Broadcast (Regular encrypted chat messages)
                message_history.append(message_dict)
                broadcast(message_dict)
                gibberish = message_dict.get('ciphertext', '[Hidden/Direct Message]')
                print(f"[*] {server_log_id} sent: {gibberish}")

    except Exception as e:
        print(f"[-] Error: {e}")
        
    finally:
        # ==========================================
        # 4. CLEANUP
        # ==========================================
        if public_key_pem and public_key_pem in active_clients:
            del active_clients[public_key_pem]
            # Tell the room someone left, using only their public key
            broadcast({"type": "user_left", "public_key": public_key_pem})
        client_socket.close()

def start_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind((HOST, PORT))
    server.listen()
    print(f"[*] Zero-Trust Server listening on {HOST}:{PORT}")

    while True:
        client_socket, address = server.accept()
        thread = threading.Thread(target=handle_client, args=(client_socket, address))
        thread.start()

if __name__ == "__main__":
    start_server()