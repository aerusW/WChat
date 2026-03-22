import asyncio
import websockets
import json
import os
import base64

# Import your Bouncer
from crypto_auth import verify_signature

# --- SERVER CONFIGURATION ---
HOST = '127.0.0.1'
PORT = 5555

# --- STATE MANAGEMENT ---
active_clients = {}   # Maps: public_key_pem -> websocket
message_history = []  # Stores encrypted broadcast messages

async def broadcast(message_dict):
    """Blindly sends a JSON message to all connected clients."""
    json_data = json.dumps(message_dict)
    # Create a copy of the items to avoid runtime dictionary changes
    for pub_key, ws in list(active_clients.items()):
        try:
            await ws.send(json_data)
        except:
            pass 

async def handle_client(websocket): # removed 'address' as websockets handles it differently
    """Authenticates the client, then acts as a blind router."""
    public_key_pem = None
    server_log_id = "Unknown"

    try:
        # ==========================================
        # 1. THE CRYPTOGRAPHIC HANDSHAKE (The Bouncer)
        # ==========================================
        initial_data = await websocket.recv()
        user_info = json.loads(initial_data)
        
        public_key_pem = user_info.get("public_key")
        if not public_key_pem:
            await websocket.send(json.dumps({"error": "Public key required", "status": 400}))
            return

        # Server sends a random challenge
        challenge_bytes = os.urandom(32)
        challenge_b64 = base64.b64encode(challenge_bytes).decode('utf-8')
        await websocket.send(json.dumps({"type": "challenge", "content": challenge_b64}))

        # Client signs the challenge
        auth_data = await websocket.recv()
        auth_response = json.loads(auth_data)
        signature = auth_response.get("signature")

        # Verify the signature
        if not signature or not verify_signature(public_key_pem, challenge_b64, signature):
            print(f"[-] Auth failed for incoming connection")
            await websocket.send(json.dumps({"error": "Auth failed", "status": 403}))
            return
        
        # Create a tiny ID just so the server terminal isn't totally silent
        server_log_id = public_key_pem.strip().split('\n')[-2][-8:] if '\n' in public_key_pem else public_key_pem[-8:]
        active_clients[public_key_pem] = websocket
        print(f"[+] Connection {server_log_id} authenticated. Server is blind to identity.")

        # ==========================================
        # 2. HISTORY & INTRODUCTIONS
        # ==========================================
        for old_msg in message_history:
             await websocket.send(json.dumps(old_msg))

        join_msg = {
            "type": "user_joined", 
            "public_key": public_key_pem
        }
        await broadcast(join_msg)

        # ==========================================
        # 3. THE BLIND ROUTER LOOP
        # ==========================================
        async for data in websocket: # This automatically breaks when connection closes
            message_dict = json.loads(data)
            
            # FORCE the sender key to prevent spoofing
            message_dict['sender_key'] = public_key_pem
            
            # ROUTING LOGIC
            if message_dict.get('type') == 'direct' and 'target_key' in message_dict:
                target = message_dict['target_key']
                if target in active_clients:
                    await active_clients[target].send(json.dumps(message_dict))
                    print(f"[*] Routed encrypted direct message from {server_log_id}")
            else:
                message_history.append(message_dict)
                await broadcast(message_dict)
                gibberish = message_dict.get('ciphertext', '[Hidden/Direct Message]')
                print(f"[*] {server_log_id} sent: {gibberish}")

    except websockets.exceptions.ConnectionClosed:
        pass # Expected when a user disconnects
    except Exception as e:
        print(f"[-] Error with {server_log_id}: {e}")
        
    finally:
        # ==========================================
        # 4. CLEANUP
        # ==========================================
        if public_key_pem and public_key_pem in active_clients:
            del active_clients[public_key_pem]
            await broadcast({"type": "user_left", "public_key": public_key_pem})
            print(f"[-] {server_log_id} disconnected.")

async def main():
    print(f"[*] Zero-Trust Server listening on ws://{HOST}:{PORT}")
    async with websockets.serve(handle_client, HOST, PORT):
        await asyncio.Future()  # run forever

if __name__ == "__main__":
    asyncio.run(main())