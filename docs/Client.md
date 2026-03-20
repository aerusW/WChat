# Zero-Trust Chat Protocol: Client Documentation

Welcome to the Zero-Trust Chat Server. 

This server acts as a **Blind Relay**. It does not know your username, it does not read your messages, and it does not manage chat room encryption keys. Its only job is to verify your cryptographic identity to prevent spoofing, and then blindly route your encrypted payloads to other connected clients.

To join the room, you must successfully complete an Ed25519 Challenge-Response handshake.

## 🔌 Connection Details
* **Protocol:** Raw TCP Socket
* **Encoding:** UTF-8 encoded JSON strings
* **Cryptography Required:** Ed25519 (for identity/signatures).

---

## Phase 1: The Cryptographic Handshake



As soon as you open the TCP connection, the server will block you from entering the chat room until you prove your identity. You have 3 steps to get in.

### Step 1: Client Hello
Immediately upon connecting, generate an Ed25519 Keypair. Send your Public Key (in PEM format) to the server.


### Step 2: Server Challenge
The server will respond with a base64-encoded random string (the challenge).
**Server Sends:**
```json
{
  "type": "challenge",
  "content": "aB3dE...[base64 string]...=="
}
```

### Step 3: Client Authentication
You must sign the exact base64 `content` string using your Ed25519 **Private Key**. Encode the resulting signature in base64 and send it back.
**Client Sends:**
```json
{
  "signature": "xy78G...[base64 signature]...=="
}
```
*If you fail this step, the server will immediately sever the TCP connection.*

---

## Phase 2: The Chat Room

Once authenticated, the server will dump the `message_history` (an array of previously broadcasted JSONs) to bring you up to speed. After that, you are in the live room.

Because the server is blind, it relies on you to put your encrypted messages into a `"ciphertext"` field. *Note: How you encrypt the messages (AES, RSA, etc.) is up to the clients to agree upon. The server does not care.*

### Sending a Broadcast (Group Chat)
To send a message to everyone in the room, send a JSON payload. The server will automatically attach your `public_key` to the payload to prevent spoofing, append it to the room history, and broadcast it to everyone.
**Client Sends:**
```json
{
  "ciphertext": "ENCRYPTED_GIBBERISH_HERE"
}
```
**Server Broadcasts to everyone:**
```json
{
  "ciphertext": "ENCRYPTED_GIBBERISH_HERE",
  "sender_key": "-----BEGIN PUBLIC KEY..." 
}
```

### Sending a Direct Message (Secret Routing)
If you need to secretly pass an encryption key to a specific user, you can ask the server to route a message directly to them. **Direct messages are NOT saved in the server history.**
**Client Sends:**
```json
{
  "type": "direct",
  "target_key": "-----BEGIN PUBLIC KEY OF TARGET-----",
  "ciphertext": "ENCRYPTED_SECRET_KEY_HERE"
}
```

---

## Phase 3: Server Events to Listen For

Aside from chat messages, the server will spontaneously emit the following events that your client must handle:

**When a new user successfully passes the handshake:**
```json
{
  "type": "user_joined",
  "public_key": "-----BEGIN PUBLIC KEY..."
}
```
*(Hint: Existing clients should use this event as a trigger to secretly Direct Message the new user the room's symmetric encryption key!)*

**When a user disconnects:**
```json
{
  "type": "user_left",
  "public_key": "-----BEGIN PUBLIC KEY..."
}
```

***

### 💡 Tips for the Node.js Client
To build this, you will want to look into the following Node.js native modules:
1.  `net` (specifically `net.createConnection()`) to handle the raw TCP socket.
2.  `crypto` (specifically `crypto.generateKeyPairSync('ed25519')` and `crypto.sign()`) to handle the PEM formatting and the challenge signature.

Good luck. The server is waiting.