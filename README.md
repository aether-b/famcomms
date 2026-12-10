# famcomms

A lightweight family chat server with a simple browser interface and no external
dependencies. Family members can post to everyone or address a message to a
specific name.

## Run

Install Node.js 18 or later, then run:

```sh
npm start
```

Open `http://localhost:3000` on the server computer. On other devices connected
to the same network, open `http://SERVER_IP:3000` using the server computer's
local IP address. Allow incoming connections to the port in the server's firewall
if needed. Set `PORT` to use a different port.

Each person enters a name to join. Leave the recipient blank to message everyone,
or enter the recipient's name for a directed message. Names match without regard
to capitalization. Directed messages are also visible to the sender.

## Important limitations

- Devices must be able to reach the running server over a working network, such
  as a local Wi-Fi network. This application does not create a network or relay
  messages when the server is unreachable.
- Names are not authenticated, so anyone can impersonate another person or read
  their directed messages by using their name. Traffic is not encrypted. Use only
  on a trusted network; do not expose the server to the public internet or send
  sensitive information.
- Messages are held in memory only. The server keeps the latest 200 messages;
  older messages are discarded and all messages disappear when it restarts.
  Leave the server running for others to connect.
- This is not a substitute for emergency services or a guaranteed emergency
  communications system.

## Test

Run `npm test` with Node.js 18 or later.
