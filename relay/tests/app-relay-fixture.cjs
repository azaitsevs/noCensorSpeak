'use strict';

// Only the server lives here. noCensorSpeak creates the invitation and runs both clients.
const { createInterface } = require('node:readline');
const { TcpRelayServer } = require('../relay-server/tcp-relay.cjs');

async function main() {
  const input = createInterface({ input: process.stdin })[Symbol.asyncIterator]();
  const { value } = await input.next();
  const { key, cert, token } = JSON.parse(value);
  const relay = new TcpRelayServer({ tlsKey: key, tlsCert: cert, authRequired: true, authTokens: [token] });
  try {
    const { port } = await relay.listen(0, '127.0.0.1');
    console.log(port);
    for await (const cmd of input) {
      if (cmd === 'drop' && relay._activePairs.size === 1) {
        const [pair] = relay._activePairs;
        pair.guestConn.sock.destroy();
        pair.hostConn.sock.destroy();
        console.log('dropped');
      } else if (cmd === 'pairs') {
        console.log(relay.stats.pairsActivated);
      } else {
        console.log('unexpected');
      }
    }
  } finally {
    await relay.close();
  }
}

main().catch(() => { process.exitCode = 1; });
