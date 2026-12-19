// Yalnızca misafir giriş noktası; salt okunur bağlanır ve Bubblewrap yalıtımından *sonra* çalışır.
// Loopback dinleyici yeni bir ağ ad alanındadır. Unix eşi bir
// CONNECT-only broker, not a host port, general network interface or resolver.
import net from "node:net";

const relay = net.createServer(client => {
  const upstream = net.createConnection("/runtime/https.sock");
  client.on("error", () => client.destroy()); upstream.on("error", () => upstream.destroy());
  client.once("close", () => upstream.destroy()); upstream.once("close", () => client.destroy());
  client.pipe(upstream); upstream.pipe(client);
});
relay.maxConnections = 8;
relay.on("error", () => { console.error("workspace HTTPS relay unavailable"); process.exit(125); });
relay.listen(0, "127.0.0.1", () => {
  const address = relay.address();
  if (!address || typeof address === "string") process.exit(125);
  // Üst misafir kabuk, exec'ten önce bunu bir kez okur; burada komut veya çağıran verisi yoktur.
  process.stdout.write(`${address.port}\n`);
});
