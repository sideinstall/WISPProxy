// Interop test: the web app's Wisp dialer (web/src/worker/wisp-dialer.ts)
// against wispproxy, over a real WebSocket and real TCP.
//
//   node interop/interop.mts
//
// Builds wispproxy (or uses $WISPPROXY_BIN), starts it with --dev plus a test
// config on 127.0.0.1, runs local TCP servers, and checks echo, flow control,
// parallel streams, end of stream, close reasons, the HTTP endpoints and the
// origin check. Node 24 runs this file and the dialer with type stripping;
// the global WebSocket is wrapped to send an Origin header the way a browser
// page does.
//
// $WISP_DIALER overrides the path of wisp-dialer.ts (default: the SideInstall
// repository layout).

import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const moduleRoot = path.resolve(here, "..");
// The client lives in the web app (sideinstall/SideInstall); by default a clone
// next to this one.
const dialerPath = process.env.WISP_DIALER ?? path.resolve(here, "../../SideInstall/web/src/worker/wisp-dialer.ts");
const ORIGIN = "http://localhost:5173";

type JsSocket = {
  read(): Promise<Uint8Array | undefined>;
  write(chunk: Uint8Array): Promise<void>;
  close(): void;
};
type JsDialer = { dial(host: string, port: number): Promise<JsSocket> };
type DialerModule = { wispDialer(url: string, options?: Record<string, number>): JsDialer };

// --- A browser-like WebSocket: sends the page's Origin ----------------------

let pageOrigin: string | undefined = ORIGIN;
const NativeWebSocket = globalThis.WebSocket;
class PageWebSocket extends NativeWebSocket {
  constructor(url: string | URL, protocols?: string | string[]) {
    super(url, { protocols, headers: pageOrigin ? { origin: pageOrigin } : {} } as unknown as string[]);
  }
}
globalThis.WebSocket = PageWebSocket as unknown as typeof WebSocket;

// --- Helpers -----------------------------------------------------------------

let failures = 0;
async function check(name: string, fn: () => Promise<void>) {
  const started = Date.now();
  try {
    await fn();
    console.log(`ok   ${name} (${Date.now() - started} ms)`);
  } catch (e) {
    failures++;
    console.log(`FAIL ${name}: ${(e as Error)?.stack ?? e}`);
  }
}

function assert(cond: unknown, msg: string): asserts cond {
  if (!cond) throw new Error(msg);
}

async function expectDialError(dialer: JsDialer, host: string, port: number, code: string) {
  try {
    const s = await dialer.dial(host, port);
    s.close();
  } catch (e) {
    const got = (e as { code?: string }).code;
    assert(got === code, `dial ${host}:${port}: code ${got} (${(e as Error).message}), want ${code}`);
    return;
  }
  throw new Error(`dial ${host}:${port} succeeded, want ${code}`);
}

async function readExactly(sock: JsSocket, n: number): Promise<Uint8Array> {
  const out = new Uint8Array(n);
  let got = 0;
  while (got < n) {
    const chunk = await sock.read();
    if (!chunk) throw new Error(`end of stream after ${got} of ${n} bytes`);
    out.set(chunk.subarray(0, n - got), got);
    got += Math.min(chunk.length, n - got);
  }
  return out;
}

function equal(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
}

function tcpServer(handle: (s: net.Socket) => void): Promise<net.Server> {
  return new Promise((resolve) => {
    const srv = net.createServer(handle);
    srv.listen(0, "127.0.0.1", () => resolve(srv));
  });
}

function portOf(srv: net.Server): number {
  return (srv.address() as net.AddressInfo).port;
}

async function freePort(): Promise<number> {
  const srv = await tcpServer(() => {});
  const port = portOf(srv);
  await new Promise((r) => srv.close(r));
  return port;
}

// --- Setup -------------------------------------------------------------------

const echo = await tcpServer((s) => s.pipe(s));
const bye = await tcpServer((s) => s.end("bye"));
const closedPort = await freePort();
const blockedPort = await freePort();
const relayPort = await freePort();

const work = mkdtempSync(path.join(tmpdir(), "wispproxy-interop-"));
const configPath = path.join(work, "test.toml");
writeFileSync(
  configPath,
  `[access]
allowed_origins = ["${ORIGIN}"]

[limits]
connect_timeout_ms = 1500

[[allow.tailnet]]
cidr = "127.0.0.1"
ports = ["${portOf(echo)}", "${portOf(bye)}", "${closedPort}"]
`,
);

let bin = process.env.WISPPROXY_BIN;
if (!bin) {
  bin = path.join(work, "wispproxy");
  console.log("building wispproxy...");
  execFileSync("go", ["build", "-o", bin, "./cmd/wispproxy"], { cwd: moduleRoot, stdio: "inherit" });
}

const relayLog: string[] = [];
const relay: ChildProcess = spawn(bin, ["--dev", "--listen", `127.0.0.1:${relayPort}`, "--config", configPath, "-v"], {
  stdio: ["ignore", "pipe", "pipe"],
});
for (const stream of [relay.stdout, relay.stderr]) {
  stream?.on("data", (d: Buffer) => relayLog.push(d.toString()));
}
const relayExited = new Promise<number | null>((resolve) => relay.on("exit", resolve));

function cleanup() {
  relay.kill("SIGTERM");
  echo.close();
  bye.close();
  rmSync(work, { recursive: true, force: true });
}

const base = `http://127.0.0.1:${relayPort}`;
const wispUrl = `ws://127.0.0.1:${relayPort}/wisp/`;
const deadline = Date.now() + 30_000;
for (;;) {
  try {
    const res = await fetch(`${base}/api/status`);
    if (res.ok) break;
  } catch {
    // not up yet
  }
  if (Date.now() > deadline || relay.exitCode !== null) {
    console.log(relayLog.join(""));
    cleanup();
    throw new Error("wispproxy didn't start");
  }
  await new Promise((r) => setTimeout(r, 100));
}

const { wispDialer } = (await import(pathToFileURL(dialerPath).href)) as DialerModule;
const dialer = wispDialer(wispUrl);

// --- Tests -------------------------------------------------------------------

await check("echo", async () => {
  const s = await dialer.dial("127.0.0.1", portOf(echo));
  const msg = new TextEncoder().encode("hello over wisp");
  await s.write(msg);
  assert(equal(await readExactly(s, msg.length), msg), "echo differs");
  s.close();
});

await check("4 MiB in 1024 writes (flow control)", async () => {
  const s = await dialer.dial("127.0.0.1", portOf(echo));
  const data = randomBytes(4 * 1024 * 1024);
  const reading = readExactly(s, data.length);
  for (let off = 0; off < data.length; off += 4096) await s.write(data.subarray(off, off + 4096));
  assert(equal(await reading, data), "echoed data differs");
  s.close();
});

await check("one 3 MiB write", async () => {
  const s = await dialer.dial("127.0.0.1", portOf(echo));
  const data = randomBytes(3 * 1024 * 1024);
  const reading = readExactly(s, data.length);
  await s.write(data);
  assert(equal(await reading, data), "echoed data differs");
  s.close();
});

await check("20 streams in parallel", async () => {
  await Promise.all(
    Array.from({ length: 20 }, async (_, i) => {
      const s = await dialer.dial("127.0.0.1", portOf(echo));
      const msg = new TextEncoder().encode(`stream ${i} `.repeat(1000));
      const reading = readExactly(s, msg.length);
      await s.write(msg);
      assert(equal(await reading, msg), `stream ${i} differs`);
      s.close();
    }),
  );
});

await check("destination hangs up: data, then end of stream", async () => {
  const s = await dialer.dial("127.0.0.1", portOf(bye));
  assert(new TextDecoder().decode(await readExactly(s, 3)) === "bye", "no bye");
  assert((await s.read()) === undefined, "read after hang-up isn't end of stream");
});

await check("blocked: port not in any rule", () => expectDialError(dialer, "127.0.0.1", blockedPort, "blocked"));
await check("blocked: address not in any rule", () => expectDialError(dialer, "127.0.0.2", portOf(echo), "blocked"));
await check("blocked: host name not in any rule", () => expectDialError(dialer, "example.com", 443, "blocked"));
await check("blocked: lockdownd port on the tailnet", () => expectDialError(dialer, "100.64.0.1", 62078, "blocked"));
await check("refused: allowed but closed port", () => expectDialError(dialer, "127.0.0.1", closedPort, "refused"));

await check("write after close fails, read ends", async () => {
  const s = await dialer.dial("127.0.0.1", portOf(echo));
  s.close();
  assert((await s.read()) === undefined, "read after close");
  let threw = false;
  try {
    await s.write(new Uint8Array([1]));
  } catch (e) {
    threw = (e as { code?: string }).code === "transport";
  }
  assert(threw, "write after close didn't fail with transport");
});

await check("status API counts the connection", async () => {
  const res = await fetch(`${base}/api/status`, { headers: { origin: ORIGIN } });
  const st = (await res.json()) as { connections: number; dev: boolean; mode: string };
  assert(res.headers.get("access-control-allow-origin") === ORIGIN, "no CORS header for the allowed origin");
  assert(st.connections >= 1 && st.dev === true && st.mode === "direct", `status ${JSON.stringify(st)}`);
});

await check("/api/peers is gone (pages ask PEERS in the session)", async () => {
  const res = await fetch(`${base}/api/peers`, { headers: { origin: ORIGIN } });
  assert(res.status === 404, `status ${res.status}`);
});

await check("foreign origin is refused, then the dialer reconnects", async () => {
  const other = wispDialer(wispUrl);
  pageOrigin = "https://evil.example";
  await expectDialError(other, "127.0.0.1", portOf(echo), "transport");
  pageOrigin = ORIGIN;
  const s = await other.dial("127.0.0.1", portOf(echo));
  await s.write(new Uint8Array([42]));
  assert((await readExactly(s, 1))[0] === 42, "no echo after reconnect");
  s.close();
});

await check("first dial on a fresh connection learns connect confirmations", async () => {
  // A new dialer doesn't know yet that wispproxy confirms connects; the
  // first refused dial is still reported as refused.
  const fresh = wispDialer(wispUrl);
  await expectDialError(fresh, "127.0.0.1", closedPort, "refused");
});

// --- Teardown ----------------------------------------------------------------

cleanup();
const code = await Promise.race([relayExited, new Promise((r) => setTimeout(() => r("timeout"), 5000))]);
if (failures > 0) {
  console.log("\nwispproxy log:\n" + relayLog.join(""));
  console.log(`${failures} check(s) failed`);
  process.exit(1);
}
console.log(`all checks passed (wispproxy exited: ${code})`);
