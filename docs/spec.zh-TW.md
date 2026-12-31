> 這是 WISPProxy 原本的設計文件（從 sideinstall/SideInstall 的 `docs/wisp-relay.md` 搬來）。實際的用法、指令和設定以 [README](../README.md) 為準；Go 版就是這份文件第 9 節說的 tsnet 原型。

# Wisp relay 規格

## 1. 目的

一支可攜的中繼程式，自己就是一個 tailnet 節點，替 Safari 裡的網頁做 L4 中繼：
- 讓網頁不必在瀏覽器裡跑 WireGuard，也不必走 DERP。
- 替網頁代轉設定檔允許的網際網路目的地。本專案用它連 Apple API，取代公開的 Wisp 中繼。
- 不需要 Network Extension，所以 iPhone 的 VPN 名額留給 Tailscale App。

**relay 是通用工具，不含本專案專用的邏輯。** 能連哪些目的地全部由設定檔決定；配對埠探測、RPPairing、Apple 主機都不寫死在程式裡。iOS 上架的 App 名稱、說明和功能也不提自簽。這條原則是為了 iOS 上架而定的，但核心用 Rust 寫，其他平台也能沿用。本專案的規則只放在一份內建範本裡，用編譯選項決定帶不帶，iOS 上架版不帶（第 6 節）。

只要一個環境同時滿足下面四件事，relay 就能在那裡跑：能 dial TCP、能 dial UDP、圖靈完全、能跟 Safari 同時執行。例如 VPS、Raspberry Pi、Mac、我們自己的 iOS App、iSH，以及以後可能出現的地方。

## 2. 封包怎麼走

```
Safari ──wss──▶ 100.y:443（relay）
  │ iPhone 核心把封包送進 utun
  ▼
Tailscale App（NE）──WireGuard/UDP──▶ relay
                                        │ 自己的 TCP 堆疊接下 Safari 的連線
                                        │ TLS → WebSocket → Wisp
                                        │ Wisp CONNECT 100.x:port
                                        │ 自己產生 SYN（src 100.y，dst 100.x）
Tailscale App（NE）◀──WireGuard/UDP─────┘
  │ 解密後寫進 utun
  ▼
iPhone 核心 → remotepairingd
```

- iPhone 的核心只看裡層封包的來源位址和它從哪個介面進來。來源是 100.y，不是自己的位址，所以當成外部連線。relay 跑在哪台機器上都一樣，包括同一支 iPhone。
- 對照：iPhone 上的程式直接連自己的位址會被擋。SideInstaller 筆記記錄，連 `127.0.0.1:62078` 是 EPERM，連 LocalDevVPN 的自身位址 `10.7.1.1:49152` 會先接受再重置。所以 relay 一定要是獨立節點，不能只是普通的 Wisp 伺服器。
- **relay 不需要 listen socket。** Safari 的連線包在 WireGuard 裡從 UDP 送進來，由 relay 自己的 TCP 堆疊當伺服器端接下。

## 3. 環境需求

| 需求 | 用途 |
|---|---|
| dial TCP | 控制伺服器（TS2021）、DERP、Let's Encrypt、Apple 主機 |
| dial UDP | WireGuard 和 disco，對象是 iPhone 的 Tailscale App。只有一個對象，connected socket 就夠 |
| 圖靈完全 | — |
| 能跟 Safari 同時執行 | 見第 8 節 |
| 能保存檔案 | machine key、node key、disco key、憑證。每次重跑都重新申請憑證，會撞到 Let's Encrypt 的限制：同一組網域名稱每週最多 5 張 |
| 安全的亂數 | 產生金鑰和 nonce |
| 單調時鐘和計時器 | TCP 重送、WireGuard 每 2 分鐘換金鑰、保持連線的封包 |
| 能同時等多個 socket | poll、多執行緒或 recv 逾時，三者擇一。rootshell 的 WASM ABI 只有 `set_recv_timeout`，只能短逾時輪流讀 |

## 4. 元件

| 元件 | 說明 | 參考實作 |
|---|---|---|
| 控制協定 | TS2021：Noise IK 包在 HTTP upgrade 裡；用 auth key 註冊；長輪詢接收 netmap | tailscale-rs 的 `ts_control`、`ts_control_noise` |
| DERP 客戶端 | 備援路線，也用來傳 disco 的 call-me-maybe | `ts_derp` |
| disco | ping、pong、call-me-maybe。沒有 disco，iPhone 的 Tailscale App 不會改走直連，所有流量都會一直走 DERP | `ts_disco_protocol`（官方自己標示不完整） |
| WireGuard | Noise IKpsk2，ChaCha20-Poly1305 | tailscale-rs 的 `ts_noise`，或 boringtun |
| TCP/IPv4 | 自己寫的輕量堆疊。同時當伺服器端（接 Safari）和客戶端（連 iPhone） | smoltcp（tailscale-rs 用的就是它） |
| 連線表 | 用四元組（來源與目的的 IP 和埠）查連線。relay 是 TCP 的端點，不是 NAT，不用改位址或重算 checksum | — |
| HTTPS 憑證 | ACME DNS-01，透過控制伺服器的 set-dns 介面設 `_acme-challenge` TXT 記錄 | tailscale-rs 還沒有。GeiserX 的 fork 有 `cert.rs`，但它的加密是手寫的、沒經過稽核 |
| TLS 伺服器 | TLS 1.3 | rustls |
| WebSocket 和 Wisp V2 伺服器 | V2 的握手階段可以做密碼或金鑰驗證 | tungstenite、wisp-protocol 規格 |
| 目的地白名單 | 由設定檔決定（第 6 節） | `rust/relay-config` |
| 通用探測 API（選用） | 第 5 節。預設不做，量過確定需要再做 | — |

**寫成 sans-IO 的核心。** 核心只吃「收到的位元組」和「時間到了」兩種事件，吐出「要送出的封包」和「要設的計時器」。每種環境只寫一層薄的轉接。

tailscale-rs 的現況（0.7.1，2026-11-06）：已實作 tailnet 上的 TCP 和 UDP socket、DERP、「多數情況」能直連；還沒有 HTTPS 憑證、MagicDNS、自架 DERP；官方支援的平台不含 iOS；文件自稱不穩定、不安全。適合拆元件、當協定參考，不適合直接依賴。

## 5. 給網頁的介面

- **Wisp**：`wss://<relay名>.<tailnet>.ts.net/wisp/`，使用 Wisp V2，在握手時驗證金鑰。
  - TCP stream 的目的地必須在設定檔的白名單裡。
  - UDP stream 預設關閉，設定檔可以打開。
  - 連線失敗時要回報正確的 CLOSE 原因碼：被拒是 `0x44`，逾時是 `0x43`，被白名單擋是 `0x48`，被限速是 `0x49`。網頁的探測就靠這些原因碼分辨結果。
- **HTTP API**：同一個主機名稱，請求要帶金鑰。relay 送出的 CORS 標頭只允許設定檔裡的 origin。
  - `GET /api/status`：relay 版本、自己的 tailnet IP。
  - `GET /api/peers`：netmap 裡的節點，包括名稱、IP、作業系統、上線狀態、目前是直連還是走 DERP。iOS 裝置由網頁自己篩。
  - `GET /api/speedtest`：量上傳速度和延遲。
  - `POST /api/probe`：選用，預設不做，見下方。
- **設定連結**：`https://<網站>/#gw=<wss 網址>&key=<金鑰>`，同時印成 QR code。網站網址由使用者填在 relay 的設定裡，relay 不內建任何網站。

Go 版的 `GET /api/peers`（2026-12-01）跟上面的設計有幾點不同（2026-12-02 起改成 Wisp 連線裡的 PEERS，`/api/peers` 拿掉了，見後面的「relay 資訊擴充」；內容照舊）。回應是 `{"source": ..., "peers": [{"ip", "name", "os", "online"}]}`，不回報直連或 DERP。`ip` 只放 IPv4，同一個 IP 只列一次，依名稱排序，不列 relay 自己的位址，也只列某條 `allow.tailnet` 規則涵蓋的位址。存取規則跟 Wisp 的 WebSocket 一樣：`Origin` 不在 `allowed_origins` 裡就回 403，比 `/api/status` 嚴，因為這份清單會透露網路裡有哪些裝置。`source` 說明清單從哪裡來：`tailnet` 是 `--tailnet` 時 relay 自己節點的 peer；`mdns` 是 `--lan`（包括 `--dev`）時在區網用 mDNS 找 `_remotepairing._tcp`、`_remotepairing-manual-pairing._tcp` 和 `_apple-mobdev2._tcp`，結果快取 10 秒；`tailnet+mdns` 是兩個都開時合成一份的清單，每個 peer 多一個 `via`（`tailnet` 或 `lan`），同一個 IP 只列一次（以 tailnet 的為準），其中一個來源失敗時 `error` 寫是哪一個，另一個的結果照列；`self` 保留給只回報自己位址的 relay，例如以後放在 VPN App 裡的那種；`none` 表示沒有來源（`--tailnet` 和 `--lan` 都沒開，或開了 `--lan` 但沒有 `allow.tailnet` 規則）。找不到裝置或 mDNS 失敗時一樣回 200，失敗的話 `peers` 是空的，`error` 寫原因。

### Go 版的三個開關：tailnet、區網、出口（2026-12-02）

Go 版怎麼連到裝置，由三個互相獨立的設定決定。每個目的地一樣要先符合設定檔的白名單。

- `--tailnet`：relay 自己當 tailnet 節點，用 Tailscale 的憑證在 ts.net 名稱上提供 wss，PEERS 列 tailnet 的節點。tailnet 擁有的目的地一律經這個節點連：tailnet 位址（`100.64.0.0/10`、`fd7a:115c:a1e0::/48`），以及其他節點公告的子網路路由（節點會接受路由；`0.0.0.0/0` 和 `::/0` 不算）。
- `--lan`：用這台主機自己的區網：PEERS 用 mDNS 找區網裡的 Apple 裝置。它不改變任何連線方式，自己也不開 listener；網頁經 `--listen`、`--tls-cert`、`--acme`、`--tailnet` 或 `--rtc` 連進來。`--dev` 會打開它。配對不靠它，靠下面的 socket 擴充。
- 出口：tailnet 不擁有的目的地（其他 IP，例如區網裡的 iPhone，以及 `allow.internet` 的網域）從哪裡出去。預設是這台主機自己（本機出口）。`--exit-node <節點名稱或 Tailscale IP>`（要搭配 `--tailnet`）改從 Tailscale 的 exit node 出去：relay 設定自己節點的 exit node，經 tsnet 連線。exit node 離線或找不到時，這些連線直接失敗（`0x42`）並寫進記錄，不會悄悄改從本機出去。網域一樣由 relay 自己解析、只連公開位址，再經出口連出去。
- 沒開 `--tailnet` 時全部從本機連。

STATUS（和 `/api/status`）多了 `"lan": true|false`；`"exit": {"kind": "local"}` 或 `{"kind": "tailscale", "node": "<名稱>", "online": true|false}`；開 `--rtc` 時還有 `"rtc": {"port": <UDP 埠>}`（不含連結裡的密碼）。`mode` 在 relay 是 tailnet 節點時是 `tailnet`，否則是 `direct`。

本專案的三種用法，加上只用來配對的第四種，以及在 iPhone 自己身上的第五種（2026-12-03）。不管哪一種，只要 relay 的主機在 iPhone 的 Wi-Fi 上（同一個 L2），或就是那支 iPhone，網頁就能經 socket 擴充配對（下一節）：

| 用法 | 參數 | Safari 連到哪裡 | 安裝 |
|---|---|---|---|
| 只用 tailnet | `--tailnet` | iPhone 開著 Tailscale App，Safari 經它連 `wss://<名稱>.<tailnet>.ts.net/wisp/`（Tailscale 的憑證） | 可以：relay 經 tailnet 連 iPhone |
| 只用區網 | `--lan` 加 `--rtc :8791`（或一個 Safari 信任的 listener：`--tls-cert/--tls-key`、`--acme`，或反向代理後面的 `--listen`） | WebRTC 入口，用 relay 印出的連結（後面的「WebRTC 入口」） | relay 能直接連到 iPhone（中間沒有 NAT）就可以 |
| 兩個都用 | `--tailnet --lan` | 跟只用 tailnet 一樣 | 經 tailnet |
| 協助 | 不加任何參數（例如在 Windows 上雙擊），或用安裝程式，在 iPhone 的 Wi-Fi 上的電腦跑 | 它的 WebRTC 入口，掃它印的 QR code，當網頁的連線 | 可以：relay 連 iPhone 的 Wi-Fi IP |
| 只配對 | `--out pair` | 它的 WebRTC 入口，只用來配對，網頁自己的連線照舊走上面任一種（或別的 relay） | 不經它：它不替網頁連任何地方 |
| 在裝置上 | `--in self`（在 iPhone 自己的 iSH 裡，安裝程式在 iSH 上就跑它），加上 LocalDevVPN | 它的 WebRTC 入口，用它印出的連結（一直能用）當網頁的連線 | 可以：relay 連 `10.7.0.1`，LocalDevVPN 把它繞回這支 iPhone |

有 `--tailnet` 的兩種都可以再加 `--exit-node`，讓 Apple 和 anisette 的連線、區網位址改從 exit node 出去。

### Go 版的 socket 擴充（2026-12-02）

原本內建在 relay 裡的區網配對（`pairing.wispproxy.internal`）拿掉了：relay 要維持通用，不跑本專案的協定。改成一個通用的 Wisp v2 擴充，讓網頁自己做配對小幫手做的事：開 TCP listener 等 iPhone 連進來，用 UDP 送 mDNS 廣播。完整的規格在 [sockets.md](sockets.md)（英文），瀏覽器端照它寫。

- 協商：只在 Wisp v2。relay 的 INFO 列出擴充 `0xF0`（私有範圍），內容一個位元組，版本 `1`；客戶端的 INFO 也列出它才能用。沒有協商時，下面的 stream 類型當成未知類型拒絕（`0x41`），SOCKOPT 會關掉它的 stream（`0x41`），INTERFACES 不理（在 stream 0 回 CLOSE 會結束整條連線）。
- TCP listener（CONNECT 的 stream 類型 `0xF1`，host 和 port 是要綁的本機位址和埠；`""` 是所有位址，埠 0 讓系統挑）：成功回 BOUND（`0xF1`），內容是實際的埠和連得到的位址（綁所有位址時，列出主機所有啟用、非 loopback 網卡上該位址家族的位址，不含 zone）。每條連進來、規則的 `from` 允許的連線變成一條新 stream，ID 由 relay 挑（最高位元是 1），在 listener 的 stream 上用 ACCEPT（`0xF2`：新 stream ID、對方的埠、對方的位址）通知，之後跟一般 TCP stream 一樣：relay 先送 CONTINUE，DATA 和 CLOSE 照舊，流量控制也一樣。`from` 不允許的連線、或超過 `max_streams` 的連線直接關掉並寫記錄，不通知網頁。客戶端關掉 listener 的 stream 就停止 listen，已經接受的連線不受影響。listener 上收到 DATA 或 SOCKOPT 就關掉它（`0x41`）。
- UDP socket（stream 類型 `0xF2`）：成功回 BOUND，接著 CONTINUE。不 connect：每個 DATA 是一個 datagram，開頭是埠（u16）、位址長度（u8）、位址（UTF-8），再接資料；網頁送的是目的地，relay 送的是來源。`""` 會在同一個埠上各綁一個 IPv4 和 IPv6 socket（規則涵蓋哪個家族就綁哪個）。目的地只能是 IP（IPv6 可以帶 zone，例如 `ff02::fb%en0`）；網域、埠 0、格式錯誤都會關掉 stream（`0x41`）；沒有 `allow.udp` 規則涵蓋的目的地也會關掉 stream（`0x48`）並寫記錄。`from` 不允許的來源，datagram 丟掉並寫記錄（每個來源記一次）。
- SOCKOPT（`0xF3`）：多播網卡（網卡名稱、它的一個 IPv4 位址，或 `*`：每個多播 datagram 從 INTERFACES 標成 `lan` 的每張網卡各送一次）、多播 TTL／hop limit、加入群組（群組位址，可以加 `%` 和網卡名稱或 `*`，沒寫就是所有 `lan` 網卡；群組必須在某條 `allow.udp` 規則裡，任何埠都算）、多播 loopback。選項跟前後的 datagram 照順序套用；在 BOUND 之前送來的會等綁好再套。選項被拒或失敗就關掉 stream：值不對、找不到網卡、群組家族不對是 `0x41`，群組沒有規則涵蓋是 `0x48`，系統拒絕是 `0x03`。
- INTERFACES（`0xF4`，stream 0）：客戶端送空的請求，relay 回 JSON：主機所有啟用、非 loopback 的網卡，`[{"name","index","lan","addrs":["192.0.2.10/24", …]}]`。`lan` 用跟 PEERS 的 mDNS 一樣的規則（`netif` 套件，從原本的配對程式碼搬來）：啟用、支援多播、不是 loopback 或點對點、名稱不像通道或虛擬網卡、有私有 IPv4。`"arrived": true`（2026-12-02）標出這條連線進來的本機位址所在的網卡：WebRTC 是網頁的檢查送到的那個位址（每個位址一個 socket，見下面的 WebRTC 入口），WebSocket 是 TCP 連線的本機位址。最多一張；位址不在任何列出的網卡上時（tsnet 自己的網路堆疊、loopback 上的反向代理）就沒有。網頁要對它來的那個網路廣播（替它所在的 iPhone 發 mDNS），就用這張網卡，沒有標記時用所有 `lan` 網卡。列不出網卡的主機（iSH）回 `[]`（2026-12-03，見後面的「iSH 和單播的 mDNS 宣告」）。
- 規則：設定檔多兩種白名單，範本也能帶：
  - `[[allow.listen]]`：`protocols`（`tcp`、`udp`，預設兩個都有）、`address`（可以綁的本機位址，CIDR）、`ports`（本機埠；`"0"` 讓系統挑，只能單獨寫，不能放在範圍裡）、`from`（誰可以連進來或送進來，CIDR；不寫就是「本機區網」的位址：私有位址（RFC 1918、ULA）、link-local、CGNAT 和 tailnet、loopback）。要綁某個家族的未指定位址（`0.0.0.0`、`::`），規則的 `address` 必須是整個家族（`0.0.0.0/0` 或 `::/0`）；`""` 綁所有被涵蓋的家族，都沒有就擋掉。
  - `[[allow.udp]]`：`cidr` 加 `ports`，datagram 能送去哪裡（只能寫位址，不能寫網域），也是能加入的多播群組。`cidr` 也可以寫 `"local"`（2026-12-03）：跟 `from` 的預設一樣的「本機區網」位址，都是單播，所以不涵蓋任何群組。
  - 上限：`max_listeners`、`max_udp_sockets`（每條 WebSocket 或 data channel，預設各 8，0 表示不限），也算進 `max_streams`。超過回 `0x49`。
  - 每次拒絕都寫進記錄，寫出是哪個客戶端、為什麼。
- 生命週期：listener 和 socket 跟著自己的 stream 和整條連線；連線結束就全部關掉。
- `sideinstall` 範本加了配對要用的規則：IPv4 和 IPv6 的 TCP listener（埠 50890 或讓系統挑），IPv4 的 UDP socket（讓系統挑埠），可以送到 mDNS 群組 `224.0.0.251` 的 5353 埠（只有 IPv4：範本的 UDP socket 只綁 IPv4），以及本機區網位址的 5353 埠（`cidr = "local"`，2026-12-03：直接單播給 iPhone 自己的位址）；`from` 都不寫，只收本機區網的位址。`--dev` 透過範本也有這些規則。`pairing` 範本（2026-12-02）只有這些規則，給 `--out pair` 用。
- 測試經真的 Wisp WebSocket 跑：協商、listener 綁定和兩條連線雙向傳資料、`from` 拒絕、關掉 listener 但保留已接受的 stream、loopback 上的 UDP、目的地被擋、SOCKOPT（網卡清單和多播用注入的假實作，不送真的多播）、INTERFACES（含 WebSocket 和 WebRTC 的 `arrived`）、上限、設定檔錯誤。真的多播和在區網上配一支 iPhone 還要實機測。

### Go 版的 WebRTC 入口（2026-12-02）

https 網頁只能連 `wss://`，而且對方的憑證要被信任；區網裡的 relay 通常沒有。WebRTC 不需要 CA：憑證的指紋放在連結裡。做法跟 PairingHelper 的 `src/rtc` 一樣，網頁端是 Sideinstall Web 的 `lib/helper-rtc.ts`。

- `--rtc <位址>`（UDP，例如 `:8791`）：接 WebRTC data channel 上的 Wisp。每個本機位址一個 UDP socket（2026-12-02 起）：`--rtc` 沒指定位址（或是未指定位址）時，主機所有啟用網卡的每個位址各綁一個（含 loopback；link-local IPv6 帶 zone），都在同一個埠，每 30 秒重看一次，新位址綁上、消失的位址關掉，連結的位址變了就再印一次；指定位址時只綁那一個。這樣回覆從網頁送到的那個位址發出，session 也知道網頁是從哪個位址進來的（INTERFACES 的 `arrived`）。網頁用來源位址（RFC 7983：STUN 是 0–3，DTLS 是 20–63）和網頁的 ufrag 分辨。有 `--tailnet` 而且 `--rtc` 沒指定位址時，tailnet 節點的 IPv4 也在同一個埠上接（經 tsnet）。列不出主機的位址（iSH）或一個都沒有時，改綁 `0.0.0.0` 和 `::`（2026-12-03，見後面的「iSH 和單播的 mDNS 宣告」）。
- 狀態檔（`--rtc-state`，預設在使用者設定目錄的 `wispproxy/rtc.json`，JSON，權限 0600）存 ICE ufrag（8 個英數字）、ICE 密碼（24 個）和自簽的 ECDSA P-256 憑證，重開後連結照樣能用。`--rtc-rotate` 換一組新的，舊連結就失效。
- 啟動時印出連結和終端機 QR code（用 tailscale 本來就依賴的 `github.com/skip2/go-qrcode`；終端機支援顏色時，用白底黑碼畫，深色和淺色終端機都掃得到）：`<網站>#/settings?relay=<ip>:<埠>,…&rtc=<ufrag>.<密碼>.<指紋>`。位址是 `lan` 網卡的 IPv4（或 `--rtc` 指定的位址；列不出位址的主機用預設路由的 IPv4），有 `--tailnet` 時節點上線後再印一次，加上 tailnet 的 IPv4；指紋是憑證的 SHA-256，base64url 不補等號（43 個字元）。`--link pair` 改開配對頁：`<網站>#/devices?pair&relay=…&rtc=…`，網頁只拿它來配對，自己的連線照舊（預設 `settings`，`--out pair` 時是 `pair`）。`--site` 改網站；沒給時依序用 `$SIW_SITE`、Windows 上 exe 的 Zone.Identifier 裡的 ReferrerUrl（從哪個網站下載的；直接從 GitHub 下載的不算），最後是 `https://sideinstall.github.io/`，跟原本的配對小幫手一樣。
- relay 是 ICE-lite，看不到網頁的 answer：只回答 STUN binding request，USERNAME 要是「relay 的 ufrag、冒號、網頁的 ufrag」，MESSAGE-INTEGRITY 用 relay 的密碼驗過（有 FINGERPRINT 也要對），來源位址要是 `--in` 讓進來的（預設是上面的「本機區網」位址）；回答帶 XOR-MAPPED-ADDRESS、MESSAGE-INTEGRITY 和 FINGERPRINT。其他的一律不回，並寫進記錄。DTLS 只收通過檢查的位址送來的。
- DTLS 1.2（relay 當伺服器，要求 extended master secret；瀏覽器提 use_srtp 也照答）、SCTP 和 data channel 都用 pion（`github.com/pion/dtls/v3`、`sctp`、`datachannel`、`stun/v4`），不自己寫。網頁要出示憑證（WebRTC 本來就這樣），平常不檢查：網頁的 answer 和指紋傳不回來，連結裡的密碼才是憑據，連結要當密碼看待；只有貼了網頁的 answer 時才比對（見下面的「answer」）。
- 網頁開預先協商的 data channel，id 0，有序、可靠，不跑 DCEP。每則訊息是一個 Wisp 封包，雙向最多 262144 位元組；binary（PPID 53）和 string（51）都收，空訊息不理；relay 只送 binary。之後是 Wisp v2，relay 先送 INFO，再來跟 WebSocket 完全一樣的 session：同樣的規則、上限、記錄和 socket 擴充，只是沒有 `Origin` 可以檢查。可以同時連好幾個網頁（最多 32 個）。
- 網頁第一次通過檢查後 30 秒內要開好 channel；60 秒沒有檢查也沒有 DTLS 就斷掉（瀏覽器每幾秒會做 ICE consent 檢查）。session 結束時 relay 送 SCTP ABORT 和 DTLS close_notify，之後 2 分鐘不再回答那個網頁的檢查，讓瀏覽器知道連線斷了。
- 測試：用 pion/webrtc 扮演瀏覽器，照 `helper-rtc.ts` 的 `offerSdp` 從連結組出 offer、回答、開 id 0 的 channel，跑完整的 Wisp v2（INFO、CONNECT 到測試規則允許的本機 TCP echo、雙向傳資料）；密碼錯、ufrag 錯、來源不是 `--in` 讓進來的 STUN 都不回。兩個本機位址（Linux 上是 127.0.0.1 和 127.0.0.2，macOS 上是 127.0.0.1 和 ::1）各一個 socket 時，每個位址的檢查都從那個位址回覆，INTERFACES 標出網頁連進來的那張網卡；位址消失就關掉它的 socket。真的 Safari 經 WebRTC 連還要實機測。

### Go 版的 answer：主機擋掉連入時（2026-12-02）

主機的防火牆擋掉連進來的 UDP（例如 Windows Defender 防火牆的詢問被拒絕）時，網頁的檢查到不了 relay。主機防火牆會放行對送出去的封包的回覆，所以讓 relay 先敲門。完整規格在 [sockets.md](sockets.md) 的「Answer」，網頁端是 Sideinstall Web 的 `lib/relay-rtc.ts`（`answerText`）。

- 網頁連不上幾秒後顯示一行 answer（也有 QR code）：`siw-answer:1.<ufrag>.<密碼>.<指紋>.<host:port>,…`。候選可能是 mDNS 名稱（`<uuid>.local`），IPv6 加方括號。`rtc.ParseAnswer` 先切出前四個以點分隔的欄位，剩下的是候選清單（裡面也有點）；版本不是 1、缺欄位、字元不對、指紋不是 43 個字元的 base64url、候選不是 IP 也不是 `.local` 名稱，都會說明原因。
- 開 `--rtc` 時（不管是不是只開 WebRTC 入口），stdin 是終端機或 pipe 才讀，一次一行：是 answer 就處理，其他的行印一句說明，空行不理；讀到結尾就安靜地停，所以 stdin 是 `/dev/null` 的服務不受影響。在終端機背景執行（`wispproxy … &`）時忽略 SIGTTIN，讀取失敗（EIO）就等回到前景再讀，程式不會被停住。Windows 主控台的貼上用一般的逐行讀取。
- `.local` 名稱用一次性的 mDNS 查詢解析：從 `lan` 網卡送出 A 和 AAAA 的問題（legacy unicast，加 QU 位元），最多等 2 秒，每個名稱都有位址後再多收 250 毫秒；解析不到的候選寫進記錄後跳過。解析出來的位址跟 IP 候選一樣要是 `--in` 讓進來的。
- 敲門：從每個位址族相同（範圍也相同：都是 loopback、都是 link-local，或都不是）的 WebRTC socket，對每個候選送 5 個 STUN Binding request，間隔 400 毫秒：USERNAME `<網頁 ufrag>:<relay ufrag>`、PRIORITY、ICE-CONTROLLED（隨機的 64 位元 tie-breaker）、用網頁密碼算的 MESSAGE-INTEGRITY、FINGERPRINT，用 pion/stun 組。網頁回的 Binding response 會被認出來並寫進記錄，不當成錯誤；之後網頁自己的檢查進得來，照原本的方式回答。
- 網頁的指紋依網頁的 ufrag 記 2 分鐘：從帶著這個 ufrag 的檢查通過的位址來的 DTLS 握手，客戶端憑證的 SHA-256 必須相符（pion/dtls 的 `VerifyPeerCertificate`），不符就斷掉並寫一行記錄。沒貼 answer 的網頁跟以前完全一樣。
- 只開 WebRTC 入口時印的步驟多一行「If the page shows a line starting with siw-answer, paste it here and press Enter.」（stdin 不是終端機或 pipe 時不印）；其他情況在終端機上記錄一行同樣意思的提示。記錄寫出候選、解析結果、敲門的位址和次數，從不寫密碼。
- 測試：parser（mDNS 名稱、IPv6、錯的版本、垃圾）；用 pion/stun 驗敲門封包（USERNAME、用網頁密碼的 integrity、ICE-CONTROLLED、PRIORITY、FINGERPRINT、間隔）；用注入的 reader 餵 stdin；用注入的 resolver 解析 mDNS（mDNS 回應的解析另有單元測試）；端對端：socket 前面接一個只放行回覆的假防火牆，pion/webrtc 扮的網頁先連不進來，照 `answerText` 從它的 local description 組出 answer（127.0.0.1 候選換成 `<uuid>.local`）交給 relay，敲門之後 channel 打開、跑 Wisp v2；記住的 ufrag 出示別的憑證會被拒絕。真的 Windows 防火牆和 Safari 還要實機測。

### Go 版的 relay 資訊擴充：PEERS 和 STATUS（2026-12-02）

網頁原本經 HTTP 問的（`/api/peers`、`/api/status`）改在 Wisp 連線裡問，WebSocket 和 WebRTC 都一樣，也只有能用這個 relay 的網頁問得到。完整的規格在 [sockets.md](sockets.md) 的「Relay information」。

- 協商：relay 的 INFO 列出擴充 `0xF1`，內容一個位元組，版本 `1`；客戶端的 INFO 也列出它才能用。沒有協商時，下面兩種請求都不理。
- PEERS（`0xF5`）和 STATUS（`0xF6`）都在 stream 0：客戶端送空的請求，relay 回 JSON，照請求的順序回答（mDNS 要找 1.5 秒的 PEERS 會擋住後面的 STATUS，但不擋其他 stream）。PEERS 的內容跟原本的 `/api/peers` 一樣；STATUS 跟 `/api/status` 一樣，多 `outbound`（relay 替網頁做什麼：`pair`、`sign`、`full`，用設定檔時是 `custom`）和 `inbound`（服務誰：`self`、`lan`、`custom`），見後面的「Sideinstall Web 用的 relay」。2026-12-03 起 STATUS 還多一個這條連線自己的 `session`（`relay_ip`、`peer_ip`，見後面的「iSH 和單播的 mDNS 宣告」）。
- `GET /api/peers` 拿掉了（404）：這份清單會透露 relay 後面有哪些裝置，只在連線裡回答。`GET /api/status` 留給人用 curl 看，網頁改用 STATUS。版本改成 0.2.0。

### Sideinstall Web 用的 relay：`--out`、`--in`、`--ice`（2026-12-03）

這些改動在 v0.3.0 發行（Go 版的版本改成 0.3.0；Swift relay 有自己的版本，改成 1.1.0）。網頁還沒對外公開，所以舊的 `--pairing`、`--on-device`、`--rtc-from` 直接拿掉，沒有留相容的寫法。

只開 WebRTC 入口的 relay（沒有 `--listen`、`--tls-cert`、`--acme`、`--tailnet`、`--dev`），UDP 50891（小幫手原本的埠，`--rtc` 可以改），取代原本的配對小幫手（PairingHelper）。不加任何參數啟動（在 Windows 上雙擊）就是它；出錯時，stdin 是終端機的話會等使用者按 Enter 才結束，視窗不會一閃就關掉。它有三個互相獨立的設定（加 * 的是預設值）：

- `--out`，替網頁做什麼（STATUS 的 `outbound`）：
  - `pair`：只用內建的 `pairing` 範本：TCP listener 在 `0.0.0.0/0` 和 `::/0`，埠 `0` 和 `50890`；IPv4 的 UDP socket（讓系統挑埠），可以送到 `224.0.0.251:5353`，以及本機區網位址的 5353 埠；沒有 `allow.tailnet` 和 `allow.internet`，不替網頁連任何地方。
  - *`sign`：配對加簽署安裝。內建的 `sideinstall` 範本，加上寫在程式裡、不放進範本的 `allow.tailnet` 規則（範本本身不變，因為 VPS 上的 relay 也用它）：`10.7.0.1/32`（LocalDevVPN 繞回 relay 所在的這台）、`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`（區網上的 iPhone），埠 `49152-62077` 和 `62079-65535`（不含 lockdownd），直接從本機連。`--check` 會列出這些規則。
  - `full`：什麼都能連，任何位址和埠、任何主機名稱（不管解析到哪裡）。除錯用，或網頁要用的主機被擋時用，啟動時會警告。`--allow-all` 是同一件事的簡寫（2026-12-31）；Swift relay 改第一行的 `allowAll`，Python relay 改第二行的 `ALLOW_ALL` 也一樣。`--allow-all` 和 `mac-ani.jkcoxson.com` 從 v0.4.0 起有。
  - 用 `--config 檔案` 代替 `--out`：設定檔自己的規則（`custom`）。`--out` 和 `--config` 不能一起用，`--dev` 有自己的規則。
- `--in`，服務誰（STATUS 的 `inbound`）：誰的 WebRTC 檢查會被回答，以及誰能連進網頁開的 listener、送到網頁的 UDP socket（在規則自己的 `from` 之外再多一道）：
  - `self`：只有這台自己：loopback、這台的位址（會重讀；在 iSH 這種列不出位址的主機上用預設路由的位址），以及 `10.7.0.1`（LocalDevVPN 把裝置自己的流量從這個位址繞回來）。區網上的主機可以偽造來源是 `10.7.0.1` 的檢查（它還要有連結裡的密碼），但完成不了 ICE 和 DTLS：回覆會進 VPN 通道，回到這台裝置。
  - *`lan`：本機區網位址（私有位址、link-local、CGNAT 和 tailnet、loopback），以及這台主機自己的網卡所在的網段（每 30 秒重讀；列不出網卡的環境，例如 iSH、Termux，就沒有），所以區網直接發公網 IP 的情況（例如學校的 Wi-Fi）也能用。其他地方的「本機區網」也是這一組：listener 預設的 `from`、`allow.udp` 的 `cidr = "local"`；`sign` 也會連這些網段上裝置的埠。
  - 用逗號分開的 CIDR，也可以混著上面兩個字（`custom`）。
- `--ice`，入口的 ICE 帳號密碼和 DTLS 憑證：
  - `random`：每次啟動都重新產生，上次的連結就不能用了。
  - `fixed`：產生一次後存在 `--rtc-state`（預設是使用者設定資料夾的 `wispproxy/rtc.json`），重開後連結照樣能用；沒有使用者設定資料夾（沒有 `$HOME`）時改用 `random` 並警告。`--rtc-rotate` 會換新的。不是用裝置資訊算出來的，因為那樣別人也算得出來。
  - 預設：`--in self` 時是 `fixed`（別人用不了這個連結），有給 `--rtc-state` 時也是；其他是 `random`。

連結：`--in self` 時第一個位址是 `10.7.0.1:<埠>`，後面接一般的位址（列不出位址時用預設路由的），所以只要 LocalDevVPN 連著，換了網路也能用；它只寫在記錄裡，不印 QR code，因為是在同一台裝置上打開。其他情況是一般的位址，在標準輸出印步驟、QR code 和連結（給人看，照小幫手的寫法；Windows 上提醒防火牆問的時候允許）。`--out pair` 時連結開配對頁 `<網站>#/devices?pair&relay=…&rtc=…`（網頁只拿它來配對，自己的連線照舊），其他開設定頁 `<網站>#/settings?relay=…&rtc=…`（網頁把它當成自己的連線）；`--link pair|settings` 可以改。

協助時的步驟：用 iPhone 的相機掃 QR code，網頁把這台電腦當成連線；在網頁的「裝置 › 加入 iPhone › 無線配對 › 直接」配對，到 iPhone 的「設定 › 隱私權與安全性 › 開發者模式」點「與…配對」，輸入網頁顯示的代碼；之後就能安裝。

### Go 版的 iSH 和單播的 mDNS 宣告（2026-12-03）

網頁讓 iPhone 配對時，要在 iPhone 的網路上用 mDNS 宣告自己。原本一律送到多播群組 `224.0.0.251:5353`；現在多一種做法：把同一個封包（網頁自己組的 DNS 回應）單播到 iPhone 自己的 Wi-Fi IPv4 位址的 5353 埠。iOS 的 mDNSResponder 送出 QU 查詢後 2 秒內，會收下來源位址跟收到它的網卡在同一個子網路的非多播 mDNS 回應。這樣區網裡的 relay 可以用，在 iPhone 自己的 iSH 裡跑的 relay 也可以用（iSH 是在 iOS 上模擬 x86 Linux 的 App，沒有多播的 entitlement，沒有 AF_NETLINK，也沒有 SIOCGIFCONF，所以 Go 的 `net.Interfaces()` 在那裡會失敗）。網頁要決定用哪一種、送到哪裡，得知道 relay 自己的位址和網頁從哪個位址連進來。

- STATUS 多一個這條連線自己的 `"session": {"relay_ip": "<ip>", "peer_ip": "<ip>"}`，WebSocket 和 WebRTC 都有。兩個都是不帶埠和 zone 的 IP（IPv4-mapped IPv6 寫成 IPv4）；不知道的就不寫，兩個都不知道就整個 `session` 不寫。
  - `relay_ip`：這條連線進來的本機位址，就是 INTERFACES 的 `arrived` 用的那個：WebSocket 是 TCP 連線的本機位址，WebRTC 是網頁的檢查送到的位址。它是未指定位址（`0.0.0.0`、`::`）或 loopback 時，改用預設路由的 IPv4：對 `192.0.2.1:9` 做一次 UDP「connect」再讀本機位址，不會真的送出封包（`netif.DefaultRouteIPv4`）。這個也失敗或是 loopback 就不寫。
  - `peer_ip`：WebSocket 是 TCP 連線的對方位址（`r.RemoteAddr`，不採信 `X-Forwarded-For`），WebRTC 是網頁的檢查送來的來源位址。loopback 照實回報，網頁把它當成不知道。
  - `/api/status` 也帶 `session`，內容是那個 HTTP 請求本身的連線。
- 列不出網卡的主機（iSH）：INTERFACES 回 `[]`，連線照舊，失敗只寫一次記錄。`--rtc` 沒指定位址、又列不出位址或一個位址都沒有時，只綁 `0.0.0.0:<埠>`，綁得起來的話再加 `[::]:<埠>`（WebRTC 的 socket 因此改用 `udp4`、`udp6` 綁，兩個才能共用一個埠），寫一次記錄；之後照樣每 30 秒重列一次，列得出來就換回每個位址一個 socket。連結裡的位址是預設路由的 IPv4。一般主機上 `--rtc` 的行為不變。
- `allow.udp` 接受 `cidr = "local"`（就是這個字，前後的空白不算）：跟 `allow.listen` 預設的 `from` 同一組「本機區網」位址（`config.IsLocalAddress`：私有位址、ULA、link-local、CGNAT 和 tailnet、loopback）。這些都是單播位址，所以不涵蓋任何能加入的多播群組。Go 版和 `rust/relay-config`（`UdpRule.cidr` 改成 `Option<Cidr>`，`None` 就是 `local`）都支援。
- `pairing` 和 `sideinstall` 範本各多一條 `cidr = "local"`、`ports = ["5353"]`，讓宣告可以單播給 iPhone 自己的位址。
- iSH 沒有 `accept4`：Go 在 linux/386 上用 socketcall(SYS_ACCEPT4) 接 TCP 連線，在 iSH 裡會失敗（ENOSYS，直接呼叫 accept4 也一樣），只有 socketcall(SYS_ACCEPT) 能用。所以 relay 接 TCP 的地方（socket 擴充的 listener、WebSocket 和 HTTP 的 listener）都包一層 `server.WrapListener`：只有 linux/386 會換掉 Accept，第一次遇到 ENOSYS 就永久改用 socketcall(SYS_ACCEPT)（listener 是非阻塞的，等的時候交給 poller），新的 fd 用 `net.FileConn` 包成連線（它會 dup 成非阻塞、close-on-exec，對方位址也是對的，socket 擴充的 `from` 規則靠它），並寫一次記錄；其他平台原封不動。實機上的 iSH 也確認過：`net.Interfaces()` 回「route ip+net: netlinkrib: invalid argument」、對 `192.0.2.1:9` 的 UDP connect 拿得到 iPhone 的 Wi-Fi IPv4、送到自己 Wi-Fi IP 的 5353 埠可以，送到 `224.0.0.251:5353` 和 `255.255.255.255` 是「no route to host」。
- 發行版多一個 `wispproxy-lite-linux-i386`（32 位元 x86 的 Linux，`GOARCH=386`，跟其他 lite 一樣用 `no_tailnet`），給 iSH 用。`install.sh` 認得 iSH（`uname -r` 的結尾是 `-ish`，或 `uname -m` 是 i386、i486、i586、i686），就下載這個版本；執行前先在背景跑 `cat /dev/location > /dev/null &`，讓 Safari 在前景時 iSH 也繼續跑，結束時用 trap 把它停掉；並提醒一句：iSH 的定位權限要設成「永遠」，問到「區域網路」時要允許。iSH 沒有 curl 時改用 `wget -qO- <網站>/relay.sh | sh`。（後來改成只看架構挑版本，保活也不再自動偵測，改成明確的 `--keepalive ish`，見下面的安裝程式。）
- 測試：Go 和 Rust 的 `cidr = "local"`（解析、拼錯、`udp_allowed`、不能加入群組）和兩份範本；`sessionInfo` 的各種位址（未指定位址、loopback、IPv4-mapped、帶 zone 的 link-local、沒有預設路由）；WebSocket 和 WebRTC 的 STATUS `session`（用注入的預設路由）；INTERFACES 列不出網卡時回 `[]`、只記一次、連線照舊；`--rtc` 列不出位址時綁 `0.0.0.0` 和 `::`、連結用預設路由，列得出來時換回每個位址一個 socket；`WrapListener` 在一般平台照常接連線，linux/386 另有一個假裝 ENOSYS 的測試（這台 Mac 跑不了 386，只確認編得過）。在真的 iSH 和 iPhone 上單播宣告和整個配對流程還要實機測。

發行版：每個 `v*` tag 由 GitHub Actions（`.github/workflows/release.yml`，在 macOS runner 上跑 `scripts/build.sh`）產生 `wispproxy-linux-x86_64`、`-linux-aarch64`（靜態，CGO 關掉）、`-macos`（用 lipo 合成的 universal）、`-windows-x86_64.exe`，以及不含 tailnet 的 `wispproxy-lite-*`（build tag `no_tailnet`，不含 tsnet，`--tailnet` 和 `--exit-node` 會說「not in this build」；lite 另外多一個給 iSH 的 `wispproxy-lite-linux-i386`），加上 `SHA256SUMS`。tag 必須跟 `wispproxy --version` 一樣。去掉符號後的大小（linux-x86_64）：完整版約 24 MB，lite 約 10 MB。

安裝程式 `install.sh`（放在 repo 根目錄，取代小幫手的 `helper.sh`）：從最新的 release 下載這台機器的 lite 版到 `$TMPDIR`，用 release 的 `SHA256SUMS` 檢查，再用預設值（協助）加上 `sh -s --` 後面的參數執行。它只依機器的架構挑版本（`i386` 到 `i686` 的 Linux，例如 iPhone 上的 iSH，下載 `linux-i386`），參數原樣傳下去，不把模式綁在平台上。有 `--in self` 時，執行檔放在 `~/.local/bin`，並問一次要不要在打開 shell 時自動啟動（在 `~/.profile` 加一段有標記、帶同樣參數的設定，記錄寫到 `~/.wispproxy.log`，刪掉那段就不再自動啟動），relay 已經在跑時只印出它的連結，並提醒安裝前先連上 LocalDevVPN。保活（2026-12-03）跟 relay 分開，用安裝程式自己的 `--keepalive <方式>` 指定，不傳給 wispproxy：iOS 上能跑 relay 的 App（iSH、a-Shell、Minis、Swift Playgrounds、Scriptable、rootshell）讓自己在 Safari 前景時繼續執行的方法都不一樣，所以由使用者選，不靠偵測。目前有 `ish`（在背景讀 `/dev/location`，relay 結束時停掉；沒有 `/dev/location` 就直接報錯；自動啟動那段也會帶上）和預設的 `none`。網頁的 relay 說明在「對象」選「自己」、平台選 Linux / macOS 時多一排「保活方式」（iSH；無：iPad 上把 App 和 Safari 開成多視窗並排、兩個都在前景，或是在電腦上），選 iSH 時指令改用 `wget -qO-` 並加上 `--keepalive ish`，選無時先試 curl、沒有再用 wget（iPad 上的 iSH 也沒有 curl）。它的 `# published-site` 那一行由發布網站的 `scripts/publish-site.sh` 填上網站的網址（網站上叫 `relay.sh`），`$SIW_SITE` 可以蓋過它。Windows 直接下載 `wispproxy-lite-windows-x86_64.exe` 雙擊；只要配對就下載 `wispproxy-lite-windows-x86_64-pair.exe`。它是同一個程式，不帶參數啟動時，檔名裡的 `-pair` 等於 `--out pair`、`-self` 等於 `--in self`。

### Go 版的 WireGuard 迴環：`--wg-key`（2026-12-04）

LocalDevVPN 把裝置送往 `10.7.0.1` 的流量交換來源和目的後送回裝置本身，裝置自己的服務（lockdownd、配對和通道的 listener）看到的連線來自 `10.7.0.1`，不是來自本機，relay 也在那裡連到它們。`--wg-key <私鑰>` 讓 relay 對 WireGuard App 做同一件事，就不需要 LocalDevVPN：

- `wgloop/` 是最精簡的 WireGuard 端點：回應握手（Noise IKpsk2），把每個資料封包的 IPv4 或 IPv6 來源和目的交換後，送回它來的地方（檢查碼是兩者的和，交換後不用重算）。它從不主動握手。刻意不做：cookie（沒有負載過高模式）、重送視窗、握手時間戳檢查、預先共用金鑰。
- `--wg-peer <公鑰>`：只回應這把公鑰（WireGuard App 的）；不給就回應任何公鑰，反正每個對方只會拿回自己的封包。
- `--wg-listen <位址>`：預設 `127.0.0.1:51820`；給 `:51820` 的話，別台主機上的 WireGuard 客戶端也能用（封包經過網路送回它）。
- `--wg-genkey` 印一組新的私鑰和公鑰後結束。`--wg-key` 只是在 relay 原本服務的東西之外多加這個迴環，不會單獨讓 relay 開始服務。
- WireGuard App 的通道（從頭建立）：位址填 `10.7.0.1` 以外的任何位址（例如 `10.7.0.2/32`）；對等的公鑰填 relay 記錄裡印的那把，端點 `127.0.0.1:51820`，允許的 IP `10.7.0.1/32`。
- Swift relay（`swift/wisp-relay.swift`，1.2.0）也有同一個迴環：`chosenWireGuard`，預設在 `.thisDevice` 時開，金鑰存在 App 的 UserDefaults，畫面上的「Share to WireGuard」把設定檔交給 WireGuard App；在 Mac 上用 `--wg-key`、`--wg-peer`、`--wg-listen`。迴環有自己的執行緒和 socket，不走 relay 的 queue，兩邊只透過 iOS 的路由接起來。
- Python relay（`python/wisp-relay.py`）是 Swift relay 給 a-Shell 用的移植版，指令列和記錄跟 Swift 版一樣，另外有迴環。在 a-Shell 裡不帶參數時：只服務這台（`--in self`）、開迴環（金鑰存在 `~/Documents/.ashell-wg.json`，WireGuard App 的設定檔寫到 `~/Documents/ashell-loop.conf`），並用 a-Shell 自己的瀏覽器（`internalbrowser`）打開帶連結的 Sideinstall Web。a-Shell 會把沒有 `%` 的網址整個 percent-encode（連 `#` 也會），所以給它的網址把 `relay=` 裡的 `:` 寫成 `%3A`。Bonjour 透過 `ctypes` 呼叫 dns_sd（跟 Swift 版一樣：註冊宣告、PEERS、解析 `.local`），沒有的話改送原始的多播、PEERS 列空的、`.local` 交給 `getaddrinfo`。`interop/swiftrelay` 的測試用 `SWIFT_RELAY_BIN` 指到執行它的腳本就能跑，在 macOS 上全部通過（STATUS 的名稱接受 `wisp-relay-python`）。
- 測試：`wgloop` 用 wireguard-go（WireGuard App 用的引擎，tailscale 的分支，`tun/tuntest` 的 channel TUN）當客戶端：IPv4 和 IPv6 封包交換後回來、同一個 session 連續 200 個封包、`--wg-peer` 擋掉別的公鑰、伺服器公鑰給錯就握不了手；`checkWGFlags` 的參數組合。另外在這台 Mac 上用 wireguard-go 加 gVisor netstack 的客戶端實測：在通道裡經 `10.7.0.1` 連回自己，100 MB 來回完整，連線撐過 2 分鐘一次的重新握手。實機上的 iSH 和 WireGuard App 還要測。

### 通用探測 API（選用）

只有量過、確定網頁經 Wisp 探測太慢時才做。規則全部由呼叫端提供，relay 不知道自己在找什麼：

```json
{
  "host": "100.101.102.103",
  "ports": ["49152-65535"],
  "exclude": [62078],
  "concurrency": 32,
  "connect_timeout_ms": 2000,
  "send": "<base64：連上後送出的位元組>",
  "expect_prefix": "<base64：回應開頭要符合的位元組>",
  "read_timeout_ms": 3000,
  "stop_after_matches": 1,
  "stop_after_consecutive_timeouts": 64
}
```

- 回應逐筆串流回傳，例如 `{"port": 55021, "state": "open", "matched": true}`。`state` 可能是 `open`、`refused`、`timeout` 或 `blocked`。
- 目的地一樣要通過白名單。每次能探測的埠數、同時連線數、每秒新連線數都有上限，上限寫在設定檔裡。
- 本專案呼叫時，`send` 填 RPPairing 的第一則 handshake，`expect_prefix` 填 RPPairing 封包開頭的魔術字。這則訊息不含機密。

## 6. 安全與設定檔

- 檢查 WebSocket 的 `Origin` 必須在設定檔的清單裡。WebSocket 沒有 CORS 保護，不檢查的話，任何網站都能拿 relay 當跳板。
- 用 Wisp V2 驗證金鑰。金鑰由 relay 產生，只在設定連結裡出現一次。
- **白名單分兩種，都寫在設定檔裡：**
  - **tailnet 目的地用 IP 白名單**：CIDR 加埠範圍。連線由 relay 自己的 TCP 堆疊送進 tailnet。
  - **網際網路目的地用網域白名單**：完整網域、後綴或萬用字元，加埠範圍。連線由執行環境原生的 TCP 送出。網域解析出來如果是私有位址或 loopback，一律擋掉，防止 DNS rebinding；不在白名單裡的直接 IP 也一律擋掉。
- 預設設定什麼都不放行。
- 匯入別人給的設定時（例如經連結匯入），要先把新增的放行規則列給使用者看，經確認才生效。不然網頁可以藉著匯入設定擴大自己的權限。
- relay 看到的全是加密資料：本專案的配對驗證是加密的，tunnel 是 TLS-PSK，Apple 流量在網頁裡做 TLS。

設定檔範例（給本專案用）：

```toml
# 內建範本：放行 iPhone 的配對和 tunnel 埠，加上簽署要用的 Apple 主機和 anisette。
templates = ["sideinstall"]

[access]
allowed_origins = ["https://<本專案網站>"]

[limits]
max_streams = 256
max_new_streams_per_second = 500
connect_timeout_ms = 2000
max_listeners = 8
max_udp_sockets = 8

# 自己加的規則，例如改用別台 anisette 伺服器：
[[allow.internet]]
hosts = ["anisette.example.net"]
ports = ["443"]
```

- 規則格式：
  - `[[allow.tailnet]]`：`cidr`（單一位址或 CIDR，IPv4、IPv6 都可以）加 `ports`。
  - `[[allow.internet]]`：`hosts` 加 `ports`。host 可以是完整網域；`*.example.com`（底下任何一層，不含 example.com 本身）；或最左邊那段裡有一個 `*`，例如 `p*-buy.itunes.apple.com`，`*` 不會跨過點。不接受 IP，也不接受 `*.com` 這種直接放在頂級網域下的萬用字元。
  - `[[allow.listen]]`、`[[allow.udp]]`：socket 擴充的白名單，見第 5 節「Go 版的 socket 擴充」。
  - `ports`：`"443"` 或 `"49152-65535"`；只有 `allow.listen` 可以寫 `"0"`（讓系統挑）。
  - 寫錯的鍵、格式不對的值，都會讓 relay 拒絕啟動，不會默默略過。
- 實作在 `rust/relay-config`（Rust）：解析、檢查、展開範本，以及判斷能不能連（`origin_allowed`、`tailnet_allowed`、`internet_allowed`、`is_public_address`，以及 socket 擴充的 `listen_rules`、`udp_allowed`、`udp_group_allowed`、`is_local_address`）。Go 原型照同一份格式。

### 內建範本

- 範本是只有 `description` 和 `[[allow.*]]` 規則的 TOML 檔，放在 `templates/`。範本不能設定 `allowed_origins` 或上限，所以引用範本不會讓別的網站連進來。
- 每份範本由一個編譯選項決定要不要內建。`sideinstall` 範本的 cargo feature 是 `template-sideinstall`，`pairing` 範本的是 `template-pairing`，**都預設開啟**；Go 版對應的 build tag 是 `no_sideinstall_template` 和 `no_pairing_template`（加了就不內建）。
- **iOS 上架版用 `--no-default-features` 編，不含任何範本**，App 裡就沒有本專案專用的東西（第 1 節）。設定檔引用了沒內建的範本時，relay 會直接報錯（「template `sideinstall` isn't built into this relay」），不會默默變成什麼都不放行。在 iOS 上要用，就把規則直接寫進設定檔。
- 範本的規則只能疊加。要縮小範圍（例如只放行自己 iPhone 的位址），就不要引用範本，把範本的規則複製到自己的設定檔再改。
- `sideinstall` 範本（`templates/sideinstall.toml`）放行五類：tailnet 裡的 iPhone、Apple 的登入和開發者主機、Apple 函式庫的下載、Mac 和 Windows 版的 anisette 伺服器，以及在區網配對要用的 socket 擴充規則。
  - tailnet：`100.64.0.0/10` 和 `fd7a:115c:a1e0::/48` 的 49152–65535 埠，但不含 62078（lockdownd，本專案用不到）。
  - 網際網路，只開 443 埠：
    - `gsa.apple.com`、`developerservices2.apple.com`：登入、雙重認證、ADI provisioning、開發者 API。2026-11-29 對照過 isideload 0.5.2 的原始碼和 GrandSlam 的 URL bag，這些步驟用到的網址都在這兩台。SideImpactor 另外放行的 `*.itunes.apple.com` 本專案用不到，所以不放。
    - `apps.mzstatic.com`：在網頁裡算 anisette 時，下載 Apple 的函式庫。
    - 跑 Mac 或 Windows 版的 anisette v3 伺服器：SideStore 官方的 `new.ani.sidestore.io`（Mac 版，也是網頁的預設值）和 `win.ani.sidestore.io`（Windows 版，2026-11-30 回 502），以及 `mac-ani.jkcoxson.com`（Mac 版，不是 SideStore 的，2026-12-31 加入，給 SideStore 的伺服器忙線時用）。[servers.sidestore.io](https://servers.sidestore.io/servers.json) 裡其他 SideStore 的伺服器（`ani.sidestore.io`、`.app`、`.zip`、`ani.846969.xyz`）跑 Android 版，Apple 現在不給它們的 anisette 開發者權限，所以不放（[code-architecture.md](code-architecture.md) 第 8 節）。改用別台的話，在自己的設定檔加一條。
  - 區網配對（socket 擴充）：TCP listener 在 `0.0.0.0/0` 和 `::/0`，埠 `0` 和 `50890`；UDP socket 在 `0.0.0.0/0`，埠 `0`；UDP 只能送到 `224.0.0.251/32` 和本機區網位址（`cidr = "local"`，單播給 iPhone 自己）的 5353 埠。都不寫 `from`，只收本機區網的位址。
  - M6（來源和更新）要從 GitHub Releases 下載 IPA 時，再決定要不要加進範本。
- `pairing` 範本（`templates/pairing.toml`，2026-12-02）只有上面區網配對那幾條規則，沒有 `allow.tailnet` 和 `allow.internet`。`--out pair` 只用它。

## 7. 憑證

1. 名稱是 `<relay名>.<tailnet>.ts.net`，透過 Tailscale 的 MagicDNS 解析到 relay 的 100.y。只有開著 Tailscale 的裝置解析得到。
2. tailnet 要先開啟 MagicDNS 和 HTTPS Certificates。
3. 申請流程：ACME 帳號金鑰和憑證私鑰都在 relay 本機產生；呼叫控制伺服器的 set-dns 設 TXT 記錄；完成 DNS-01 驗證。
4. 憑證效期 90 天，到期前自動續。憑證和金鑰都要存檔。
5. 機器名稱會公開在 Certificate Transparency 記錄上，所以 relay 名稱不要取成認得出是誰的名字。
6. Headscale：它的功能表列出支援 Serve，但沒寫 HTTPS 憑證，也沒有 ts.net 網域。退路是 Let's Encrypt 的 IP 憑證（derper 的 `--acme-ip-certs` 那套，要開 80 埠），或使用者自己的網域加 DNS-01。

## 8. 執行環境

| 環境 | 背景執行 | 建置 | 備註 |
|---|---|---|---|
| VPS、Pi、Mac 的 CLI | 不是問題 | 原生 | 正式版；可以用 systemd 或 launchd 常駐 |
| 我們自己的 iOS App | 每次任務用 `BGContinuedProcessingTask`（iOS 26 起） | 原生，`--no-default-features`（不含範本） | 不用 Network Extension，所以 5.4 不適用，個人帳號就能上架 |
| iSH | `cat /dev/location > /dev/null &`（iSH 官方 wiki 的做法，耗電；`install.sh --keepalive ish` 會跑） | `i586-unknown-linux-musl`；Go 版是 `wispproxy-lite-linux-i386` | iSH 是沒有 JIT 的 32 位元 x86 模擬，WireGuard 加密會很慢。屬於 2.5.2 風險類，只能當備案 |
| rootshell | 未知 | WASM，接 rootshell 的 socket ABI | 2.5.2 風險類，只能當備案 |
| Pythonista、Juno、a-Shell 的 Python | — | 不行 | 載入不了原生程式碼 |

### iOS App 的任務流程

1. 網頁需要中繼時，用通用連結或 URL scheme 叫起 relay App，參數帶上這次預計要傳的位元組數。
2. App 在前景送出 `BGContinuedProcessingTask`，總進度設成這個位元組數，用 `strategy = .fail`；然後自己打開 `https://<網站>/#job=...` 回到 Safari。
3. 進度回報實際轉送的位元組數。系統會在鎖定畫面顯示進度，附停止鈕。
4. 網頁透過 Wisp 告訴 App 工作結束，App 就結束任務；閒置太久也自動結束。
5. 識別碼要用 bundle ID 開頭，並列在 `BGTaskSchedulerPermittedIdentifiers` 裡。同一個識別碼註冊兩次，App 會被結束，所以每次用 `<bundle id>.relay.<UUID>`。
6. 系統結束任務的原因，可能是使用者按了停止，也可能是系統收回時間，兩者分不出來。

## 9. 建議的開發順序

1. **先用 Go 的 tsnet 做原型**：`ListenTLS` 自動處理 ts.net 憑證，`Dial` 直接連 iPhone，加上現成的 Wisp 伺服器。用它驗證模式 B 能跑通，並量直連與 DERP 的速度。這支原型也可以直接當 VPS 和 Pi 的正式版。範本用 `go:embed` 內建，build tag `no_sideinstall_template`、`no_pairing_template` 可以拿掉；`go:embed` 讀不到上層目錄，所以建置前用 `go generate` 把 `templates/` 複製進來。build tag `no_tailnet` 整個拿掉 tsnet，給 Sideinstall Web 用的 relay 的小執行檔（lite 版）。
2. **再寫 Rust 的可攜版**：sans-IO 核心加各環境的轉接層，給 iOS App、iSH、WASM 環境用。

## 10. 待驗證

- 同一支 iPhone 上兩個 tailnet 節點，外層 UDP 能不能直連。relay 送出的 UDP 是連到 iPhone 自己的 Wi-Fi IP 和 Tailscale App 的埠。失敗會退回 DERP，功能還在，只是變慢。
- tailscale-rs 的 disco 夠不夠讓 Tailscale App 改走直連。
- `BGContinuedProcessingTask` 送出後，App 自己開回 Safari，任務會不會被收掉；進度停住多久會被系統收回（例如等 Apple 雙重認證的時候）。
- 捷徑自動化叫起 App，算不算使用者的操作（關係到半自動續簽）。
- iSH 裡的實際傳輸速度。
- 網頁經 Wisp 探測配對埠的實際速度，決定要不要做通用探測 API。
- 審查：relay App 不碰 2.5.2，也不受 5.4 管，但它的用途是「讓網頁安裝 App」，審查會不會挑剔還不知道。

## 參考

- [tailscale-rs README](https://github.com/tailscale/tailscale-rs)
- [tailscale-rs ARCHITECTURE](https://raw.githubusercontent.com/tailscale/tailscale-rs/main/ARCHITECTURE.md)
- [Tailscale: Enabling HTTPS](https://tailscale.com/docs/how-to/set-up-https-certificates)
- [Tailscale: Custom DERP servers](https://tailscale.com/docs/reference/derp-servers/custom-derp-servers)
- [tsnet（ListenTLS、Dial）](https://pkg.go.dev/tailscale.com/tsnet)
- [Wisp protocol](https://github.com/MercuryWorkshop/wisp-protocol)
- [iSH wiki: Running in background](https://github.com/ish-app/ish/wiki/Running-in-background)
- [Headscale features](https://github.com/juanfont/headscale/blob/main/docs/about/features.md)
