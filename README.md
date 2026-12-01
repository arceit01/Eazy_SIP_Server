# Python SIP Server v1.02

使用 Python 3.10+ 標準函式庫執行，無需安裝第三方套件。從 `SIP` 資料夾啟動：

```sh
python3 sip_server.py
```

預設讀取程式旁的 `config.json`。可用 `--config /path/to/config.json` 指定其他檔案；修改後需重啟。

查看版號（輸出 `v1.02`）：

```sh
python3 sip_server.py --version
```

| 設定 | 預設 |
| --- | --- |
| SIP 伺服器 / 輸出代理 | `127.0.0.1:5080`（UDP） |
| SIP 網域 / 認證 realm | `sip.local` |
| 測試帳號 | `1001` / `secret1`、`1002` / `secret2` |

在同一台電腦的兩個 SIP 用戶端各設定一個帳號，將 SIP 伺服器設為 `127.0.0.1:5080`，關閉 TCP/TLS 並使用 UDP。兩邊註冊後，可由 `1001` 撥 `1002`，或用 `sip:1002@127.0.0.1:5080` 撥號。用戶端可用 OPTIONS 檢查服務連線。

若用戶端在其他 LAN 主機，把 `server.host` 和 `server.advertised_host` 改成伺服器的 LAN IP，將用戶端指向該 IP，並更換範例密碼。

每個帳號保留一筆註冊；註冊與對話狀態都在記憶體中。REGISTER 和初始 INVITE 使用 MD5 Digest（`qop=auth`）。支援 IPv4 或 IPv6 上的基本 UDP INVITE、ACK、CANCEL、BYE 代理；SDP 原樣轉送，RTP 音訊由用戶端直接傳送。適用於本機和 LAN 基本測試。

## `config.json` 設定說明

表中的值來自隨附的 [`config.json`](config.json)。除 `server.address_family` 和 `users[].expires_seconds` 外，以下欄位皆須提供。時間設定的單位是秒，布林值請使用 JSON 的 `true` 或 `false`。

### `server`：監聽與 SIP 路由

| 欄位 | 隨附值 | 說明 |
| --- | --- | --- |
| `address_family` | `"ipv4"` | 選填，使用 `"ipv4"` 或 `"ipv6"`；省略時使用 IPv4。每個服務程序只監聽所選的位址族。 |
| `host` | `"127.0.0.1"` | 綁定位址或主機名稱，須符合位址族。IPv4 用 `127.0.0.1` 供本機連線、`0.0.0.0` 監聽所有介面；IPv6 對應值為 `::1` 和 `::`。 |
| `port` | `5080` | UDP 監聽埠，整數 `1`–`65535`。用戶端也要使用此埠。 |
| `transport` | `"udp"` | 傳輸協定，目前只接受 `"udp"`。 |
| `domain` | `"sip.local"` | 伺服器接受的本機 SIP 網域或位址。`host` 和 `advertised_host` 也會被視為本機位址；其中任一值為 `127.0.0.1` 或 `::1` 時，也接受 `localhost`。 |
| `advertised_host` | `"127.0.0.1"` | 伺服器寫入 SIP `Via` 和 `Record-Route` 的位址或主機名稱，須可由用戶端連線且符合位址族，不能使用 `0.0.0.0` 或 `::`。 |

IPv6 本機測試可將 `server` 區塊改為：

```json
{
  "address_family": "ipv6",
  "host": "::1",
  "port": 5080,
  "transport": "udp",
  "domain": "sip.local",
  "advertised_host": "::1"
}
```

JSON 中的 IPv6 位址不加方括號，也不支援 `%介面名稱` 的 scope ID。SIP URI 和含埠的位址要加方括號，例如伺服器 `[::1]:5080`、撥號 URI `sip:1002@[::1]:5080`。若要讓 LAN 用戶端連線，可將 `host` 和 `advertised_host` 設為伺服器可達的 IPv6 位址；若 `host` 設為 `::`，`advertised_host` 仍須指定可達的位址。使用主機名稱時，須能解析到對應位址族的位址。

### `auth`：Digest 認證

| 欄位 | 隨附值 | 說明 |
| --- | --- | --- |
| `enabled` | `true` | 是否要求 `REGISTER` 與初始 `INVITE` 通過 Digest 認證。設為 `false` 時會略過密碼驗證；註冊帳號仍須列在 `users`。 |
| `realm` | `"sip.local"` | Digest 挑戰使用的認證領域，須為非空字串。這是認證參數，可與 `server.domain` 不同。 |
| `nonce_ttl_seconds` | `300` | Digest 挑戰中的 nonce 有效時間，整數 `1`–`86400` 秒；與註冊有效時間不同。 |

### `users`：帳號清單

`users` 至少要包含一筆帳號。每筆帳號支援下列欄位：

| 欄位 | 隨附值 | 說明 |
| --- | --- | --- |
| `username` | `"1001"`、`"1002"` | SIP 帳號名稱，不可重複，只接受英文字母、數字及 `_.+-`。 |
| `password` | `"secret1"`、`"secret2"` | 與帳號對應的 Digest 密碼，須為不含控制字元的非空字串。 |
| `expires_seconds` | `1001`：`3600`；`1002`：未設定 | 選填。覆寫該帳號的註冊預設時間及上限；須為介於 `registrar.min_expires` 與 `registrar.max_expires` 之間的整數。省略時使用 `registrar.default_expires`。 |

### `registrar`：註冊有效時間與清理

| 欄位 | 隨附值 | 說明 |
| --- | --- | --- |
| `default_expires` | `3600` | 未設定帳號專屬值時使用的註冊預設時間及上限；須為介於 `min_expires` 與 `max_expires` 之間的整數。 |
| `min_expires` | `60` | 一般註冊允許的最短時間，整數 `1`–`86400`。要求的時間大於 `0` 且低於此值時，回覆 `423` 並附上 `Min-Expires`。`0` 用於取消註冊。 |
| `max_expires` | `7200` | 所有帳號適用的註冊時間上限，須為介於 `min_expires` 與 `86400` 之間的整數。 |
| `cleanup_interval_seconds` | `30` | 清理過期註冊資料與 Digest nonce 使用紀錄的間隔，整數 `1`–`3600`。註冊到期後即不再用於呼叫路由。 |

例如，要把 `1001` 的註冊時間上限設為 6 分鐘：

```json
{"username": "1001", "password": "secret1", "expires_seconds": 360}
```

用戶端要求的時間優先取自 `Contact` 的 `expires`，其次是 `Expires` 標頭。伺服器取「用戶端要求、帳號或全域上限、`registrar.max_expires`」中的最小值，並在 `200 OK` 的 `Contact` 回傳核准時間。例如上限為 `360` 時，要求 `3600` 會回 `360`，要求 `120` 則回 `120`。用戶端未指定時，採用帳號或全域預設值。

### `logging`：日誌

| 欄位 | 隨附值 | 說明 |
| --- | --- | --- |
| `level` | `"INFO"` | 最低輸出等級，可用 `DEBUG`、`INFO`、`WARNING`、`ERROR`、`CRITICAL`，不區分大小寫。 |
| `log_sip_messages` | `false` | 設為 `true` 時，以 `INFO` 等級記錄 SIP 收送方向、對端位址、訊息起始行與 `Call-ID`。要看到這些紀錄，`level` 須為 `INFO` 或 `DEBUG`。 |

## Changelog

### v1.02

- 新增 IPv6 UDP 支援，可透過 `server.address_family` 選擇 IPv4 或 IPv6。既有設定省略此欄位時仍使用 IPv4。
- 支援 SIP URI、Via 與 Record-Route 的 IPv6 位址格式，並更新設定說明與範例。

### v1.01

- 修正 REGISTER 有效時間：帳號的 `expires_seconds` 或全域的 `registrar.default_expires` 同時作為上限。若上限為 360 秒，即使用戶端要求 3600 秒，`200 OK` 的 `Contact` 也會回傳 `expires=360`。

### v1.00

- 初始版本：支援 UDP SIP 註冊、Digest 認證、OPTIONS 與基本呼叫代理。
- 支援透過 `config.json` 設定帳號、連接埠及註冊有效時間，並可用 `--version` 查詢版號。
