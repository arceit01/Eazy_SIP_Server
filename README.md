# Python SIP Server v1.01

使用 Python 3.10+ 標準函式庫執行，無需安裝第三方套件。從 `SIP` 資料夾啟動：

```sh
python3 sip_server.py
```

預設讀取程式旁的 `config.json`。可用 `--config /path/to/config.json` 指定其他檔案；修改後需重啟。

查看版號（輸出 `v1.01`）：

```sh
python3 sip_server.py --version
```

| 設定 | 預設 |
| --- | --- |
| SIP 伺服器 / 輸出代理 | `127.0.0.1:5080`（UDP） |
| SIP 網域 / 認證 realm | `sip.local` |
| 測試帳號 | `1001` / `secret1`、`1002` / `secret2` |

在同一台電腦的兩個 SIP 用戶端各設定一個帳號，將 SIP 伺服器設為 `127.0.0.1:5080`，關閉 TCP/TLS 並使用 UDP。兩邊註冊後，可由 `1001` 撥 `1002`，或用 `sip:1002@127.0.0.1:5080` 撥號。用戶端可用 OPTIONS 檢查服務連線。

若用戶端在其他 LAN 主機，把 `server.host` 和 `server.advertised_host` 改成伺服器的 LAN IP，將用戶端指向該 IP，並更換範例密碼。`host` 是綁定位址；`advertised_host` 是用戶端在 SIP 路由中看到的位址，必須可達。`domain` 設定伺服器接受的 SIP 網域；綁定及公告的主機名稱也會被接受。

每個帳號保留一筆註冊；註冊與對話狀態都在記憶體中。REGISTER 和初始 INVITE 使用 MD5 Digest（`qop=auth`）。支援基本 IPv4 UDP 的 INVITE、ACK、CANCEL、BYE 代理；SDP 原樣轉送，RTP 音訊由用戶端直接傳送。適用於本機和 LAN 基本測試。

## 註冊有效時間（Expires）

`config.json` 的 `registrar.default_expires` 設定全域預設值與上限（目前為 `3600` 秒）。如需覆寫特定帳號的預設值與上限，可在 `users` 的該筆資料設定 `expires_seconds`，例如：

```json
{"username": "1001", "password": "secret1", "expires_seconds": 360}
```

用戶端要求的時間優先取自 `Contact` 的 `expires`，其次是 `Expires` 標頭。伺服器取「用戶端要求、帳號或全域上限、`registrar.max_expires`」中的最小值，並在 `200 OK` 的 `Contact` 回傳核准時間。例如上限為 `360` 時，要求 `3600` 會回 `360`，要求 `120` 則回 `120`。用戶端未指定時，採用帳號或全域預設值。

用戶端要求低於 `registrar.min_expires`（目前 `60` 秒）時，會回覆 `423` 與 `Min-Expires`；`0` 用於取消註冊。

## Changelog

### v1.01

- 修正 REGISTER 有效時間：帳號的 `expires_seconds` 或全域的 `registrar.default_expires` 同時作為上限。若上限為 360 秒，即使用戶端要求 3600 秒，`200 OK` 的 `Contact` 也會回傳 `expires=360`。

### v1.00

- 初始版本：支援 UDP SIP 註冊、Digest 認證、OPTIONS 與基本呼叫代理。
- 支援透過 `config.json` 設定帳號、連接埠及註冊有效時間，並可用 `--version` 查詢版號。
