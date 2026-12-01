# Python SIP Server v1.00

使用 Python 3.10+ 標準函式庫執行，無需安裝第三方套件。從 `SIP` 資料夾啟動：

```sh
python3 sip_server.py
```

預設讀取程式旁的 `config.json`。可用 `--config /path/to/config.json` 指定其他檔案；修改後需重啟。

查看版號（輸出 `v1.00`）：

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

`config.json` 的 `registrar.default_expires` 設定全域預設秒數（目前為 `3600`）。如需為特定帳號設定不同的預設值，可在 `users` 的該筆資料加入 `expires_seconds`，例如：

```json
{"username": "1001", "password": "secret1", "expires_seconds": 600}
```

用戶端指定有效時間時，優先使用 `Contact` 的 `expires`，其次是 `Expires` 標頭；兩者都沒指定時才採用帳號或全域預設。`min_expires`（目前 `60`）和 `max_expires`（目前 `7200`）限制可接受的時間：低於下限會回覆 `423` 與 `Min-Expires`，高於上限會縮短到上限。`0` 用於取消註冊。
