# Neko VPN – Cài Node bằng 1 lệnh

`neko-node-install.sh` cài **Neko Agent** lên một VPS có Xray và đưa VPS đó lên **panel.nekovpn.org** chỉ với **một lệnh**. Script tự kiểm tra từng hạng mục, hạng mục nào chưa đạt thì báo rõ và gợi ý cách sửa (ví dụ chưa có Xray thì hỏi `y` để tải về).

---

## 1. Script làm gì

| Bước | Việc script làm | Nếu chưa đạt |
|---|---|---|
| 1. Hệ thống | Kiểm tra root, Linux, systemd, `curl`, `sed`, `awk`, `sha256sum`, `python3` (từ 3.6) | Báo thiếu gì. Riêng `python3` thì hỏi `y` để cài |
| 2. Xray | Tìm Xray, dịch vụ, tệp cấu hình; liệt kê các inbound | Chưa có Xray: hỏi `y` để tải bản chính thức. Không có inbound VLESS: dừng và nhắc tạo |
| 3. Panel | Kiểm tra VPS có kết nối được tới `https://panel.nekovpn.org` | Báo lỗi mạng/DNS/tường lửa |
| 4. Thông tin node | Hỏi tên node và token | Xem mục 4 |
| 5. Chuẩn bị Xray | Tự bật **API (127.0.0.1)**, **stats**, **policy**, **routing cho API**, **log truy cập**, thêm **`trustedXForwardedFor`** cho inbound ws/xhttp/httpupgrade nghe nội bộ | Sao lưu cấu hình trước, chạy `xray run -test`, lỗi thì **tự trả lại bản cũ** |
| 6. Agent | Ghi `agent.py` (kiểm tra mã sha256), tệp cấu hình `/etc/neko-agent.env` (quyền 600), dịch vụ `neko-agent`, logrotate | Agent cũ được sao lưu trước khi thay |
| 7. Kết nối panel | Chạy thử 1 chu kỳ đồng bộ, rồi bật `neko-agent` | Sai token (401): hỏi lại tối đa 3 lần |
| 8. Gợi ý thêm | Kiểm tra nginx (`real_ip_header`), cảnh báo CloudFront, IP nội bộ | Chỉ gợi ý, không chặn |

Cuối cùng script in **KẾT QUẢ**: mục **Cần xử lý** (lỗi chặn việc cài) và **Lưu ý** (không chặn), kèm các việc cần làm tiếp trong panel.

Script **không** làm: tạo inbound VLESS, cài nginx, xin chứng chỉ. Phần này vẫn do cấu hình VPS của bạn (như các node cũ) đảm nhiệm.

---

## 2. Chuẩn bị (làm 1 lần)

### 2.1. Đưa script lên GitHub

1. Vào kho GitHub của bạn, tải lên tệp `neko-node-install.sh`.
2. Mở tệp đó, bấm **Raw**, copy địa chỉ trên thanh trình duyệt. Dạng:

```
https://raw.githubusercontent.com/KevinSamaVn/Kevin/refs/heads/main/neko-node-install.sh
```

(Nếu bạn để ở kho/thư mục khác thì dùng đúng địa chỉ Raw của bạn.)

**Kho công khai vẫn an toàn** vì tệp này **không chứa token hay mật khẩu nào**. Chỉ cần giữ **AGENT_TOKEN** riêng (mục 2.2). Đừng bao giờ dán token vào tệp rồi đưa lên GitHub.

### 2.2. Lấy AGENT_TOKEN

AGENT_TOKEN là mật khẩu dùng chung để mọi node đăng nhập vào panel. Lấy từ một node đang chạy (ví dụ vn1):

```bash
grep ^AGENT_TOKEN= /etc/neko-agent.env
```

Phần sau dấu `=` chính là token. Lưu vào nơi an toàn (ghi chú riêng, trình quản lý mật khẩu). **Không gửi token qua tin nhắn công khai, không đưa lên GitHub.**

---

## 3. Cài node mới bằng 1 lệnh

Đăng nhập VPS bằng quyền **root**, rồi chạy:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/KevinSamaVn/Kevin/refs/heads/main/neko-node-install.sh)
```

Hoặc cách tương đương:

```bash
curl -fsSL https://raw.githubusercontent.com/KevinSamaVn/Kevin/refs/heads/main/neko-node-install.sh | bash
```

Script sẽ hỏi lần lượt (mục 4). Làm theo màn hình là xong.

### Muốn xem script trước khi chạy

```bash
curl -fsSL https://raw.githubusercontent.com/KevinSamaVn/Kevin/refs/heads/main/neko-node-install.sh -o neko-node-install.sh
less neko-node-install.sh
bash neko-node-install.sh
```

### Chỉ kiểm tra, không thay đổi gì

```bash
bash neko-node-install.sh --check
```

Script liệt kê hạng mục đạt / chưa đạt và gợi ý cách sửa, **không sửa tệp nào, không khởi động lại gì**.

### Cài không cần trả lời (nhiều VPS, tự động hóa)

```bash
NEKO_TOKEN='dán_token_vào_đây' NEKO_NODE=auto bash <(curl -fsSL URL_RAW) --yes
```

- `NEKO_NODE=auto`: lấy IP của VPS làm tên node. Hoặc đặt tên thủ công, ví dụ `NEKO_NODE=vn2`.
- `--yes`: tự đồng ý các việc an toàn. Việc rủi ro (cài Xray, node chưa có inbound VLESS, client `@neko` có sẵn) **không bao giờ** được tự đồng ý: script dừng và báo lý do.
- Lệnh gõ trực tiếp sẽ nằm trong lịch sử shell (`history`), nên dùng cách này xong hãy xóa dòng đó: `history -d $((HISTCMD-1))`.

---

## 4. Các câu hỏi script sẽ hỏi

| Câu hỏi | Nên trả lời |
|---|---|
| **Cài python3 bây giờ?** (nếu thiếu) | `y` |
| **Cài Xray ngay bây giờ?** (nếu chưa có) | `y` để tải Xray chính thức. Sau khi cài, cấu hình thường còn trống: bạn phải tạo inbound VLESS rồi chạy lại script |
| **Chọn tên node** | `1` = tự lấy IP VPS làm tên (nhanh nhất). `2` = nhập tên thủ công (ví dụ `vn2`, `sg2`, `jp1`). Chỉ cho phép chữ, số, `.` `_` `-`, tối đa 40 ký tự |
| **Dán AGENT_TOKEN** | Dán token (ký tự gõ vào **không hiện**, bình thường) |
| **Bắt đầu cài?** | `Y` |
| **Khởi động lại Xray bây giờ?** | `Y`. Cần để API, stats và `trustedXForwardedFor` có hiệu lực. Xray khởi động lại mất khoảng 1 giây, kết nối đang chạy sẽ tự nối lại |
| **Xóa dòng NODE_PUBLIC_IPS?** (nếu tệp env chép từ node khác) | `Y` |

> **Tên node phải khác tên mọi node đang có** (vn1, sg1…). Tên trùng sẽ ghi đè số liệu node kia, và panel hiện chưa có chức năng xóa node. Nếu bạn chép `/etc/neko-agent.env` từ VPS khác sang, script **không** dùng tên cũ trong tệp đó, mà hỏi lại.

---

## 5. Sau khi script chạy xong (làm trong panel)

1. Mở **panel.nekovpn.org** → tab **VPS**. Chờ 10–15 giây, node mới hiện lên.
2. Chạm vào node → **Cài đặt node** → gán **từng cổng (inbound)** vào gói **Việt Nam** hoặc **Japan**. Cổng nào chưa gán thì panel coi là "tất cả các gói".
3. UUID có danh sách node **rỗng** sẽ tự có mặt trên node mới. UUID đã tick node cụ thể thì cần tick thêm node mới.
4. Thêm dòng cấu hình `vless://...` của node mới vào file trên GitHub (`neko-config-vn` hoặc `neko-config-jp`), dùng `{UUID}` làm chỗ giữ UUID.
5. Thử bằng một UUID thuộc gói tương ứng.

Kiểm tra nhanh trên VPS:

```bash
systemctl status neko-agent --no-pager
journalctl -u neko-agent -n 30 --no-pager
```

Agent **im lặng khi mọi thứ bình thường**. Chỉ có dòng log khi lỗi.

---

## 6. Cập nhật, gỡ, khôi phục

| Việc | Lệnh |
|---|---|
| Cập nhật agent / vá lại cấu hình | Chạy lại đúng lệnh cài. Cấu hình đã đạt thì không bị đổi, không tạo thêm bản sao lưu, không khởi động lại Xray |
| Chỉ kiểm tra | `bash neko-node-install.sh --check` |
| Gỡ agent | `bash neko-node-install.sh --uninstall` (giữ nguyên cấu hình Xray, hỏi có xóa tệp token không) |

**Các bản sao lưu** do script tạo ra:

- `/usr/local/etc/xray/config.json.bak-neko-NGÀYGIỜ` – cấu hình Xray trước khi vá (đường dẫn có thể khác tùy VPS)
- `/etc/neko-agent.env.bak-...` – tệp cấu hình agent trước khi ghi
- `/opt/neko-agent/agent.py.bak-...` – agent cũ

Khôi phục cấu hình Xray thủ công:

```bash
cp /usr/local/etc/xray/config.json.bak-neko-XXXX /usr/local/etc/xray/config.json
systemctl restart xray
```

---

## 7. Xử lý sự cố

| Triệu chứng | Nguyên nhân và cách xử lý |
|---|---|
| `panel trả về lỗi 401` / script báo token sai | Token sai. Lấy lại token từ node đang chạy (mục 2.2), dán lại. Script cho nhập lại tối đa 3 lần |
| `không nối được panel` | VPS không ra được `https://panel.nekovpn.org`: kiểm tra DNS, tường lửa, thử `curl -I https://panel.nekovpn.org` |
| Node không hiện trong tab VPS | Xem `journalctl -u neko-agent -n 30`. Kiểm tra `systemctl is-active neko-agent` |
| `xray run -test` lỗi | Script đã **tự trả lại cấu hình cũ** và không khởi động lại Xray. Gửi nội dung lỗi cho người quản trị |
| Xray không lên sau khi khởi động lại | Script tự khôi phục bản sao lưu rồi khởi động lại bản cũ |
| API Xray cảnh báo nghe `0.0.0.0` | Mở `config.json`, đổi `listen` của inbound `api` thành `127.0.0.1`, chạy lại script. Nếu để vậy, ai cũng có thể thêm/xóa UUID nếu cổng được mở ra ngoài |
| Cảnh báo client dạng `xxxxxxxx@neko` | Agent **quản lý** các client này và gỡ UUID không có trong panel. Tạo đúng các UUID đó trong panel trước, hoặc đổi email của chúng |
| Cổng 10085 bị chiếm | Script tự chọn cổng khác (10086…) và ghi vào `XRAY_SERVER` |
| Đếm IP luôn là 0 với khách đi qua CloudFront | Xem mục 8 |

---

## 8. Giới hạn đã biết

- **Chưa tạo inbound VLESS / nginx / chứng chỉ.** Script chỉ chuẩn bị Xray và kết nối panel. VPS mới cần có sẵn các inbound (hoặc dùng quy trình dựng VPS cũ của bạn) rồi chạy script.
- **Xray vừa cài mới có cấu hình trống.** Script sẽ dừng và nhắc tạo inbound VLESS (trừ khi bạn chủ động đồng ý đi tiếp).
- **CloudFront:** khách đi qua CloudFront hiện bị Xray thấy IP của CloudFront. Agent loại các IP này nên **không đếm được số IP** của họ, nhưng UUID vẫn hoạt động bình thường. `trustedXForwardedFor` do script thêm chỉ phát huy nếu nginx phía trước truyền đúng IP thật. Cần sửa riêng ở nginx (đang trong kế hoạch Phase 1b), script chỉ cảnh báo.
- **Không phát hiện được tên node trùng** (panel chưa có danh sách node công khai). Hãy tự đảm bảo tên khác nhau.
- Token là bí mật dùng chung nên **không thể nhúng sẵn** vào tệp công khai.
- Script đã được kiểm thử trên môi trường giả lập root với panel thật (cài mới, chạy lại, sai token, `--yes`, `--check`, gỡ, lỗi cấu hình và khôi phục, nginx/CloudFront…). Lần chạy đầu trên VPS thật nên thử trên **một node** và đọc kỹ phần KẾT QUẢ.

---

## 9. Bảo mật

- Tệp script không chứa bí mật; token chỉ nằm ở `/etc/neko-agent.env` (quyền 600, chỉ root đọc).
- Token **không bao giờ** được in ra màn hình, kể cả khi hỏi lại hay báo lỗi.
- API Xray chỉ nghe ở `127.0.0.1`.
- Agent chỉ thêm/xóa client có email dạng `xxxxxxxx@neko`, không đụng tới client khác.
- Nên xóa tệp env tạm (nếu có) trong Downloads của điện thoại sau khi dùng xong.
