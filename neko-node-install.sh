#!/usr/bin/env bash
# =============================================================================
#  NEKO VPN - Trình cài Node
#  Cài Neko Agent và đưa VPS (node Xray) lên Neko Panel chỉ với 1 lệnh.
# -----------------------------------------------------------------------------
#  Chạy bằng root:
#      bash <(curl -fsSL LINK_RAW_CUA_FILE_NAY)
#  hoặc:
#      curl -fsSL LINK_RAW_CUA_FILE_NAY | bash
#
#  Tùy chọn:   --check       chỉ kiểm tra và gợi ý, KHÔNG thay đổi gì
#              --yes         tự trả lời "có" cho mọi câu hỏi (cần NEKO_TOKEN cho node mới)
#              --uninstall   gỡ Neko Agent khỏi VPS này
#              --help        xem hướng dẫn ngắn
#  Biến môi trường (không bắt buộc):
#              NEKO_TOKEN    token của agent (nếu không đặt, script sẽ hỏi, gõ không hiện)
#              NEKO_NODE     tên node, hoặc "auto" để lấy IP VPS làm tên
#              PANEL_URL     địa chỉ panel (mặc định https://panel.nekovpn.org)
#              XRAY_SERVICE  tên dịch vụ systemd của Xray (mặc định xray)
#
#  Tệp này KHÔNG chứa token hay mật khẩu nào. Xem README để biết chi tiết.
# =============================================================================
set -u
umask 022

INSTALLER_VERSION="1.1.0"
AGENT_VERSION="2.4"
AGENT_SHA256="aef1ec4bd1177faf206cbbac12fafee430e75dace0b4ae827b7c783cc8c734e3"
PANEL_DEFAULT="https://panel.nekovpn.org"
XRAY_INSTALL_URL="https://github.com/XTLS/Xray-install/raw/main/install-release.sh"

# NEKO_ROOT chỉ dùng khi thử nghiệm (đặt tiền tố cho mọi đường dẫn); chạy thật thì để trống.
R="${NEKO_ROOT:-}"
ENV_FILE="$R/etc/neko-agent.env"
AGENT_DIR="$R/opt/neko-agent"
AGENT_PY="$AGENT_DIR/agent.py"
UNIT_FILE="$R/etc/systemd/system/neko-agent.service"
LOGROTATE_FILE="$R/etc/logrotate.d/xray-neko"
STATE_DIR="$R/var/lib/neko-agent"
LOG_DIR="$R/var/log/xray"
XRAY_SERVICE="${XRAY_SERVICE:-xray}"
DEF_XRAY_BIN="$R/usr/local/bin/xray"
DEF_XRAY_CONF="$R/usr/local/etc/xray/config.json"
TS="$(date +%Y%m%d-%H%M%S)"

# ----------------------------------------------------------------------------
#  Nội dung nhúng sẵn (không cần tải thêm tệp nào từ GitHub)
# ----------------------------------------------------------------------------
emit_agent_py() {
cat <<'NEKO_AGENT_PY_EOF'
#!/usr/bin/env python3
"""Neko Agent v2.4: đồng bộ UUID từ Neko Panel vào các inbound VLESS của node, tách theo gói (Việt Nam / Japan).
v2.2: bỏ qua IP của CDN (Cloudflare/CloudFront) và IP nội bộ khi đếm IP khách, báo về panel nếu nginx chưa chuyển IP thật.
v2.3: phân biệt kết nối thật với kiểm tra mạng (Real Delay/HTTP check: đích là gstatic/generate_204...), IP chỉ kiểm tra
      mạng không tính là khách; bỏ qua IP của chính các node (khách kiểm tra qua tunnel của node khác);
      kết nối thật đi qua CDN vẫn kích hoạt UUID; thêm lệnh chẩn đoán:  agent.py --diag [số giây]
v2.4: báo về panel băng thông thực tế và số UUID đang kết nối của TỪNG cổng (inbound) để vẽ bảng thống kê theo cấu hình.
      Cần Xray bật policy.system.statsInboundUplink/statsInboundDownlink (trình cài node tự bật)."""
import os, sys, re, json, time, bisect, ipaddress, subprocess, tempfile, urllib.request, urllib.error

PANEL_URL = os.environ.get("PANEL_URL", "").rstrip("/")
TOKEN = os.environ.get("AGENT_TOKEN", "")
NODE = os.environ.get("NODE_NAME", "node")
XRAY = os.environ.get("XRAY_BIN", "/usr/local/bin/xray")
SERVER = os.environ.get("XRAY_SERVER", "127.0.0.1:10085")
CONFIG = os.environ.get("XRAY_CONFIG", "/usr/local/etc/xray/config.json")
# Để trống = tự tìm mọi inbound vless trong config. Muốn giới hạn thì ghi: INBOUND_TAGS=vless-ws,vless-xhttp
TAGS = [t.strip() for t in os.environ.get("INBOUND_TAGS", "").split(",") if t.strip()]
LOG = os.environ.get("ACCESS_LOG", "/var/log/xray/access.log")
INTERVAL = int(os.environ.get("INTERVAL", "5"))
DRY = "--dry" in sys.argv
CDN_CACHE = os.environ.get("CDN_CACHE", "/var/lib/neko-agent/cdn.json")
CDN_REFRESH = 86400   # tải lại danh sách IP CDN mỗi ngày
SELF_REFRESH = 3600   # dò lại IP công khai của chính node mỗi giờ
VERSION = "2.4"

# Máy chủ mà các app VPN/hệ điều hành dùng để KIỂM TRA mạng (Real Delay, HTTP check, captive portal...).
# Kết nối tới các đích này không được tính là thiết bị đang dùng VPN. Thêm bớt bằng PROBE_HOSTS=a.com,b.com trong /etc/neko-agent.env
PROBE_HOSTS = {"www.gstatic.com", "connectivitycheck.gstatic.com", "connectivitycheck.android.com", "clients3.google.com",
               "cp.cloudflare.com", "captive.apple.com", "www.msftconnecttest.com", "www.msftncsi.com",
               "detectportal.firefox.com", "connectivity-check.ubuntu.com", "nmcheck.gnome.org", "network-test.debian.org",
               "www.v2fly.org", "www.apple.com.edgekey.net"}
PROBE_HOSTS |= {h.strip().lower() for h in os.environ.get("PROBE_HOSTS", "").split(",") if h.strip()}
PROBE_HTTP_ONLY = {"www.google.com", "google.com"}   # chỉ cổng 80 (generate_204) mới là kiểm tra, cổng 443 là duyệt web thật
# IP công khai của node, ghi tay nếu máy ở sau NAT:  NODE_PUBLIC_IPS=1.2.3.4,2001:db8::1
NODE_PUBLIC_IPS = [x.strip() for x in os.environ.get("NODE_PUBLIC_IPS", "").split(",") if x.strip()]

# Dải IP Cloudflare (https://www.cloudflare.com/ips/) - dùng sẵn khi chưa tải được bản mới
CF_DEFAULT = ["173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
              "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
              "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
              "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
              "2a06:98c0::/29", "2c0f:f248::/32"]

# Chỉ quản lý các UUID do panel tạo (email dạng 8 ký tự hex + @neko). UUID cũ khác sẽ không bị đụng tới.
MANAGED = re.compile(r"^[0-9a-f]{8}@neko$")
LINE = re.compile(r"from (\S+) accepted (\S+)(?: \[([^\]]*)\])?.*?email: (\S+)")
STAT = re.compile(r"^user>>>(.+?)>>>traffic>>>(uplink|downlink)$")
INB = re.compile(r"^inbound>>>(.+?)>>>traffic>>>(uplink|downlink)$")

pending_usage = {}   # email -> {"up": n, "down": n}, giữ lại cho tới khi gửi thành công
pending_ips = {}     # email -> {ip: [kết nối thật, kết nối kiểm tra mạng]}
pending_act = set()  # email có kết nối thật nhưng IP là của CDN/nội bộ (không đếm được IP)
pending_inb = {}     # tag inbound -> {"up": n, "down": n}: băng thông thực tế của từng cổng, giữ lại tới khi gửi thành công
pending_conn = {}    # tag inbound -> {email}: UUID có kết nối thật (không phải kiểm tra mạng) qua cổng đó
inb_ok = False       # lần hỏi statsquery gần nhất có thấy bộ đếm của inbound không (policy.system.statsInbound*)
self_ips = []        # IP công khai của chính node
self_at = 0
infra_tbl = {4: ([], []), 6: ([], [])}   # IP của các node (và IP admin bỏ qua) do panel gửi về
xray_ok = None       # True/False: lần hỏi statsquery gần nhất có thành công không
log_pos = None
skipped = {"cdn": 0, "local": 0, "infra": 0, "probe": 0}   # số dòng log bị bỏ qua từ lần gửi trước
cdn_tbl = {4: ([], []), 6: ([], [])}   # bảng dải IP CDN đã sắp xếp: (đầu dải, cuối dải)
cdn_at = 0


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def xray(args, timeout=15):
    try:
        p = subprocess.run([XRAY, "api"] + args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=timeout, universal_newlines=True)
        return p.returncode, p.stdout
    except Exception as e:
        return 1, str(e)


def http_get(url, timeout=20):
    req = urllib.request.Request(url, headers={"User-Agent": "NekoAgent/" + VERSION})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "ignore")


def build_cdn(nets):
    tb = {4: [], 6: []}
    for n in nets:
        try:
            x = ipaddress.ip_network(n.strip(), strict=False)
        except ValueError:
            continue
        tb[x.version].append((int(x.network_address), int(x.broadcast_address)))
    out = {}
    for v, lst in tb.items():
        lst.sort()
        merged = []
        for a, b in lst:
            if merged and a <= merged[-1][1] + 1:
                merged[-1] = (merged[-1][0], max(merged[-1][1], b))
            else:
                merged.append((a, b))
        out[v] = ([a for a, _ in merged], [b for _, b in merged])
    return out


def load_cdn():
    """Danh sách dải IP của Cloudflare + CloudFront: tải mỗi ngày, lưu đệm ra đĩa, lỗi thì dùng bản cũ."""
    global cdn_tbl, cdn_at
    now = time.time()
    if now - cdn_at < CDN_REFRESH:
        return
    cdn_at = now
    nets = []
    try:
        nets += http_get("https://www.cloudflare.com/ips-v4").split()
        nets += http_get("https://www.cloudflare.com/ips-v6").split()
    except Exception as e:
        log("khong tai duoc IP Cloudflare:", e)
    try:
        d = json.loads(http_get("https://ip-ranges.amazonaws.com/ip-ranges.json", 40))
        nets += [p["ip_prefix"] for p in d.get("prefixes", []) if p.get("service") == "CLOUDFRONT"]
        nets += [p["ipv6_prefix"] for p in d.get("ipv6_prefixes", []) if p.get("service") == "CLOUDFRONT"]
    except Exception as e:
        log("khong tai duoc IP CloudFront:", e)
    if len(nets) > 20:
        try:
            os.makedirs(os.path.dirname(CDN_CACHE), exist_ok=True)
            with open(CDN_CACHE + ".tmp", "w") as f:
                json.dump(nets, f)
            os.replace(CDN_CACHE + ".tmp", CDN_CACHE)
        except Exception as e:
            log("khong luu duoc", CDN_CACHE, e)
    else:
        try:
            with open(CDN_CACHE) as f:
                nets = json.load(f)
        except Exception:
            nets = []
        if not nets:
            cdn_at = now - CDN_REFRESH + 600   # thử tải lại sau 10 phút
    cdn_tbl = build_cdn(set(nets) | set(CF_DEFAULT))
    log("danh sach IP CDN: %d dai IPv4, %d dai IPv6" % (len(cdn_tbl[4][0]), len(cdn_tbl[6][0])))


def ip_kind(ip):
    """'ok' = IP khách thật, 'cdn' = IP của Cloudflare/CloudFront, 'local' = IP nội bộ, None = không phải IP."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    if a.is_loopback or a.is_private or a.is_link_local or a.is_unspecified:
        return "local"
    for tbl, name in ((infra_tbl, "infra"), (cdn_tbl, "cdn")):
        starts, ends = tbl[a.version]
        i = bisect.bisect_right(starts, int(a)) - 1
        if i >= 0 and int(a) <= ends[i]:
            return name
    return "ok"


def set_infra(items):
    """Nhận danh sách IP/dải IP của các node từ panel. IPv6 đơn lẻ nới thành /64 (khách thoát ra từ cùng /64)."""
    global infra_tbl
    nets = []
    for x in items or []:
        try:
            n = ipaddress.ip_network(str(x).strip(), strict=False)
        except ValueError:
            continue
        if n.version == 6 and n.prefixlen > 64:
            n = ipaddress.ip_network("%s/64" % n.network_address, strict=False)
        nets.append(str(n))
    infra_tbl = build_cdn(nets)


def detect_self_ips():
    """IP công khai của chính node: đọc từ card mạng, bổ sung bằng dịch vụ hỏi IP (nếu máy ở sau NAT)."""
    global self_ips, self_at
    now = time.time()
    if now - self_at < SELF_REFRESH:
        return
    self_at = now
    found = set(NODE_PUBLIC_IPS)
    try:
        p = subprocess.run(["ip", "-o", "addr", "show", "scope", "global"], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, timeout=5, universal_newlines=True)
        for m in re.finditer(r"inet6? ([0-9a-fA-F:.]+)/\d+", p.stdout):
            found.add(m.group(1))
    except Exception:
        pass
    for url in ("https://api.ipify.org", "https://api6.ipify.org"):
        try:
            found.add(http_get(url, 6).strip())
        except Exception:
            pass
    ok = []
    for x in found:
        try:
            if ipaddress.ip_address(x).is_global:
                ok.append(x)
        except ValueError:
            continue
    if ok:
        self_ips = sorted(set(ok))
        log("IP cong khai cua node:", ", ".join(self_ips))


def parse_dest(d):
    """'tcp:www.gstatic.com:443' -> ('www.gstatic.com', 443)."""
    for pre in ("tcp:", "udp:"):
        if d.startswith(pre):
            d = d[len(pre):]
    try:
        if d.startswith("["):
            host, _, rest = d[1:].partition("]")
            return host.lower(), int(rest.lstrip(":") or 0)
        host, _, port = d.rpartition(":")
        return host.lower(), int(port)
    except ValueError:
        return d.lower(), 0


def is_probe(host, port):
    """Đích này có phải là kiểm tra mạng (Real Delay/HTTP check/captive portal) không."""
    if host in PROBE_HOSTS:
        return True
    return host in PROBE_HTTP_ONLY and port == 80


def parse_line(line):
    """Dòng access log -> (ip khách, đích, cổng, tag inbound, email) hoặc None."""
    m = LINE.search(line)
    if not m:
        return None
    ip, dest, tag, email = m.group(1), m.group(2), m.group(3) or "", m.group(4)
    if not MANAGED.match(email):
        return None
    for pre in ("tcp:", "udp:"):
        if ip.startswith(pre):
            ip = ip[len(pre):]
    if ip.startswith("["):                      # [IPv6]:port
        ip = ip[1:].split("]", 1)[0]
    elif ip.count(":") == 1:                    # IPv4:port
        ip = ip.rsplit(":", 1)[0]
    host, port = parse_dest(dest)
    return ip, host, port, re.split(r"\s*(?:>>|->)\s*", tag, maxsplit=1)[0].strip(), email


def read_log():
    """Đọc phần log mới, ghi nhận IP theo email."""
    global log_pos
    try:
        size = os.path.getsize(LOG)
    except OSError:
        return
    if log_pos is None or size < log_pos:   # lần đầu hoặc log vừa bị xoay vòng
        log_pos = size if log_pos is None else 0
    if size == log_pos:
        return
    with open(LOG, "r", errors="ignore") as f:
        f.seek(log_pos)
        data = f.read(8 * 1024 * 1024)
        log_pos = f.tell()
    for line in data.splitlines():
        r = parse_line(line)
        if not r:
            continue
        ip, host, port, tag, email = r
        probe = is_probe(host, port)
        if tag and not probe:               # UUID này đang dùng cổng này (kể cả khi đi qua CDN, không biết IP khách)
            pending_conn.setdefault(tag, set()).add(email)
        k = ip_kind(ip)
        if k is None:
            continue
        if k != "ok":                       # IP của CDN/nội bộ/node: không đếm IP, nhưng kết nối thật vẫn là khách đang dùng
            skipped[k] += 1
            if not probe:
                pending_act.add(email)
            continue
        if probe:
            skipped["probe"] += 1
        pending_ips.setdefault(email, {}).setdefault(ip, [0, 0])[1 if probe else 0] += 1


def read_stats():
    """Lấy lượng dùng và đặt bộ đếm của Xray về 0 (nhận phần chênh lệch)."""
    global xray_ok, inb_ok
    rc, out = xray(["statsquery", "--server=" + SERVER, "-reset"])
    xray_ok = (rc == 0)
    if rc != 0:
        log("statsquery loi:", out.strip()[:200])
        return
    try:
        stats = json.loads(out).get("stat", [])
    except Exception:
        log("statsquery tra ve du lieu la:", out.strip()[:200])
        return
    seen_inb = False
    for s in stats:
        name = s.get("name", "")
        mi = INB.match(name)
        if mi:                                  # băng thông của cả cổng (mọi UUID cộng lại)
            seen_inb = True
            if mi.group(1) != "api":
                d = pending_inb.setdefault(mi.group(1), {"up": 0, "down": 0})
                d["up" if mi.group(2) == "uplink" else "down"] += max(0, int(s.get("value", 0) or 0))
            continue
        m = STAT.match(name)
        if not m or not MANAGED.match(m.group(1)):
            continue
        d = pending_usage.setdefault(m.group(1), {"up": 0, "down": 0})
        d["up" if m.group(2) == "uplink" else "down"] += int(s.get("value", 0) or 0)
    inb_ok = seen_inb


def sysinfo():
    mem = load = None
    try:
        m = {}
        for l in open("/proc/meminfo"):
            k, v = l.split(":", 1)
            m[k] = int(v.split()[0])
        mem = round(100.0 * (m["MemTotal"] - m["MemAvailable"]) / m["MemTotal"], 1)
    except Exception:
        pass
    try:
        load = float(open("/proc/loadavg").read().split()[0])
    except Exception:
        pass
    return mem, load


def sync(tags):
    mem, load = sysinfo()
    ips, hits, probe = {}, {}, {}
    for email, d in pending_ips.items():
        for ip, (n, p) in d.items():
            if n > 0:                      # có kết nối thật: thiết bị của khách
                ips.setdefault(email, []).append(ip)
                hits.setdefault(email, {})[ip] = n
            elif p > 0:                    # chỉ kiểm tra mạng: không tính
                probe.setdefault(email, []).append(ip)
    payload = {"node": NODE, "inbounds": tags, "usage": pending_usage,
               "ips": {k: sorted(v) for k, v in ips.items()}, "hits": hits,
               "probe": {k: sorted(v) for k, v in probe.items()}, "act": sorted(pending_act),
               "xray_ok": xray_ok, "mem": mem, "load": load,
               "cdn": skipped["cdn"], "local": skipped["local"], "ver": VERSION, "inb": inb_ok,
               "inb_usage": {t: v for t, v in pending_inb.items() if not tags or t in tags},
               "conn": {t: sorted(v) for t, v in pending_conn.items() if not tags or t in tags}}
    if self_ips:
        payload["self_ips"] = self_ips
    body = json.dumps(payload).encode()
    req = urllib.request.Request(PANEL_URL + "/api/agent/sync", data=body, method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": "NekoAgent/" + VERSION,
                                          "Authorization": "Bearer " + TOKEN})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            data = json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        log("panel tra ve loi", e.code); return None
    except Exception as e:
        log("khong noi duoc panel:", e); return None
    pending_usage.clear()
    pending_ips.clear()
    pending_act.clear()
    if tags:                         # nếu chưa đọc được danh sách cổng thì giữ lại, gửi ở lần sau
        pending_inb.clear()
    pending_conn.clear()
    if skipped["cdn"] or skipped["local"]:
        log("bo qua IP khong phai cua khach: CDN=%d, noi bo=%d (kiem tra nginx co chuyen IP that cho Xray)" % (skipped["cdn"], skipped["local"]))
    if skipped["infra"] or skipped["probe"]:
        log("khong tinh vao so IP: IP cua node=%d dong, kiem tra mang (Real Delay/HTTP check)=%d dong" % (skipped["infra"], skipped["probe"]))
    for k in skipped:
        skipped[k] = 0
    set_infra(data.get("infra_ips"))
    return data.get("users", []), data.get("inbound_tiers") or {}


def inbounds():
    """Đọc config Xray: trả về {tag: {"port":..,"flow":..}} của các inbound VLESS cần quản lý."""
    try:
        with open(CONFIG) as f:
            c = json.load(f)
    except Exception as e:
        log("khong doc duoc config:", e)
        return None
    res = {}
    for i in c.get("inbounds", []):
        tag = i.get("tag") or ""
        if i.get("protocol") != "vless" or not tag or tag == "api":
            continue
        if TAGS and tag not in TAGS:
            continue
        flows = [x.get("flow") for x in i.get("settings", {}).get("clients", []) if x.get("flow")]
        res[tag] = {"port": int(i.get("port") or 1), "flow": flows[0] if flows else ""}
    return res


def current_users(tag):
    rc, out = xray(["inbounduser", "--server=" + SERVER, "-tag=" + tag])
    if rc != 0:
        log("inbounduser", tag, "loi:", out.strip()[:200])
        return None
    return set(re.findall(r'email"?\s*[:=]\s*"([^"]+)"', out))


def add_users(tag, ib, users):
    for i in range(0, len(users), 50):
        part = users[i:i + 50]
        clients = []
        for u in part:
            cl = {"id": u["uuid"], "email": u["email"], "level": 0}
            if ib["flow"]:
                cl["flow"] = ib["flow"]
            clients.append(cl)
        cfg = {"inbounds": [{"tag": tag, "listen": "127.0.0.1", "port": ib["port"], "protocol": "vless",
                             "settings": {"decryption": "none", "clients": clients}}]}
        if DRY:
            log("[dry]", tag, "them", [u["email"] for u in part]); continue
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(cfg, f)
        rc, out = xray(["adu", "--server=" + SERVER, f.name])
        os.unlink(f.name)
        log(tag, "them", len(part), "user" if rc == 0 else "LOI: " + out.strip()[:200])


def remove_users(tag, emails):
    for i in range(0, len(emails), 50):
        part = emails[i:i + 50]
        if DRY:
            log("[dry]", tag, "go", part); continue
        rc, out = xray(["rmu", "--server=" + SERVER, "-tag=" + tag] + part)
        log(tag, "go", len(part), "user" if rc == 0 else "LOI: " + out.strip()[:200])


def cycle():
    load_cdn()
    detect_self_ips()
    read_log()
    read_stats()
    ibs = inbounds()
    res = sync(list(ibs) if ibs else [])     # đúng thứ tự trong file cấu hình Xray
    if res is None:
        return                      # panel không liên lạc được: giữ nguyên, không gỡ gì
    desired, tiers = res
    if not ibs:
        return
    users = {u["email"]: u for u in desired if MANAGED.match(u["email"])}
    for tag, ib in ibs.items():
        region = tiers.get(tag, "all")          # cổng này dành cho gói nào (all = mọi gói)
        want = {e: u for e, u in users.items()
                if region == "all" or ("japan" if u.get("tier") == "japan" else "vietnam") == region}
        have = current_users(tag)
        if have is None:
            continue
        add = [want[e] for e in want if e not in have]
        rem = [e for e in have if MANAGED.match(e) and e not in want]
        if add:
            add_users(tag, ib, add)
        if rem:
            remove_users(tag, rem)


def diag(seconds):
    """Chẩn đoán IP: theo dõi access log trong N giây (trong lúc bạn bấm Real Delay/Ping trên điện thoại), rồi in bảng
    từng IP đã xuất hiện, agent phân loại nó là gì và có được tính là thiết bị của khách hay không."""
    from collections import Counter
    load_cdn()
    detect_self_ips()
    if PANEL_URL and TOKEN:      # lấy danh sách IP các node khác từ panel (không bắt buộc)
        try:
            req = urllib.request.Request(PANEL_URL + "/api/agent/sync", data=json.dumps({"node": NODE}).encode(), method="POST",
                                         headers={"Content-Type": "application/json", "Authorization": "Bearer " + TOKEN})
            with urllib.request.urlopen(req, timeout=15) as r:
                set_infra(json.loads(r.read().decode()).get("infra_ips"))
        except Exception as e:
            print("(khong lay duoc danh sach IP node tu panel: %s)" % e)
    if not infra_tbl[4][0] and not infra_tbl[6][0]:      # không có panel: ít nhất cũng loại IP của chính node này
        set_infra(self_ips)
    print("=== Neko Agent v%s: chan doan IP, theo doi %d giay ===" % (VERSION, seconds))
    print("Node: %s | access log: %s" % (NODE, LOG))
    print("IP cong khai cua node:", ", ".join(self_ips) or "(khong do duoc)")
    print(">>> BAY GIO hay bam tren dien thoai: 'Kiem tra do tre thuc (HTTP)' tat ca server, roi 'Ping tat ca'. <<<\n")
    try:
        f = open(LOG, "r", errors="ignore")
    except OSError as e:
        sys.exit("Khong mo duoc access log %s: %s" % (LOG, e))
    f.seek(0, 2)
    rows = {}
    total = 0
    end = time.time() + seconds
    while time.time() < end:
        line = f.readline()
        if not line:
            time.sleep(0.4)
            continue
        r = parse_line(line)
        if not r:
            continue
        ip, host, port, tag, email = r
        k = ip_kind(ip)
        if k is None:
            continue
        total += 1
        d = rows.setdefault(ip, {"kind": k, "real": 0, "probe": 0, "tags": Counter(), "dest": Counter(), "users": set()})
        d["probe" if is_probe(host, port) else "real"] += 1
        d["tags"][tag or "?"] += 1
        d["dest"]["%s:%d" % (host, port)] += 1
        d["users"].add(email)
    f.close()
    names = {"ok": "IP khach", "cdn": "IP cua CDN Cloudflare/CloudFront", "local": "IP noi bo 127.0.0.1/10.x", "infra": "IP cua mot node Neko"}
    if not rows:
        print("Khong co dong log nao trong %d giay." % seconds)
        print("- Neu ban da bam Real Delay: kiem tra Xray co ghi access log khong (file %s co tang khong)." % LOG)
        print("- Neu ban chi bam 'Ping' (TCP/ICMP): dung nhu mong doi, Ping khong di vao giao thuc VLESS nen Xray khong ghi gi,")
        print("  vi vay Ping khong the lam tang so IP.")
        return
    counted_ips = []
    print("%-40s %6s %6s %8s  %s" % ("IP", "Tong", "That", "Kiem tra", "Phan loai / cong vao / dich noi bat"))
    for ip, d in sorted(rows.items(), key=lambda kv: -(kv[1]["real"] + kv[1]["probe"])):
        n = d["real"] + d["probe"]
        if d["kind"] == "ok" and d["real"] > 0:
            verdict = "TINH la thiet bi cua khach"
            counted_ips.append(ip)
        elif d["kind"] == "ok":
            verdict = "KHONG TINH (chi kiem tra mang)"
        elif d["real"] > 0:
            verdict = "KHONG TINH IP (%s), nhung ket noi that van kich hoat UUID" % names[d["kind"]]
        else:
            verdict = "KHONG TINH (%s)" % names[d["kind"]]
        print("%-40s %6d %6d %8d  %s" % (ip[:40], n, d["real"], d["probe"], verdict))
        print("    cong vao: %s | dich: %s" % (", ".join(t for t, _ in d["tags"].most_common(3)),
                                              ", ".join("%s x%d" % x for x in d["dest"].most_common(3))))
    nets = set()
    for ip in counted_ips:
        a = ipaddress.ip_address(ip)
        nets.add(str(ipaddress.ip_network("%s/24" % ip, strict=False)) if a.version == 4 else str(ipaddress.ip_network("%s/64" % ip, strict=False)))
    print("\n--- Ket luan ---")
    print("Tong %d dong log tu %d IP khac nhau." % (total, len(rows)))
    print("Sau khi loc: %d IP duoc tinh, gop theo mang (IPv4 /24, IPv6 /64) con %d mang." % (len(counted_ips), len(nets)))
    kinds = Counter(d["kind"] for d in rows.values())
    if kinds.get("cdn"):
        print("! Co %d IP cua CDN: Xray dang thay IP cua Cloudflare/CloudFront thay vi IP that cua khach tren cong vao nay." % kinds["cdn"])
    if kinds.get("infra"):
        print("! Co %d IP la node Neko: khach dang kiem tra server qua tunnel cua chinh server khac (da duoc loai)." % kinds["infra"])
    if any(d["kind"] == "ok" and d["real"] == 0 for d in rows.values()):
        print("! Co IP chi kiem tra mang: day chinh la luot Real Delay/HTTP check, da khong bi tinh nua.")


def main():
    if "--diag" in sys.argv:
        i = sys.argv.index("--diag")
        try:
            sec = int(sys.argv[i + 1])
        except (IndexError, ValueError):
            sec = 90
        return diag(max(10, min(sec, 900)))
    if not PANEL_URL or not TOKEN:
        sys.exit("Thieu PANEL_URL hoac AGENT_TOKEN")
    log("Neko Agent v%s chay, node=%s, panel=%s%s" % (VERSION, NODE, PANEL_URL, " (DRY)" if DRY else ""))
    log("inbound quan ly:", ", ".join("%s(flow=%s)" % (t, v["flow"] or "-") for t, v in (inbounds() or {}).items()) or "KHONG CO")
    once = "--once" in sys.argv
    while True:
        try:
            cycle()
        except Exception as e:
            log("loi bat ngo:", repr(e))
        if once:
            return
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
NEKO_AGENT_PY_EOF
}

# Đọc/sửa cấu hình Xray. Dùng chung cho "kiểm tra" (inspect) và "áp dụng" (apply).
# Kết quả in ra dạng: <loại>TAB<nội dung>TAB<gợi ý>
run_patch() {
python3 -I - "$1" "$2" "$3" "$4" <<'NEKO_PATCH_PY'
import json, os, re, shutil, sys, time

mode, path, logdir, want_port = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
HDRS = ["CF-Connecting-IP", "X-Real-IP", "X-Forwarded-For"]
NETS = ("ws", "xhttp", "httpupgrade", "splithttp")
MANAGED = re.compile(r"^[0-9a-f]{8}@neko$")


def out(kind, text, hint=""):
    print("%s\t%s\t%s" % (kind, text, hint))


def var(k, v):
    out("var", k, v)


try:
    raw = open(path, encoding="utf-8").read()
    c = json.loads(raw) if raw.strip() else {}
    if not isinstance(c, dict):
        raise ValueError("tệp không phải một đối tượng JSON")
except Exception as e:
    out("err", "Không đọc được cấu hình Xray %s: %s" % (path, e),
        "Sửa lỗi cú pháp JSON (hoặc khôi phục từ bản sao lưu) rồi chạy lại.")
    sys.exit(2)

before = json.dumps(c, sort_keys=True)
changes = []

# --- access log: agent đọc log này để biết IP khách và kích hoạt UUID ---
lg = c.get("log") if isinstance(c.get("log"), dict) else {}
acc = str(lg.get("access") or "")
if acc.lower() in ("", "none"):
    lg["access"] = os.path.join(logdir, "access.log")
    changes.append("Bật access log (agent cần đọc để biết IP khách và kích hoạt UUID)")
c["log"] = lg
var("ACCESS_LOG", lg["access"])

# --- thống kê lưu lượng ---
if not isinstance(c.get("stats"), dict):
    c["stats"] = {}
    changes.append("Bật thống kê lưu lượng (stats)")

pol = c.get("policy") if isinstance(c.get("policy"), dict) else {}
levels = pol.get("levels") if isinstance(pol.get("levels"), dict) else {}
lv0 = levels.get("0") if isinstance(levels.get("0"), dict) else {}
if not (lv0.get("statsUserUplink") and lv0.get("statsUserDownlink")):
    lv0["statsUserUplink"] = True
    lv0["statsUserDownlink"] = True
    changes.append("Bật thống kê lưu lượng theo từng UUID (policy)")
levels["0"] = lv0
pol["levels"] = levels
system = pol.get("system") if isinstance(pol.get("system"), dict) else {}
if not (system.get("statsInboundUplink") and system.get("statsInboundDownlink")):
    system["statsInboundUplink"] = True
    system["statsInboundDownlink"] = True
    changes.append("Bật thống kê lưu lượng theo từng cổng/inbound (policy.system) cho bảng thống kê cấu hình trên panel")
pol["system"] = system
c["policy"] = pol

# --- API (agent dùng API này để thêm/gỡ UUID và đọc lưu lượng) ---
api = c.get("api") if isinstance(c.get("api"), dict) else None
tag = (api or {}).get("tag") or "api"
svcs = list((api or {}).get("services") or [])
need = [s for s in ("HandlerService", "StatsService") if s not in svcs]
if api is None or need or not api.get("tag"):
    c["api"] = dict(api or {}, tag=tag, services=svcs + need)
    changes.append("Bật API Xray (HandlerService, StatsService)")

ibs = c.get("inbounds") if isinstance(c.get("inbounds"), list) else []
c["inbounds"] = ibs
api_ib = next((i for i in ibs if isinstance(i, dict) and i.get("tag") == tag), None)
if api_ib is None:
    used = set()
    for i in ibs:
        if isinstance(i, dict) and str(i.get("port", "")).isdigit():
            used.add(int(i["port"]))
    port = want_port
    while port in used:
        port += 1
    api_ib = {"tag": tag, "listen": "127.0.0.1", "port": port, "protocol": "dokodemo-door",
              "settings": {"address": "127.0.0.1"}}
    ibs.append(api_ib)
    changes.append("Thêm cổng API nội bộ 127.0.0.1:%d (không mở ra Internet)" % port)
    host = "127.0.0.1"
else:
    port = api_ib.get("port")
    host = str(api_ib.get("listen") or "127.0.0.1")
    if host not in ("127.0.0.1", "localhost", "::1"):
        out("warn", "Cổng API Xray đang nghe ở địa chỉ %s: ai cũng có thể gọi API (thêm/xóa UUID) nếu cổng này mở ra ngoài." % host,
            "Đổi \"listen\" của inbound \"%s\" thành \"127.0.0.1\" trong cấu hình Xray, rồi chạy lại script." % tag)
        host = "127.0.0.1"
    if str(host) == "localhost":
        host = "127.0.0.1"
var("API_SERVER", "%s:%s" % (host, port))

rt = c.get("routing") if isinstance(c.get("routing"), dict) else {}
rules = rt.get("rules") if isinstance(rt.get("rules"), list) else []
if not any(isinstance(r, dict) and r.get("outboundTag") == tag and r.get("inboundTag") == [tag] for r in rules):
    rules.insert(0, {"type": "field", "inboundTag": [tag], "outboundTag": tag})
    changes.append("Thêm luật routing cho cổng API")
rt["rules"] = rules
c["routing"] = rt


def is_local(listen):
    s = str(listen or "").strip()
    return s in ("localhost", "::1") or s.startswith("127.") or s.startswith("/") or s.startswith("@")


# --- trustedXForwardedFor: lấy IP thật của khách từ nginx/CDN đứng trước Xray ---
fixed, rows, tags, managed_in = [], [], [], {}
for i in ibs:
    if not isinstance(i, dict) or i.get("protocol") != "vless":
        continue
    t = str(i.get("tag") or "(không có tag)")
    tags.append(t)
    ss = i.get("streamSettings") if isinstance(i.get("streamSettings"), dict) else {}
    net = ss.get("network") or "tcp"
    listen = i.get("listen") or "0.0.0.0"
    clients = (i.get("settings") or {}).get("clients") or []
    nm = sum(1 for x in clients if isinstance(x, dict) and MANAGED.match(str(x.get("email") or "")))
    if nm:
        managed_in[t] = nm
    state = ""
    if is_local(listen) and net in NETS:
        so = ss.get("sockopt") if isinstance(ss.get("sockopt"), dict) else {}
        cur = so.get("trustedXForwardedFor")
        cur = list(cur) if isinstance(cur, list) else []
        miss = [h for h in HDRS if h not in cur]
        if miss:
            so["trustedXForwardedFor"] = cur + miss
            ss["sockopt"] = so
            i["streamSettings"] = ss
            fixed.append(t)
            state = "sẽ thêm trustedXForwardedFor"
        else:
            state = "đã có trustedXForwardedFor"
    else:
        state = "nghe trực tiếp, thấy IP thật"
    rows.append("  %-18s %-22s %-11s %2d client  (%s)" % (t, "%s:%s" % (listen, i.get("port")), net, len(clients), state))
if fixed:
    changes.append("Thêm trustedXForwardedFor cho: %s (inbound đứng sau nginx/CDN)" % ", ".join(fixed))

for r in rows:
    out("row", r)
var("VLESS_COUNT", str(len(tags)))
var("VLESS_TAGS", ",".join(tags))
var("MANAGED_N", str(sum(managed_in.values())))
if managed_in:
    out("warn", "Có client mang email dạng xxxxxxxx@neko (%s): agent sẽ QUẢN LÝ các client này, UUID nào không có trong panel sẽ bị gỡ khỏi node." %
        ", ".join("%s=%d" % kv for kv in managed_in.items()),
        "Nếu đó là UUID đang dùng thật, hãy tạo đúng các UUID đó trong panel trước, hoặc đổi email của chúng sang dạng khác.")

after = json.dumps(c, sort_keys=True)
changed = before != after
for ch in changes:
    out("chg", ch)
var("CHANGED", "1" if changed else "0")

if mode == "apply" and changed:
    bak = path + ".bak-neko-" + time.strftime("%Y%m%d-%H%M%S")
    shutil.copy2(path, bak)
    var("BACKUP", bak)
    tmp = path + ".neko-tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(c, f, indent=2, ensure_ascii=False)
        f.write("\n")
    st = os.stat(path)
    shutil.copymode(path, tmp)
    try:
        os.chown(tmp, st.st_uid, st.st_gid)
    except OSError:
        pass
    os.replace(tmp, path)
NEKO_PATCH_PY
}

# ----------------------------------------------------------------------------
#  In ra màn hình
# ----------------------------------------------------------------------------
if [ -t 1 ]; then
  C0=$'\033[0m'; CB=$'\033[1m'; CR=$'\033[31m'; CG=$'\033[32m'; CY=$'\033[33m'; CC=$'\033[36m'; CD=$'\033[2m'
else
  C0=""; CB=""; CR=""; CG=""; CY=""; CC=""; CD=""
fi
NSTEP=0; TOTAL=8
WARNS=(); FAILS=()

step() { NSTEP=$((NSTEP + 1)); printf '\n%s[%d/%d] %s%s\n' "$CC$CB" "$NSTEP" "$TOTAL" "$1" "$C0"; }
ok()   { printf '  %s✔%s %s\n' "$CG" "$C0" "$*"; }
info() { printf '    %s\n' "$*"; }
warn() {
  printf '  %s⚠%s %s\n' "$CY" "$C0" "$1"
  WARNS+=("$1${2:+  →  $2}")
  if [ -n "${2:-}" ]; then printf '    %s→ %s%s\n' "$CD" "$2" "$C0"; fi
}
warn_fix() {   # vấn đề mà script sẽ tự sửa: chỉ đưa vào báo cáo cuối khi chạy --check
  printf '  %s⚠%s %s\n' "$CY" "$C0" "$1"
  if [ -n "${2:-}" ]; then printf '    %s→ %s%s\n' "$CD" "$2" "$C0"; fi
  if [ "$CHECK_ONLY" = 1 ]; then WARNS+=("$1${2:+  →  $2}"); fi
}
fail() {
  printf '  %s✘%s %s\n' "$CR" "$C0" "$1"
  FAILS+=("$1${2:+  →  $2}")
  if [ -n "${2:-}" ]; then printf '    %s→ %s%s\n' "$CD" "$2" "$C0"; fi
}
die() {
  fail "$1" "${2:-}"
  printf '\n%sĐã dừng. %s%s\n' "$CR" "${3:-Chưa có thay đổi nào ngoài các bước đã báo ở trên.}" "$C0"
  exit 1
}

# ----------------------------------------------------------------------------
#  Nhập liệu (đọc từ bàn phím kể cả khi chạy bằng "curl ... | bash")
# ----------------------------------------------------------------------------
TTY_OK=0
ASSUME_YES=0
CHECK_ONLY=0
init_input() {
  if [ -n "${NEKO_TTY:-}" ]; then
    if { exec 3<"$NEKO_TTY"; } 2>/dev/null; then TTY_OK=1; fi
    return
  fi
  if [ -t 0 ]; then exec 3<&0; TTY_OK=1; return; fi
  if { exec 3</dev/tty; } 2>/dev/null; then TTY_OK=1; fi
}
lower() { printf '%s' "$1" | tr 'A-Z' 'a-z'; }
yesno() {   # yesno "câu hỏi" y|n   -> trả về 0 nếu đồng ý
  local q="$1" def="${2:-y}" a="" hint="[Y/n]"
  [ "$def" = n ] && hint="[y/N]"
  if [ "$ASSUME_YES" = 1 ]; then
    # --yes chỉ tự đồng ý các việc an toàn (mặc định Y). Việc mặc định N (rủi ro) thì tự từ chối.
    if [ "$def" = y ]; then printf '  %s %s→ tự chọn: có (--yes)%s\n' "$q" "$CD" "$C0"; return 0; fi
    printf '  %s %s→ tự chọn: không (--yes không tự làm việc rủi ro)%s\n' "$q" "$CD" "$C0"; return 1
  fi
  printf '  %s %s: ' "$q" "$hint"
  IFS= read -r -u 3 a || a=""
  a="$(lower "$a")"; [ -z "$a" ] && a="$def"
  case "$a" in y|yes|c|co|có) return 0 ;; *) return 1 ;; esac
}
ask() {     # ask BIEN "câu hỏi" "mặc định"
  local __v="$1" __q="$2" __d="${3-}" __a=""
  if [ "$ASSUME_YES" = 1 ]; then printf -v "$__v" '%s' "$__d"; return 0; fi
  if [ -n "$__d" ]; then printf '  %s %s[%s]%s: ' "$__q" "$CD" "$__d" "$C0"; else printf '  %s: ' "$__q"; fi
  IFS= read -r -u 3 __a || __a=""
  [ -z "$__a" ] && __a="$__d"
  printf -v "$__v" '%s' "$__a"
}
ask_secret() {   # ask_secret BIEN "câu hỏi"  (không hiện ký tự gõ vào)
  local __v="$1" __q="$2" __a=""
  printf '  %s: ' "$__q"
  IFS= read -r -s -u 3 __a || __a=""
  printf '\n'
  printf -v "$__v" '%s' "$__a"
}

# ----------------------------------------------------------------------------
#  Hàm tiện ích
# ----------------------------------------------------------------------------
have() { command -v "$1" >/dev/null 2>&1; }
env_get() { [ -f "$ENV_FILE" ] && grep -E "^$1=" "$ENV_FILE" 2>/dev/null | head -1 | cut -d= -f2-; }
port_open() { (exec 4<>"/dev/tcp/127.0.0.1/$1") >/dev/null 2>&1; }
valid_name() { printf '%s' "$1" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$'; }
valid_token() { printf '%s' "$1" | grep -Eq '^[A-Za-z0-9._~+/=:-]{6,256}$'; }
sha_of() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }
svc_has() { systemctl cat "$1.service" >/dev/null 2>&1; }

public_ip() {
  local ip="" u
  for u in https://api.ipify.org https://ifconfig.me/ip https://icanhazip.com; do
    ip="$(curl -4fsS -m 6 "$u" 2>/dev/null | tr -d ' \r\n')"
    if printf '%s' "$ip" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'; then printf '%s' "$ip"; return 0; fi
  done
  ip="$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -1)"
  [ -n "$ip" ] && printf '%s' "$ip"
}

pkg_install() {   # pkg_install gói...
  if have apt-get; then DEBIAN_FRONTEND=noninteractive apt-get update -y </dev/null >/dev/null 2>&1; DEBIAN_FRONTEND=noninteractive apt-get install -y "$@" </dev/null
  elif have dnf; then dnf install -y "$@" </dev/null
  elif have yum; then yum install -y "$@" </dev/null
  else return 1; fi
}

xray_user() {
  local u=""
  u="$(systemctl show "$XRAY_SERVICE" -p User --value 2>/dev/null | tr -d ' \r\n')"
  [ -z "$u" ] && u="$(systemctl cat "$XRAY_SERVICE.service" 2>/dev/null | sed -n 's/^User=\(.*\)$/\1/p' | head -1 | tr -d ' \r\n')"
  printf '%s' "$u"
}

fix_log_owner() {
  local u grp
  u="$(xray_user)"
  mkdir -p "$LOG_DIR"
  if [ -n "$u" ] && [ "$u" != "root" ] && id "$u" >/dev/null 2>&1; then
    grp="$(id -gn "$u" 2>/dev/null)"
    chown -R "$u:${grp:-$u}" "$LOG_DIR" 2>/dev/null
  fi
}

xray_test() {
  local out
  out="$("$XRAY_BIN" run -test -config "$XRAY_CONF" 2>&1)"; local rc=$?
  if [ $rc -ne 0 ] && printf '%s' "$out" | grep -qiE 'unknown (command|flag)|flag provided but not defined'; then
    out="$("$XRAY_BIN" -test -config "$XRAY_CONF" 2>&1)"; rc=$?
  fi
  XRAY_TEST_OUT="$out"
  return $rc
}

parse_patch() {   # đọc kết quả run_patch từ stdin
  local kind text hint
  while IFS=$'\t' read -r kind text hint; do
    case "$kind" in
      row)  [ "${PARSE_QUIET:-0}" = 1 ] || printf '    %s\n' "$text" ;;
      chg)  PATCH_CHANGES+=("$text") ;;
      warn) [ "${PARSE_QUIET:-0}" = 1 ] || warn "$text" "$hint" ;;
      err)  PATCH_ERR="$text"; PATCH_ERR_HINT="$hint" ;;
      var)  case "$text" in
              API_SERVER)  API_SERVER="$hint" ;;
              ACCESS_LOG)  ACCESS_LOG_PATH="$hint" ;;
              CHANGED)     PATCH_CHANGED="$hint" ;;
              BACKUP)      XRAY_BACKUP="$hint" ;;
              VLESS_COUNT) VLESS_COUNT="$hint" ;;
              VLESS_TAGS)  VLESS_TAGS="$hint" ;;
              MANAGED_N)   MANAGED_N="$hint" ;;
            esac ;;
    esac
  done
}

rollback_xray() {   # rollback_xray [restart]: khôi phục cấu hình cũ; chỉ khởi động lại Xray nếu được yêu cầu
  if [ -n "${XRAY_BACKUP:-}" ] && [ -f "$XRAY_BACKUP" ]; then
    cp -p "$XRAY_BACKUP" "$XRAY_CONF" && ok "Đã khôi phục cấu hình Xray cũ từ $XRAY_BACKUP"
    if [ "${1:-}" = restart ]; then systemctl restart "$XRAY_SERVICE" >/dev/null 2>&1; fi
  fi
}

usage() {
  cat <<'EOF'
NEKO VPN - Trình cài Node

Dùng:  bash neko-node-install.sh [tùy chọn]
  (không tùy chọn)  cài hoặc cập nhật agent và đưa node lên panel (có hỏi lại các mục quan trọng)
  --check           chỉ kiểm tra, không thay đổi gì
  --yes             tự trả lời "có" (cần đặt NEKO_TOKEN nếu là node mới)
  --uninstall       gỡ Neko Agent khỏi VPS này
  --help            xem hướng dẫn này

Biến môi trường tùy chọn: NEKO_TOKEN, NEKO_NODE (tên hoặc "auto"), PANEL_URL, XRAY_SERVICE
EOF
}

# ----------------------------------------------------------------------------
#  Gỡ cài đặt
# ----------------------------------------------------------------------------
do_uninstall() {
  printf '\n%sGỡ Neko Agent khỏi VPS này%s\n' "$CB" "$C0"
  if [ ! -f "$UNIT_FILE" ] && [ ! -d "$AGENT_DIR" ]; then
    ok "Không thấy Neko Agent trên máy này, không có gì để gỡ."
    return 0
  fi
  info "Sẽ dừng và xóa dịch vụ neko-agent, xóa thư mục $AGENT_DIR."
  info "Cấu hình Xray KHÔNG bị đổi lại (các bản sao lưu .bak-neko-* vẫn còn bên cạnh tệp cấu hình)."
  info "Node vẫn còn hiện trong panel (trạng thái mất kết nối) vì panel chưa có nút xóa node."
  if [ "$ASSUME_YES" != 1 ]; then yesno "Gỡ ngay?" n || { info "Đã hủy."; return 0; }; fi
  systemctl disable --now neko-agent >/dev/null 2>&1
  rm -f "$UNIT_FILE"
  systemctl daemon-reload >/dev/null 2>&1
  rm -rf "$AGENT_DIR" "$STATE_DIR"
  ok "Đã gỡ dịch vụ và thư mục agent."
  if [ -f "$ENV_FILE" ]; then
    if yesno "Xóa luôn tệp $ENV_FILE (chứa token)?" y; then rm -f "$ENV_FILE" "$ENV_FILE".bak-*; ok "Đã xóa tệp cấu hình agent."; fi
  fi
  return 0
}

# ============================================================================
#  CHƯƠNG TRÌNH CHÍNH
# ============================================================================
main() {
  local arg
  for arg in "$@"; do
    case "$arg" in
      --yes|-y) ASSUME_YES=1 ;;
      --check|--status) CHECK_ONLY=1 ;;
      --uninstall) MODE_UNINSTALL=1 ;;
      --help|-h) usage; return 0 ;;
      *) printf 'Tùy chọn không hợp lệ: %s\n\n' "$arg"; usage; return 1 ;;
    esac
  done
  init_input
  if [ "$TTY_OK" != 1 ] && [ "$ASSUME_YES" != 1 ]; then
    printf '%sKhông có bàn phím để trả lời câu hỏi.%s Hãy chạy trong phiên SSH bình thường, hoặc thêm --yes (kèm NEKO_TOKEN=... cho node mới).\n' "$CR" "$C0"
    return 1
  fi

  printf '\n%s=== NEKO VPN - Cài node lên Neko Panel (trình cài v%s) ===%s\n' "$CB" "$INSTALLER_VERSION" "$C0"
  [ "$CHECK_ONLY" = 1 ] && printf '%s(Chế độ kiểm tra: không thay đổi gì trên máy)%s\n' "$CD" "$C0"

  if [ -n "${MODE_UNINSTALL:-}" ]; then
    if [ -z "$R" ] && [ "$(id -u)" != 0 ]; then die "Cần quyền root." "Chạy lại bằng root (hoặc thêm sudo)."; fi
    do_uninstall; return 0
  fi

  # ---------------------------------------------------------------- 1. Hệ thống
  step "Kiểm tra hệ thống"
  if [ -z "$R" ] && [ "$(id -u)" != 0 ]; then
    die "Cần chạy bằng root." "Gõ: sudo -i   (rồi chạy lại lệnh cài)" ; fi
  ok "Đang chạy bằng root"
  if [ -r /etc/os-release ]; then ok "Hệ điều hành: $(. /etc/os-release; printf '%s' "${PRETTY_NAME:-Linux}") ($(uname -m))"; fi
  if [ -z "$R" ] && { ! have systemctl || [ ! -d /run/systemd/system ]; }; then
    die "Máy này không chạy systemd." "Script chỉ hỗ trợ VPS Linux dùng systemd (Ubuntu/Debian/CentOS...)."; fi
  ok "systemd sẵn sàng"
  for t in curl grep sed awk sha256sum; do
    have "$t" || die "Thiếu lệnh '$t'." "Cài bằng: apt-get install -y coreutils curl grep sed gawk"
  done
  if ! have python3; then
    warn_fix "Chưa có python3 (agent cần python3 từ 3.6 trở lên)." "Script sẽ hỏi để cài python3."
    if [ "$CHECK_ONLY" != 1 ] && yesno "Cài python3 bây giờ?" y; then
      pkg_install python3 >/dev/null 2>&1
    fi
    have python3 || die "Chưa có python3." "Cài bằng: apt-get install -y python3   rồi chạy lại script." "Chưa thay đổi gì."
  fi
  if python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 6) else 1)'; then
    ok "python3: $(python3 -V 2>&1)"
  else
    die "python3 quá cũ ($(python3 -V 2>&1))." "Cần python3 từ 3.6 trở lên."
  fi

  # ---------------------------------------------------------------- 2. Xray
  step "Kiểm tra Xray"
  XRAY_BIN="$(command -v xray 2>/dev/null)"
  [ -z "$XRAY_BIN" ] && for p in "$DEF_XRAY_BIN" "$R/usr/bin/xray" "$R/usr/local/sbin/xray"; do [ -x "$p" ] && XRAY_BIN="$p" && break; done
  if [ -z "$XRAY_BIN" ]; then
    warn_fix "Chưa cài Xray trên VPS này." "Chạy script (không có --check) và gõ y khi được hỏi để cài Xray bản chính thức."
    if [ "$CHECK_ONLY" = 1 ]; then
      info "(chế độ kiểm tra: bỏ qua cài đặt)"
    elif yesno "Cài Xray ngay bây giờ?" n; then
      info "Đang tải trình cài Xray chính thức..."
      XI="$(mktemp)"
      if curl -fsSL -m 60 "$XRAY_INSTALL_URL" -o "$XI" && bash "$XI" install </dev/null; then
        rm -f "$XI"
        XRAY_BIN="$(command -v xray 2>/dev/null)"; [ -z "$XRAY_BIN" ] && [ -x "$DEF_XRAY_BIN" ] && XRAY_BIN="$DEF_XRAY_BIN"
        [ -n "$XRAY_BIN" ] && ok "Đã cài Xray" || die "Cài Xray không thành công." "Xem thông báo lỗi phía trên, hoặc cài tay theo https://github.com/XTLS/Xray-install"
      else
        rm -f "$XI"
        die "Không tải/cài được Xray." "Kiểm tra mạng của VPS (có vào được github.com không), rồi chạy lại."
      fi
    else
      die "Cần có Xray để tiếp tục." "Chạy lại script và gõ y khi được hỏi cài Xray." "Chưa thay đổi gì."
    fi
  fi
  if [ -n "$XRAY_BIN" ]; then
    ok "Xray: $("$XRAY_BIN" version 2>/dev/null | head -1 | awk '{print $1" "$2}')  ($XRAY_BIN)"
    if svc_has "$XRAY_SERVICE"; then
      if [ "$(systemctl is-active "$XRAY_SERVICE" 2>/dev/null)" = active ]; then ok "Dịch vụ $XRAY_SERVICE đang chạy"
      else warn_fix "Dịch vụ $XRAY_SERVICE chưa chạy." "Script sẽ hỏi khởi động lại ở bước 5."; fi
    else
      [ "$CHECK_ONLY" = 1 ] || die "Không thấy dịch vụ systemd tên '$XRAY_SERVICE'." \
        "Nếu Xray chạy dưới tên khác, chạy lại với XRAY_SERVICE=tên_dịch_vụ. Nếu chạy bằng Docker/tay thì chưa được hỗ trợ."
      warn "Không thấy dịch vụ systemd tên '$XRAY_SERVICE'."
    fi
    # đường dẫn cấu hình: lấy từ dịch vụ nếu có
    XRAY_CONF="$DEF_XRAY_CONF"
    UNIT_EXEC="$(systemctl cat "$XRAY_SERVICE.service" 2>/dev/null | grep -E '^ExecStart=' | head -1)"
    if printf '%s' "$UNIT_EXEC" | grep -qE -- '[[:space:]]-confdir'; then
      die "Xray đang dùng nhiều tệp cấu hình (-confdir)." "Chưa hỗ trợ. Hãy gộp thành một tệp config.json rồi chạy lại."
    fi
    FROM_UNIT="$(printf '%s' "$UNIT_EXEC" | sed -nE 's/.*[[:space:]]-(c|config)[ =]+([^[:space:]]+).*/\2/p' | head -1)"
    [ -n "$FROM_UNIT" ] && XRAY_CONF="$FROM_UNIT"
    if [ ! -f "$XRAY_CONF" ]; then
      if [ "$CHECK_ONLY" = 1 ]; then warn "Chưa có tệp cấu hình Xray ($XRAY_CONF)."; XRAY_CONF=""
      else die "Không thấy tệp cấu hình Xray: $XRAY_CONF" "Tạo cấu hình (inbound VLESS) cho Xray trước, hoặc chép từ node khác, rồi chạy lại."; fi
    else
      ok "Tệp cấu hình: $XRAY_CONF"
    fi
  fi

  MANAGED_N=0; API_SERVER=""; ACCESS_LOG_PATH=""; PATCH_CHANGED=0; XRAY_BACKUP=""; VLESS_COUNT=0; VLESS_TAGS=""
  PATCH_CHANGES=(); PATCH_ERR=""; PATCH_ERR_HINT=""
  API_PORT=10085; API_PORT_FREE=10085; API_HOSTPORT=""
  if [ -n "${XRAY_CONF:-}" ] && [ -f "${XRAY_CONF:-}" ]; then
    while port_open "$API_PORT"; do API_PORT=$((API_PORT + 1)); done   # tránh cổng đang bị chương trình khác dùng
    API_PORT_FREE=$API_PORT
    PATCH_OUT="$(run_patch inspect "$XRAY_CONF" "$LOG_DIR" "$API_PORT_FREE" 2>&1)"
    parse_patch <<< "$PATCH_OUT"
    if [ -n "$PATCH_ERR" ]; then die "$PATCH_ERR" "$PATCH_ERR_HINT"; fi
    info "Các inbound VLESS tìm thấy: ${VLESS_COUNT}"
    if [ "${VLESS_COUNT:-0}" = 0 ]; then
      warn "Xray chưa có inbound VLESS nào: agent không có gì để quản lý UUID." \
           "Tạo các inbound VLESS (hoặc chép cấu hình từ node khác) rồi chạy lại script."
      NO_VLESS=1
    else
      ok "Có ${VLESS_COUNT} inbound VLESS"
    fi
    if [ "$PATCH_CHANGED" = 1 ]; then
      warn_fix "Cấu hình Xray chưa đủ để agent hoạt động. Script sẽ tự bổ sung:" ""
      for c in "${PATCH_CHANGES[@]}"; do info "• $c"; done
      [ "$CHECK_ONLY" = 1 ] && for c in "${PATCH_CHANGES[@]}"; do WARNS+=("Xray: $c"); done
    else
      ok "Cấu hình Xray đã đủ: API, thống kê, access log, trustedXForwardedFor"
    fi
  fi

  # ---------------------------------------------------------------- 3. Panel
  step "Kiểm tra kết nối tới panel"
  PANEL="${PANEL_URL:-}"; [ -z "$PANEL" ] && PANEL="$(env_get PANEL_URL)"; [ -z "$PANEL" ] && PANEL="$PANEL_DEFAULT"
  PANEL="${PANEL%/}"
  CODE="$(curl -sS -m 10 -o /dev/null -w '%{http_code}' "$PANEL/" 2>/dev/null)"
  if [ -z "$CODE" ] || [ "$CODE" = "000" ]; then
    fail "VPS này không gọi được $PANEL" "Kiểm tra DNS (getent hosts ${PANEL#*//}), tường lửa chặn cổng 443 đi ra, hoặc đồng hồ hệ thống (date)."
    [ "$CHECK_ONLY" = 1 ] || die "Không kết nối được panel." "Sửa lỗi mạng ở trên rồi chạy lại."
  else
    ok "Gọi được $PANEL (HTTP $CODE)"
  fi

  # ---------------------------------------------------------------- 4. Thông tin node
  step "Thông tin node"
  CUR_NODE="$(env_get NODE_NAME)"; CUR_TOKEN="$(env_get AGENT_TOKEN)"
  INSTALLED=0; [ -f "$AGENT_PY" ] && [ -f "$ENV_FILE" ] && INSTALLED=1
  ENV_NAME_FOREIGN=""
  if [ "$INSTALLED" = 0 ] && [ -n "$CUR_NODE" ]; then
    # có tệp env nhưng chưa cài agent: nhiều khả năng tệp này được chép từ node khác -> không dùng tên đó
    ENV_NAME_FOREIGN="$CUR_NODE"; CUR_NODE=""
    warn_fix "$ENV_FILE có sẵn tên node '$ENV_NAME_FOREIGN' nhưng agent chưa được cài ở đây (có thể chép từ VPS khác)." "Script sẽ KHÔNG dùng tên đó, tránh trùng với node đang chạy."
  fi
  if [ "$INSTALLED" = 1 ]; then
    ok "Node đã cài trước đó: tên '${CUR_NODE:-?}', agent $([ "$(systemctl is-active neko-agent 2>/dev/null)" = active ] && echo 'đang chạy' || echo 'chưa chạy')"
  fi
  if [ "$CHECK_ONLY" = 1 ]; then
    info "(chế độ kiểm tra: không hỏi tên node và token)"
    NODE="${CUR_NODE:-}"
  else
    PUBLIC_IP="$(public_ip)"
    if [ -n "${NEKO_NODE:-}" ]; then
      if [ "$NEKO_NODE" = auto ]; then NODE="$PUBLIC_IP"; else NODE="$NEKO_NODE"; fi
    elif [ "$ASSUME_YES" = 1 ]; then
      NODE="${CUR_NODE:-$PUBLIC_IP}"
    else
      printf '\n  Tên node hiển thị trong panel. Tên phải KHÁC mọi node đang có (vn1, sg1...), trùng tên sẽ ghi đè số liệu node kia.\n'
      DEF=1
      [ -z "$PUBLIC_IP" ] && DEF=2
      if [ -n "$CUR_NODE" ]; then printf '    [0] Giữ tên hiện tại: %s\n' "$CUR_NODE"; DEF=0; fi
      if [ -n "$PUBLIC_IP" ]; then printf '    [1] Tự lấy IP của VPS làm tên: %s\n' "$PUBLIC_IP"; else printf '    [1] (không đọc được IP VPS)\n'; fi
      printf '    [2] Nhập tên thủ công (ví dụ: vn2, sg2, jp1)\n'
      ask CHOICE "Chọn" "$DEF"
      case "$CHOICE" in
        0) NODE="$CUR_NODE" ;;
        1) NODE="$PUBLIC_IP" ;;
        *) NODE=""; n=0
           while [ -z "$NODE" ] && [ $n -lt 5 ]; do
             ask NODE "Nhập tên node (chữ, số, . _ - ; tối đa 40 ký tự)" ""
             valid_name "$NODE" || { printf '  %s✘ Tên không hợp lệ.%s\n' "$CR" "$C0"; NODE=""; }
             n=$((n + 1))
           done ;;
      esac
    fi
    valid_name "${NODE:-}" || die "Tên node không hợp lệ: '${NODE:-}'" "Chỉ dùng chữ, số, dấu . _ - và tối đa 40 ký tự (không dấu cách, không dấu tiếng Việt)."
    ok "Tên node: $NODE"

    TOKEN="${NEKO_TOKEN:-${AGENT_TOKEN:-}}"
    if [ -z "$TOKEN" ] && [ -n "$CUR_TOKEN" ]; then
      if yesno "Dùng lại token đã lưu trên máy này?" y; then TOKEN="$CUR_TOKEN"; fi
    fi
    if [ -z "$TOKEN" ]; then
      [ "$ASSUME_YES" = 1 ] && die "Thiếu token." "Đặt NEKO_TOKEN=... trước lệnh cài (hoặc chạy không có --yes để nhập)."
      printf '\n  AGENT_TOKEN là token chung của hệ thống (giống nhau trên mọi node). Lấy từ node đang chạy:\n'
      printf '      grep ^AGENT_TOKEN= /etc/neko-agent.env\n'
      n=0
      while [ -z "$TOKEN" ] && [ $n -lt 3 ]; do
        ask_secret TOKEN "Dán AGENT_TOKEN (ký tự gõ vào sẽ không hiện)"
        valid_token "$TOKEN" || { printf '  %s✘ Token không hợp lệ (cần 6-256 ký tự: chữ, số, . _ ~ + / = : -).%s\n' "$CR" "$C0"; TOKEN=""; }
        n=$((n + 1))
      done
    fi
    valid_token "${TOKEN:-}" || die "Chưa có AGENT_TOKEN hợp lệ." "Chạy lại và dán đúng token."
    ok "Đã nhận token (không hiển thị)"
    if [ "${NO_VLESS:-0}" = 1 ]; then
      yesno "Xray chưa có inbound VLESS. Vẫn đưa node lên panel bây giờ?" n || die "Dừng theo yêu cầu." "Tạo inbound VLESS rồi chạy lại." "Chưa thay đổi gì."
    fi
    if [ "${MANAGED_N:-0}" != 0 ]; then
      yesno "Xray đang có ${MANAGED_N} client dạng xxxxxxxx@neko (xem cảnh báo ở bước 2) sẽ do agent quản lý và có thể bị gỡ. Vẫn tiếp tục?" n \
        || die "Dừng theo yêu cầu." "Đổi email các client đó hoặc tạo UUID tương ứng trong panel rồi chạy lại." "Chưa thay đổi gì."
    fi
    printf '\n  %sTóm tắt:%s node %s%s%s  ->  %s\n' "$CB" "$C0" "$CB" "$NODE" "$C0" "$PANEL"
    yesno "Bắt đầu cài?" y || die "Dừng theo yêu cầu." "" "Chưa thay đổi gì."
  fi

  # ---------------------------------------------------------------- 5. Chuẩn bị Xray
  step "Chuẩn bị Xray (API, thống kê, log, trustedXForwardedFor)"
  RESTARTED=0
  if [ "$CHECK_ONLY" = 1 ]; then
    info "(chế độ kiểm tra: bỏ qua)"
  elif [ -z "${XRAY_CONF:-}" ]; then
    die "Chưa có cấu hình Xray." "Tạo cấu hình Xray rồi chạy lại."
  else
    NEED_RESTART=0
    if [ "$PATCH_CHANGED" = 1 ]; then
      PATCH_CHANGES=(); PATCH_ERR=""
      APPLY_OUT="$(run_patch apply "$XRAY_CONF" "$LOG_DIR" "$API_PORT_FREE" 2>&1)"
      PARSE_QUIET=1 parse_patch <<< "$APPLY_OUT"
      [ -n "$PATCH_ERR" ] && die "$PATCH_ERR" "$PATCH_ERR_HINT"
      [ -n "$XRAY_BACKUP" ] && ok "Đã sao lưu cấu hình cũ: $XRAY_BACKUP"
      ok "Đã cập nhật cấu hình Xray"
      if xray_test; then
        ok "Kiểm tra cấu hình mới: $(printf '%s' "$XRAY_TEST_OUT" | grep -i 'Configuration OK' | head -1)"
      else
        printf '%s\n' "$XRAY_TEST_OUT" | tail -5 | sed 's/^/      /'
        rollback_xray
        die "Xray báo cấu hình mới không hợp lệ." "Đã khôi phục cấu hình cũ. Gửi các dòng lỗi phía trên cho người quản trị."
      fi
      NEED_RESTART=1
    fi
    API_HOSTPORT="${API_SERVER:-127.0.0.1:$API_PORT_FREE}"
    API_PORT_NUM="${API_HOSTPORT##*:}"
    if ! port_open "$API_PORT_NUM"; then NEED_RESTART=1; fi
    if [ "$NEED_RESTART" = 1 ]; then
      fix_log_owner
      info "Cần khởi động lại Xray để áp dụng (kết nối đang chạy trên VPS này sẽ rớt vài giây)."
      if yesno "Khởi động lại Xray bây giờ?" y; then
        systemctl restart "$XRAY_SERVICE" >/dev/null 2>&1
        sleep 2
        if [ "$(systemctl is-active "$XRAY_SERVICE" 2>/dev/null)" != active ]; then
          journalctl -u "$XRAY_SERVICE" -n 8 --no-pager 2>/dev/null | cut -c1-200 | sed 's/^/      /'
          rollback_xray restart
          die "Xray không khởi động lại được." "Đã khôi phục cấu hình cũ (nếu có bản sao lưu). Xem log ở trên."
        fi
        ok "Đã khởi động lại Xray"
        RESTARTED=1
      else
        die "Chưa khởi động lại Xray nên API chưa bật." "Chạy lại script khi sẵn sàng khởi động lại." "Cấu hình đã được ghi sẵn; chạy lại là xong phần còn lại."
      fi
    fi
    n=0
    while ! port_open "$API_PORT_NUM" && [ $n -lt 15 ]; do sleep 1; n=$((n + 1)); done
    port_open "$API_PORT_NUM" && ok "API Xray đang mở tại 127.0.0.1:$API_PORT_NUM" || \
      die "API Xray không mở được ở cổng $API_PORT_NUM." "Xem: journalctl -u $XRAY_SERVICE -n 30 --no-pager"
    if "$XRAY_BIN" api statsquery --server="$API_HOSTPORT" >/dev/null 2>&1; then ok "API trả lời đúng (statsquery)"
    else warn "API đã mở nhưng lệnh statsquery chưa trả lời." "Xem: $XRAY_BIN api statsquery --server=$API_HOSTPORT"; fi
    # nếu Xray đang chạy dưới user khác root, tệp log phải thuộc user đó
    fix_log_owner
  fi

  # ---------------------------------------------------------------- 6. Cài agent
  step "Cài Neko Agent v$AGENT_VERSION"
  if [ "$CHECK_ONLY" = 1 ]; then
    if [ "$INSTALLED" = 1 ]; then
      if [ "$(sha_of "$AGENT_PY")" = "$AGENT_SHA256" ]; then ok "Agent đã là bản v$AGENT_VERSION"; else warn "Agent trên máy khác bản v$AGENT_VERSION." "Chạy lại script (không có --check) để cập nhật."; fi
    else
      warn "Chưa cài Neko Agent." "Chạy lại script (không có --check) để cài."
    fi
    info "(chế độ kiểm tra: bỏ qua cài đặt)"
  else
    TMPA="$(mktemp)"
    emit_agent_py > "$TMPA"
    if [ "$(sha_of "$TMPA")" != "$AGENT_SHA256" ]; then
      rm -f "$TMPA"
      die "Tệp script bị hỏng (agent nhúng không đúng mã kiểm tra)." "Tải lại script từ GitHub (có thể bị cắt giữa chừng khi upload hoặc tải)."
    fi
    ok "Agent nhúng đúng mã kiểm tra (sha256)"
    mkdir -p "$AGENT_DIR" "$STATE_DIR" "$LOG_DIR" "$(dirname "$UNIT_FILE")" "$(dirname "$LOGROTATE_FILE")"
    if [ -f "$AGENT_PY" ] && [ "$(sha_of "$AGENT_PY")" != "$AGENT_SHA256" ]; then
      cp -p "$AGENT_PY" "$AGENT_PY.bak-$TS" && ok "Đã sao lưu agent cũ: $AGENT_PY.bak-$TS"
    fi
    install -m 755 "$TMPA" "$AGENT_PY" && rm -f "$TMPA" && ok "Đã ghi $AGENT_PY"

    # --- tệp cấu hình agent (chỉ root đọc được) ---
    UMASK_OLD="$(umask)"; umask 077
    ENV_TMP="$(mktemp)"
    {
      printf 'PANEL_URL=%s\n' "$PANEL"
      printf 'AGENT_TOKEN=%s\n' "$TOKEN"
      printf 'NODE_NAME=%s\n' "$NODE"
      [ "$XRAY_BIN" != "/usr/local/bin/xray" ] && printf 'XRAY_BIN=%s\n' "$XRAY_BIN"
      [ "$XRAY_CONF" != "/usr/local/etc/xray/config.json" ] && printf 'XRAY_CONFIG=%s\n' "$XRAY_CONF"
      [ "$API_HOSTPORT" != "127.0.0.1:10085" ] && printf 'XRAY_SERVER=%s\n' "$API_HOSTPORT"
      [ "$ACCESS_LOG_PATH" != "/var/log/xray/access.log" ] && printf 'ACCESS_LOG=%s\n' "$ACCESS_LOG_PATH"
      [ -n "$R" ] && printf 'CDN_CACHE=%s/cdn.json\n' "$STATE_DIR"
      if [ -f "$ENV_FILE" ]; then
        grep -E '^[A-Za-z_][A-Za-z0-9_]*=' "$ENV_FILE" | grep -vE '^(PANEL_URL|AGENT_TOKEN|NODE_NAME|XRAY_BIN|XRAY_CONFIG|XRAY_SERVER|ACCESS_LOG|CDN_CACHE)='
      fi
    } > "$ENV_TMP"
    if [ -f "$ENV_FILE" ] && ! cmp -s "$ENV_FILE" "$ENV_TMP"; then
      cp -p "$ENV_FILE" "$ENV_FILE.bak-$TS" && ok "Đã sao lưu tệp cấu hình agent cũ: $ENV_FILE.bak-$TS"
    fi
    install -m 600 "$ENV_TMP" "$ENV_FILE"; rm -f "$ENV_TMP"; umask "$UMASK_OLD"
    ok "Đã ghi $ENV_FILE (quyền 600, chỉ root đọc được)"

    # IP công khai của node cũ (chép từ node khác) sẽ làm sai việc loại IP node khỏi số IP đếm
    OLD_PUB="$(env_get NODE_PUBLIC_IPS)"
    if [ -n "$OLD_PUB" ] && [ -n "${PUBLIC_IP:-}" ] && ! printf '%s' ",$OLD_PUB," | grep -q ",$PUBLIC_IP,"; then
      warn_fix "Tệp cấu hình có NODE_PUBLIC_IPS=$OLD_PUB không khớp IP của VPS này ($PUBLIC_IP)." "Agent tự dò IP công khai nên có thể xóa dòng này."
      if yesno "Xóa dòng NODE_PUBLIC_IPS khỏi tệp cấu hình?" y; then sed -i '/^NODE_PUBLIC_IPS=/d' "$ENV_FILE"; ok "Đã xóa NODE_PUBLIC_IPS"
      else WARNS+=("NODE_PUBLIC_IPS=$OLD_PUB không khớp IP VPS này ($PUBLIC_IP)  →  sửa hoặc xóa dòng này trong $ENV_FILE"); fi
    fi
    if [ -n "$(env_get INBOUND_TAGS)" ]; then
      info "Lưu ý: tệp cấu hình có INBOUND_TAGS=$(env_get INBOUND_TAGS): agent chỉ quản lý các inbound này."
    fi

    # --- dịch vụ systemd ---
    PYBIN="$(command -v python3)"
    cat > "$UNIT_FILE" <<EOF
[Unit]
Description=Neko Agent (dong bo UUID voi Neko Panel)
After=network-online.target $XRAY_SERVICE.service
Wants=network-online.target

[Service]
EnvironmentFile=$ENV_FILE
ExecStart=$PYBIN $AGENT_PY
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
    chmod 644 "$UNIT_FILE"
    ok "Đã ghi dịch vụ neko-agent"
    # --- logrotate cho log Xray (tránh đầy ổ đĩa) ---
    OTHER_ROT="$(grep -rlE "$LOG_DIR/(\*|access)" "$R/etc/logrotate.d" 2>/dev/null | grep -v "xray-neko$" | head -1)"
    if [ -n "$OTHER_ROT" ]; then
      ok "Log Xray đã được xoay vòng bởi $OTHER_ROT (không thêm cấu hình trùng)"
    else
      cat > "$LOGROTATE_FILE" <<EOF
$LOG_DIR/*.log {
    daily
    rotate 3
    maxsize 200M
    missingok
    notifempty
    compress
    delaycompress
    copytruncate
}
EOF
      chmod 644 "$LOGROTATE_FILE"
      ok "Đã thêm logrotate cho $LOG_DIR/*.log (giữ 3 ngày, tối đa 200MB mỗi tệp)"
    fi
    systemctl daemon-reload >/dev/null 2>&1
  fi

  # ---------------------------------------------------------------- 7. Kết nối panel
  step "Kết nối với panel và đồng bộ lần đầu"
  AGENT_RUNNING=0
  if [ "$CHECK_ONLY" = 1 ]; then
    if [ "$INSTALLED" = 1 ]; then
      if [ "$(systemctl is-active neko-agent 2>/dev/null)" = active ]; then ok "Dịch vụ neko-agent đang chạy"; AGENT_RUNNING=1
      else warn "Dịch vụ neko-agent chưa chạy." "systemctl enable --now neko-agent  hoặc chạy lại script."; fi
      LASTLOG="$(journalctl -u neko-agent -n 40 --no-pager 2>/dev/null | grep -E 'panel tra ve loi|khong noi duoc panel' | tail -1)"
      if [ -n "$LASTLOG" ]; then warn "Agent gần đây báo lỗi: $(printf '%s' "$LASTLOG" | cut -c1-160)" "Lỗi 401 = token sai; chạy lại script để nhập token đúng."
      else ok "Không thấy lỗi kết nối panel trong log gần đây"; fi
    else
      info "(chưa cài agent nên chưa có gì để kiểm tra)"
    fi
  else
    tries=0; FAILS_BEFORE=${#FAILS[@]}
    while :; do
      AOUT="$( ( while IFS= read -r line; do case "$line" in [A-Za-z_]*=*) export "${line%%=*}=${line#*=}" ;; esac; done < "$ENV_FILE"
                cd / && timeout 150 python3 -I "$AGENT_PY" --once 2>&1 ) )"
      ERRL="$(printf '%s\n' "$AOUT" | grep -E 'panel tra ve loi|khong noi duoc panel' | head -1)"
      if [ -z "$ERRL" ]; then
        printf '%s\n' "$AOUT" | grep -E 'Neko Agent v|inbound quan ly|IP cong khai' | cut -c1-200 | sed 's/^/      /'
        ok "Panel đã nhận dữ liệu từ node $NODE"
        # các lỗi token đã được sửa xong thì không còn là lỗi
        if [ "$FAILS_BEFORE" -eq 0 ]; then FAILS=(); else FAILS=("${FAILS[@]:0:$FAILS_BEFORE}"); fi
        break
      fi
      if printf '%s' "$ERRL" | grep -q ' 401'; then
        fail "Panel từ chối: token sai (HTTP 401)." "Kiểm tra lại AGENT_TOKEN (token chung, giống các node đang chạy)."
        tries=$((tries + 1))
        if [ "$ASSUME_YES" = 1 ] || [ $tries -ge 3 ]; then die "Token vẫn sai." "Chạy lại script và dán đúng token." "Agent đã được cài nhưng chưa kết nối; chạy lại script để nhập token."; fi
        NEWT=""; ask_secret NEWT "Dán lại AGENT_TOKEN"
        valid_token "$NEWT" || { printf '  %s✘ Token không hợp lệ.%s\n' "$CR" "$C0"; continue; }
        sed -i "s|^AGENT_TOKEN=.*|AGENT_TOKEN=$NEWT|" "$ENV_FILE"
      else
        fail "Không đồng bộ được với panel: $(printf '%s' "$ERRL" | cut -c1-120)" "Kiểm tra mạng của VPS và trạng thái panel (systemctl status neko-panel trên VPS shop)."
        die "Chưa kết nối được panel." "Sửa lỗi rồi chạy lại script." "Agent đã được cài, chạy lại script khi panel sẵn sàng."
      fi
    done
    systemctl enable neko-agent >/dev/null 2>&1
    systemctl restart neko-agent >/dev/null 2>&1
    sleep 3
    if [ "$(systemctl is-active neko-agent 2>/dev/null)" = active ]; then ok "Dịch vụ neko-agent đang chạy và tự khởi động cùng VPS"; AGENT_RUNNING=1
    else fail "Dịch vụ neko-agent chưa chạy." "Xem: journalctl -u neko-agent -n 30 --no-pager"; fi
  fi

  # ---------------------------------------------------------------- 8. Gợi ý thêm
  step "Kiểm tra thêm và gợi ý"
  if have nginx && [ "$(systemctl is-active nginx 2>/dev/null)" = active ]; then
    NGX="$(nginx -T 2>/dev/null)"
    if [ -n "$NGX" ]; then
      if printf '%s' "$NGX" | grep -qE 'proxy_pass[[:space:]]+http://(127\.0\.0\.1|localhost|\$)'; then
        if printf '%s' "$NGX" | grep -qE '^[[:space:]]*real_ip_header'; then ok "nginx có khai báo real_ip_header (lấy IP thật từ CDN)"
        else warn "nginx chưa có real_ip_header: khách đi qua Cloudflare/CDN sẽ bị Xray thấy IP của CDN." "Thêm set_real_ip_from (dải IP Cloudflare) và real_ip_header CF-Connecting-IP vào nginx; xem README."; fi
        if printf '%s' "$NGX" | grep -qi 'cloudfront'; then
          warn "nginx có cấu hình cho CloudFront: khách đi qua CloudFront hiện bị Xray thấy IP của CloudFront (agent loại các IP này nên không tính được số IP của họ, UUID vẫn được kích hoạt)." \
               "Đây là giới hạn đã biết, sẽ có bản sửa nginx riêng; xem mục 'Lưu ý CloudFront' trong README."
        fi
      else
        info "nginx không thấy chuyển tiếp tới Xray nội bộ, bỏ qua kiểm tra IP thật."
      fi
    fi
  else
    info "Không có nginx đang chạy: bỏ qua kiểm tra IP thật qua nginx."
  fi
  if [ -n "${PUBLIC_IP:-}" ] && printf '%s' "${PUBLIC_IP}" | grep -Eq '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)'; then
    warn "IP đọc được ($PUBLIC_IP) là IP nội bộ: VPS có thể nằm sau NAT." "Kiểm tra IP công khai thật của VPS khi đưa lên GitHub config."
  fi

  # ---------------------------------------------------------------- Tổng kết
  printf '\n%s════════════════════════ KẾT QUẢ ════════════════════════%s\n' "$CB" "$C0"
  if [ "$CHECK_ONLY" = 1 ]; then
    printf '  Chế độ kiểm tra: không có thay đổi nào được thực hiện.\n'
  else
    printf '  Node        : %s%s%s\n' "$CB" "$NODE" "$C0"
    printf '  Panel       : %s\n' "$PANEL"
    printf '  Xray        : %s  (%s inbound VLESS)\n' "$("$XRAY_BIN" version 2>/dev/null | head -1 | awk '{print $1" "$2}')" "${VLESS_COUNT:-0}"
    printf '  API Xray    : %s\n' "${API_HOSTPORT:-?}"
    printf '  Agent       : v%s, %s\n' "$AGENT_VERSION" "$([ "$AGENT_RUNNING" = 1 ] && echo 'đang chạy' || echo 'CHƯA chạy')"
  fi
  if [ ${#FAILS[@]} -gt 0 ]; then
    printf '\n  %sCần xử lý:%s\n' "$CR$CB" "$C0"
    for m in "${FAILS[@]}"; do printf '   ✘ %s\n' "$m"; done
  fi
  if [ ${#WARNS[@]} -gt 0 ]; then
    printf '\n  %sLưu ý (không chặn việc cài):%s\n' "$CY$CB" "$C0"
    for m in "${WARNS[@]}"; do printf '   ⚠ %s\n' "$m"; done
  fi
  if [ "$CHECK_ONLY" != 1 ]; then
    printf '\n  %sViệc cần làm tiếp trong panel (%s):%s\n' "$CB" "$PANEL" "$C0"
    printf '   1) Tab VPS: chờ 10-15 giây sẽ thấy node "%s" hiện lên.\n' "$NODE"
    printf '   2) Chạm vào node > "Phân loại cấu hình": đặt tên VPS và chọn VN / JP / Cả hai / Tắt cho TỪNG cấu hình.\n'
    printf '      Node MỚI chưa phát cho UUID nào cho tới khi bạn phân loại xong.\n'
    printf '   3) Lưu xong, mọi UUID của gói tương ứng (kể cả UUID đã kích hoạt) tự nhận cấu hình sau vài giây, không cần tick node.\n'
    printf '   4) Thêm dòng cấu hình vless của node này vào file GitHub (neko-config-vn / neko-config-jp).\n'
    printf '\n  Chạy lại script bất cứ lúc nào để cập nhật; thêm --check để chỉ kiểm tra; --uninstall để gỡ.\n'
  fi
  printf '\n'
  [ ${#FAILS[@]} -eq 0 ]
}

main "$@"
exit $?
