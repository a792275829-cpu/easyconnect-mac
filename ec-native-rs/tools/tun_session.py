#!/usr/bin/env python3
"""通过已安装的 root 网络助手启动一次真实隧道会话(与 App 走同一条路径)。

不经过 GUI: 建立 /tmp/ecnative-<uuid>/control.sock -> 通知助手 -> 助手以 root 启动
`ECNative --worker <sock>` -> worker 回连并读取 SessionRequest -> 运行 Rust 引擎。
事件以 JSON 行打印到 stdout, 便于抓取真实运行日志。

用法:
  python3 tools/tun_session.py --seconds 180 [--routes 10.10.0.0/16,...]
  python3 tools/tun_session.py --routes-file <file>   # 每行一个 CIDR
"""
import argparse, json, os, re, socket, struct, subprocess, sys, tempfile, time, uuid

HELPER = "/var/run/local.ecnative.network-helper.%d.sock" % os.getuid()
REVISION_FILE = os.path.join(os.path.dirname(__file__), "..", "macos", "BuildRevision.swift")


def helper_revision():
    """助手版本 = 构建时的引擎哈希; 从 BuildRevision.swift 读取。"""
    with open(REVISION_FILE) as f:
        match = re.search(r'static let revision = "([^"]+)"', f.read())
    return match.group(1) if match else "1"
CRED = os.path.expanduser("~/Library/Application Support/ECNative/credentials.json")
SERVER, PORT = "vpn.tsintergy.com", 4434


def load_credentials():
    with open(CRED) as f:
        data = json.load(f)
    key = f"https://{SERVER}:{PORT}|"
    for k, v in data.items():
        if k.startswith(key):
            return v["username"], v["password"]
    raise SystemExit("credentials.json 中没有该网关的账号")


def send_line(conn, obj):
    conn.sendall(json.dumps(obj).encode() + b"\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seconds", type=int, default=180)
    ap.add_argument("--routes", default="10.10.0.0/16,172.18.0.0/16,172.30.0.0/16,172.31.0.0/16,192.168.100.0/22")
    ap.add_argument("--routes-file")
    ap.add_argument("--mode", default="tun", choices=["tun", "dry"])
    ap.add_argument("--log", help="同时写入该日志文件")
    args = ap.parse_args()

    routes = [r.strip() for r in args.routes.split(",") if r.strip()]
    if args.routes_file:
        with open(args.routes_file) as f:
            routes = [l.strip() for l in f if l.strip() and not l.startswith("#")]

    user, password = load_credentials()
    directory = tempfile.mkdtemp(prefix="ecnative-")  # /var/folders/... -> 需 /tmp
    os.rmdir(directory)
    directory = "/tmp/ecnative-" + str(uuid.uuid4())
    os.makedirs(directory, mode=0o700)
    os.chmod(directory, 0o700)
    path = os.path.join(directory, "control.sock")

    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(path)
    os.chmod(path, 0o600)
    listener.listen(1)
    listener.settimeout(20)

    helper = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        helper.connect(HELPER)
    except OSError as e:
        raise SystemExit(f"无法连接网络助手: {e}")
    send_line(helper, {"path": path, "revision": helper_revision()})
    reply = helper.recv(4096).decode(errors="replace")
    print(f"[harness] helper: {reply.strip()}", flush=True)
    if '"accepted":true' not in reply.replace(" ", ""):
        raise SystemExit("助手拒绝请求")

    try:
        conn, _ = listener.accept()
    except socket.timeout:
        raise SystemExit("worker 未回连")
    print("[harness] worker 已连接, 下发会话参数", flush=True)
    send_line(conn, {
        "server": f"https://{SERVER}:{PORT}",
        "username": user,
        "password": password,
        "mode": args.mode,
        "routes": routes if args.mode == "tun" else [],
        "seconds": args.seconds,
    })

    log = open(args.log, "w") if args.log else None
    buf = b""
    conn.settimeout(None)
    try:
        while True:
            chunk = conn.recv(65536)
            if not chunk:
                break
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                try:
                    event = json.loads(line)
                except Exception:
                    continue
                if event.get("event") == "portal":
                    with open("/tmp/ecnative-portal.json", "w") as pf:
                        json.dump(event.get("data"), pf, ensure_ascii=False, indent=1)
                    print("[harness] portal 数据已写入 /tmp/ecnative-portal.json", flush=True)
                elif event.get("event") == "log":
                    text = event.get("text", "")
                    print(text, flush=True)
                    if log:
                        log.write(text + "\n")
                        log.flush()
                elif event.get("event") == "exit":
                    print(f"[harness] 退出: {event}", flush=True)
                    return
    except KeyboardInterrupt:
        print("[harness] Ctrl-C, 请求停止", flush=True)
        try:
            send_line(conn, {"command": "stop"})
            time.sleep(6)
        except Exception:
            pass
    finally:
        if log:
            log.close()
        try:
            os.unlink(path)
        except OSError:
            pass


if __name__ == "__main__":
    main()
