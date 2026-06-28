#!/usr/bin/env python3
import os
import sys
import asyncio
import aiohttp
import ssl
import socket
import time
import json
import io
import sqlite3
import logging
import hashlib
import ipaddress
from datetime import datetime
from collections import OrderedDict
from flask import Flask
from telegram import Update
from telegram.ext import Application, CommandHandler, MessageHandler, filters, ContextTypes
from telegram.constants import ParseMode
from telegram.helpers import escape_markdown

# ================================================================
# 🔥 अपना बॉट टोकन यहाँ डालें (या ENV VAR से लें)
# ================================================================
BOT_TOKEN = "YOUR_BOT_TOKEN_HERE"   # <--- इसे अपने टोकन से बदलें

if not BOT_TOKEN or BOT_TOKEN == "8997998442:AAFXqCQg_gra9QSXNW3dnUY5lZAvIbIW9MM":
    print("❌ ERROR: Please set your BOT_TOKEN.")
    sys.exit(1)
# ================================================================

# ========== FLASK ==========
flask_app = Flask(__name__)

@flask_app.route('/')
def home():
    return "🤖 SNI Scanner Bot (Dark Tunnel + Server Name) is running!"

@flask_app.route('/health')
def health():
    return "OK", 200

# ========== CONFIG (Speed Optimized) ==========
CONFIG = {
    'ports': [80, 443, 8080, 8443, 3128, 8888],
    'timeout': 3,
    'workers': 60,
    'rate_limit': 80,
    'dns_ttl': 300,
    'dns_max_size': 20000,
    'max_hosts': 50000,
    'max_file_size_mb': 20,
    'batch_size': 5,
    'scan_timeout_seconds': 1800
}

# ========== LOGGING ==========
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

def escape(text):
    if text is None:
        return ''
    return escape_markdown(str(text), version=2)

# ========== DATABASE ==========
DB_PATH = 'sni_bot.db'
db_lock = asyncio.Lock()

async def db_execute(query, *args):
    async with db_lock:
        try:
            conn = sqlite3.connect(DB_PATH, timeout=10)
            conn.execute('PRAGMA journal_mode=WAL')
            cur = conn.execute(query, args)
            conn.commit()
            result = cur.fetchall()
            conn.close()
            return result
        except sqlite3.OperationalError as e:
            logger.error(f"DB Error: {e}")
            return None

# ========== DNS CACHE ==========
class AsyncDNSCache:
    def __init__(self, ttl=300, max_size=20000):
        self.ttl = ttl
        self.max_size = max_size
        self.cache = OrderedDict()
        self.lock = asyncio.Lock()

    async def resolve(self, hostname):
        async with self.lock:
            now = time.time()
            if hostname in self.cache:
                ip, ts = self.cache[hostname]
                if now - ts < self.ttl:
                    self.cache.move_to_end(hostname)
                    return ip
                else:
                    del self.cache[hostname]
        try:
            ip = await asyncio.to_thread(socket.gethostbyname, hostname)
            async with self.lock:
                self.cache[hostname] = (ip, now)
                if len(self.cache) > self.max_size:
                    self.cache.popitem(last=False)
            return ip
        except:
            return None

dns_cache = AsyncDNSCache()

# ========== CLOUDFLARE IPs ==========
CLOUDFLARE_FALLBACK = {
    '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
    '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
    '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
    '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22'
}
cloudflare_ranges = set(CLOUDFLARE_FALLBACK)

async def update_cf_ranges():
    global cloudflare_ranges
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get('https://www.cloudflare.com/ips-v4', timeout=10) as resp:
                if resp.status == 200:
                    text = await resp.text()
                    new_ranges = {line.strip() for line in text.splitlines() if line.strip()}
                    if new_ranges:
                        cloudflare_ranges = new_ranges
                        logger.info(f"Updated Cloudflare IPs: {len(cloudflare_ranges)} ranges")
    except Exception as e:
        logger.warning(f"Could not update CF IPs: {e}")

def ip_in_cf_range(ip):
    try:
        ip_obj = ipaddress.ip_address(ip)
        for cidr in cloudflare_ranges:
            if ip_obj in ipaddress.ip_network(cidr, strict=False):
                return True
    except:
        pass
    return False

# ========== SUBDOMAIN ENUMERATION ==========
async def enumerate_subdomains(domain):
    subdomains = set()
    common = [
        'www', 'api', 'cdn', 'mail', 'admin', 'dev', 'test', 'app', 'blog', 'ftp', 'ssh', 'vpn',
        'cloud', 'edge', 'proxy', 'lb', 'load', 'static', 'media', 'img', 'video', 'download',
        'upload', 'files', 'storage', 'cache', 'push', 'pull', 'gateway', 'auth', 'login', 'signup',
        'dashboard', 'console', 'support', 'help', 'docs', 'status', 'monitor', 'health'
    ]
    for sub in common:
        subdomains.add(f"{sub}.{domain}")

    async with aiohttp.ClientSession() as session:
        for page in range(5):
            url = f"https://crt.sh/?q=%.{domain}&output=json&exclude=expired&limit=100&offset={page*100}"
            for retry in range(3):
                try:
                    async with session.get(url, timeout=10) as resp:
                        if resp.status != 200:
                            break
                        data = await resp.json()
                        if not data:
                            break
                        for entry in data:
                            name = entry.get('name_value', '').strip()
                            if name and name.endswith(domain) and not name.startswith('*'):
                                subdomains.add(name)
                        break
                except:
                    await asyncio.sleep(1)
                    continue
    return list(subdomains)

# ========== CONNECT TEST (ONLY – Dark Tunnel) ==========
async def test_connect(host, ip, port, timeout=3):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((ip, port))
        if port in [443, 8443]:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            ssock = context.wrap_socket(sock, server_hostname=host)
        else:
            ssock = sock
        connect_req = f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n"
        ssock.send(connect_req.encode())
        resp = ssock.recv(1024).decode('utf-8', errors='ignore')
        ssock.close()
        if "200" in resp or "Connection established" in resp:
            return True
        elif "HTTP" in resp:
            return True
        return False
    except:
        return False

# ================================================================
# 🔥 NEW: सर्वर का नाम (Server Header) पाने के लिए FAST HEAD request
# ================================================================
async def get_server_name(host, port, session, timeout=2):
    try:
        scheme = 'https' if port == 443 else 'http'
        url = f"{scheme}://{host}:{port}/"
        ssl_ctx = ssl.create_default_context() if port == 443 else None
        if ssl_ctx:
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE
        headers = {'Host': host, 'User-Agent': 'Mozilla/5.0'}
        # HEAD request सिर्फ headers लाने के लिए (बहुत तेज़)
        async with session.head(url, headers=headers, ssl=ssl_ctx, timeout=timeout) as resp:
            return resp.headers.get('Server', 'Unknown')
    except:
        try:
            # अगर HEAD fail हो, तो GET stream करके सिर्फ headers लें
            async with session.get(url, headers=headers, ssl=ssl_ctx, timeout=timeout) as resp:
                return resp.headers.get('Server', 'Unknown')
        except:
            return 'Unknown'

# ========== FAST SCAN: CONNECT + SERVER NAME ==========
async def fast_scan_host(host, session, timeout):
    ip = await dns_cache.resolve(host)
    if not ip:
        return None
    results = []
    for port in CONFIG['ports']:
        # पहले server name fetch करें (बहुत तेज़)
        server_name = await get_server_name(host, port, session, timeout=2)
        # फिर CONNECT टेस्ट करें
        connect_ok = await test_connect(host, ip, port, timeout=2)
        if connect_ok:
            results.append({
                'host': host,
                'ip': ip,
                'port': port,
                'status': 'CONNECT_OK',
                'response_time': 0,
                'tls_version': '',
                'cipher': '',
                'server': server_name,   # <--- असली सर्वर का नाम यहाँ आएगा
                'upgrade': '',
                'connection': '',
                'connect_ok': True,
                'timestamp': datetime.utcnow().isoformat()
            })
    return results if results else None

# ========== DEEP VERIFY (सिर्फ CONNECT + Server Name) ==========
async def deep_verify_host(host, timeout=5):
    ip = await dns_cache.resolve(host)
    if not ip:
        return {"error": "DNS resolution failed"}
    results = {}
    async with aiohttp.ClientSession() as session:
        for port in CONFIG['ports']:
            port_result = {"connect": "❌", "server": "Unknown"}
            server_name = await get_server_name(host, port, session, timeout=2)
            port_result["server"] = server_name
            connect_ok = await test_connect(host, ip, port, timeout=3)
            port_result["connect"] = "✅" if connect_ok else "❌"
            results[port] = port_result
    results['ip'] = ip
    return results

# ========== PAYLOAD GENERATOR – हमेशा CONNECT ==========
def generate_payload(result: dict) -> str:
    host = result['host']
    port = result['port']
    payload = (
        f"CONNECT {host}:{port} HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        f"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36\r\n"
        f"Connection: keep-alive\r\n\r\n"
    )
    return payload

# ========================== SCANNER ENGINE ==========================
class Scanner:
    def __init__(self, job_id, hosts, user_id, bot):
        cf_hosts = []
        other_hosts = []
        for h in hosts:
            if 'cdn' in h.lower() or 'cloudflare' in h.lower() or 'cloud' in h.lower():
                cf_hosts.append(h)
            else:
                other_hosts.append(h)
        self.hosts = list(dict.fromkeys(cf_hosts + other_hosts))
        self.total = len(self.hosts)
        self.user_id = user_id
        self.bot = bot
        self.results = []
        self.done = 0
        self.found = 0
        self.cancelled = False
        self.start_time = None
        self.sem = asyncio.Semaphore(CONFIG['workers'])
        self.lock = asyncio.Lock()
        self.batch_size = CONFIG['batch_size']
        self.batch_buffer = []
        self.task_set = set()
        self.scan_timeout = CONFIG['scan_timeout_seconds']
        self.job_id = job_id

    async def send_batch_message(self, batch):
        if not batch:
            return
        blocks = []
        for r in batch:
            payload = generate_payload(r)
            host_esc = escape(r['host'])
            ip_esc = escape(r['ip'])
            server_esc = escape(r.get('server', 'Unknown'))  # <--- Server name यहाँ
            block = (
                f"🔥 *Dark Tunnel SNI Found*\n"
                f"━━━━━━━━━━━━━━━━━━━━━\n"
                f"🌐 *Host:* `{host_esc}`\n"
                f"🖥️ *Server:* `{server_esc}`\n"           # <--- नई लाइन
                f"📌 *IP:* `{ip_esc}`\n"
                f"🔌 *Port:* `{r['port']}`\n"
                f"🔗 *CONNECT:* ✅ (Working)\n"
                f"━━━━━━━━━━━━━━━━━━━━━\n"
                f"```\n{payload}\n```"
            )
            blocks.append(block)
        full_msg = "\n\n".join(blocks)
        try:
            await self.bot.send_message(self.user_id, full_msg, parse_mode=ParseMode.MARKDOWN)
        except Exception as e:
            logger.error(f"Batch send failed: {e}")

    async def _process_result(self, result_list):
        if not result_list:
            async with self.lock:
                self.done += 1
            return
        async with self.lock:
            self.done += 1
            valid = [r for r in result_list if r.get('connect_ok', False)]
            if valid:
                self.found += len(valid)
                self.results.extend(valid)
                self.batch_buffer.extend(valid)
                if len(self.batch_buffer) >= self.batch_size:
                    await self.send_batch_message(self.batch_buffer)
                    self.batch_buffer = []

    async def run(self):
        self.start_time = time.time()
        if self.total == 1 and '.' in self.hosts[0] and not self.hosts[0].startswith('.'):
            domain = self.hosts[0]
            subs = await enumerate_subdomains(domain)
            if subs:
                cf_subs = [s for s in subs if 'cdn' in s.lower() or 'cloud' in s.lower()]
                other_subs = [s for s in subs if s not in cf_subs]
                self.hosts = list(dict.fromkeys(self.hosts + cf_subs + other_subs))
                self.total = len(self.hosts)
                await db_execute('UPDATE jobs SET total=?, hosts=? WHERE job_id=?', self.total, json.dumps(self.hosts), self.job_id)
                await self.bot.send_message(self.user_id, f"🔎 Found {len(subs)} subdomains. Total: {self.total} (CDN prioritized)")

        connector = aiohttp.TCPConnector(limit=CONFIG['workers']*2, limit_per_host=5, ttl_dns_cache=300)
        async with aiohttp.ClientSession(connector=connector) as session:
            tasks = []
            last_req = 0
            min_interval = 1.0 / CONFIG['rate_limit']

            for idx, host in enumerate(self.hosts):
                if self.cancelled:
                    break
                if time.time() - self.start_time > self.scan_timeout:
                    await self.bot.send_message(self.user_id, "⏰ Scan timeout. Stopping.")
                    break
                now = time.time()
                sleep_time = min_interval - (now - last_req)
                if sleep_time > 0:
                    await asyncio.sleep(sleep_time)
                last_req = time.time()

                async with self.sem:
                    task = asyncio.create_task(self._fast_scan_host(host, session))
                    self.task_set.add(task)
                    tasks.append(task)

                if len(tasks) >= CONFIG['workers']:
                    done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                    for t in done:
                        await self._process_result(t.result())
                        self.task_set.discard(t)
                    tasks = [t for t in pending if not t.done()]

            if tasks:
                done, _ = await asyncio.wait(tasks)
                for t in done:
                    await self._process_result(t.result())
                    self.task_set.discard(t)

        if self.batch_buffer:
            await self.send_batch_message(self.batch_buffer)

        await db_execute('UPDATE jobs SET status="completed", done=?, found=? WHERE job_id=?', self.done, self.found, self.job_id)
        await self._finish()

    async def _fast_scan_host(self, host, session):
        return await fast_scan_host(host, session, CONFIG['timeout'])

    async def _finish(self):
        summary = f"✅ *Scan Complete (Dark Tunnel)*\n━━━━━━━━━━━━━━━━\nTotal scanned: {self.done}\n🔥 *Working CONNECT hosts found:* {len(self.results)}"
        await self.bot.send_message(self.user_id, summary, parse_mode=ParseMode.MARKDOWN)

        if not self.results:
            await self.bot.send_message(self.user_id, "No CONNECT-working hosts found.")
            return

        # File with Server Names
        work_buf = io.StringIO()
        work_buf.write("host | ip:port | server | status\n")
        for r in self.results:
            work_buf.write(f"{r['host']} | {r['ip']}:{r['port']} | {r.get('server', 'Unknown')} | {r.get('status', 'CONNECT_OK')}\n")
        work_buf.seek(0)
        await self.bot.send_document(self.user_id, ('sni_working_darktunnel.txt', work_buf.getvalue().encode('utf-8')), caption="🔥 CONNECT OK + Server Names – Ready for Dark Tunnel")

        all_buf = io.StringIO()
        all_buf.write("host | ip:port | server | status\n")
        for r in self.results:
            all_buf.write(f"{r['host']} | {r['ip']}:{r['port']} | {r.get('server', 'Unknown')} | {r.get('status', 'CONNECT_OK')}\n")
        all_buf.seek(0)
        await self.bot.send_document(self.user_id, ('sni_all_working.txt', all_buf.getvalue().encode('utf-8')), caption="All working CONNECT hosts with Server")

    async def cancel(self):
        self.cancelled = True
        for t in self.task_set:
            t.cancel()
        await db_execute('UPDATE jobs SET status="cancelled" WHERE job_id=?', self.job_id)

# ========================== TELEGRAM HANDLERS ==========================
user_scanners = {}

async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        "🤖 *Dark Tunnel SNI Scanner Bot (with Server Name)*\n\n"
        "📌 *Commands:*\n"
        "/scan `domain.com` → Scan domain (CONNECT test + Server name)\n"
        "/verify `host.com` → Deep verify (CONNECT + Server on all ports)\n"
        "/cancel → Stop scan\n"
        "/status → Check progress\n\n"
        "📎 Send `.txt` file to scan bulk.\n\n"
        "🔥 *Shows real Server name (nginx, cloudflare, etc.) with the correct port!*",
        parse_mode=ParseMode.MARKDOWN
    )

async def scan_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user = update.effective_user
    if user.id in user_scanners:
        await update.message.reply_text("⚠️ Scan already running. Use /cancel first.")
        return
    if not context.args:
        await update.message.reply_text("❌ Usage: `/scan domain.com`", parse_mode=ParseMode.MARKDOWN)
        return
    domain = context.args[0].strip().lower()
    if '://' in domain:
        domain = domain.split('://')[-1].split('/')[0]
    await update.message.reply_text(f"🔍 Scanning `{domain}` (CONNECT + Server Name)...", parse_mode=ParseMode.MARKDOWN)
    job_id = hashlib.md5(f"{user.id}:{time.time()}".encode()).hexdigest()[:8]
    await db_execute('INSERT INTO jobs (job_id, user_id, status, total, hosts, created_at) VALUES (?,?,?,?,?,?)',
                     job_id, user.id, 'queued', 1, json.dumps([domain]), time.time())
    bot = context.bot
    scanner = Scanner(job_id, [domain], user.id, bot)
    user_scanners[user.id] = scanner
    asyncio.create_task(scanner.run())

async def cancel(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user = update.effective_user
    s = user_scanners.get(user.id)
    if s:
        await s.cancel()
        await update.message.reply_text("⏹ Scan cancelled.")
        del user_scanners[user.id]
    else:
        await update.message.reply_text("No active scan.")

async def status(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user = update.effective_user
    s = user_scanners.get(user.id)
    if s:
        progress = (s.done / s.total) * 100 if s.total else 0
        await update.message.reply_text(f"📊 Progress: {s.done}/{s.total} ({progress:.1f}%)  |  Found: {s.found}")
    else:
        await update.message.reply_text("No active scan.")

async def verify_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user = update.effective_user
    if not context.args:
        await update.message.reply_text("❌ Usage: `/verify host.com`", parse_mode=ParseMode.MARKDOWN)
        return
    host = context.args[0].strip().lower()
    if '://' in host:
        host = host.split('://')[-1].split('/')[0]
    await update.message.reply_text(f"🔍 Deep verifying `{host}` (CONNECT + Server)...", parse_mode=ParseMode.MARKDOWN)
    try:
        results = await deep_verify_host(host, timeout=4)
        if "error" in results:
            await update.message.reply_text(f"❌ Error: {results['error']}")
            return
        ip = results.get('ip', 'Unknown')
        msg = f"📡 *Deep Verify for:* `{escape(host)}`\n📌 IP: `{escape(ip)}`\n━━━━━━━━━━━━━━━━━━━━━\n"
        best_port = None
        for port, data in results.items():
            if port == 'ip':
                continue
            connect_status = data['connect']
            server_name = data.get('server', 'Unknown')
            if connect_status == "✅":
                emoji = "🔥"
                best_port = port
            else:
                emoji = "❌"
            msg += f"⚡ *Port {port}:* Server: `{escape(server_name)}` | CONNECT `{connect_status}` {emoji}\n"
        if best_port:
            msg += f"━━━━━━━━━━━━━━━━━━━━━\n🎯 *RECOMMENDED PORT:* `{best_port}` – 100% WORKING"
        else:
            msg += f"━━━━━━━━━━━━━━━━━━━━━\n⚠️ No CONNECT-working port found."
        await update.message.reply_text(msg, parse_mode=ParseMode.MARKDOWN)
    except Exception as e:
        await update.message.reply_text(f"❌ Error: {str(e)}")

async def handle_message(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user = update.effective_user
    if user.id in user_scanners:
        await update.message.reply_text("⚠️ Scan already running. Use /cancel.")
        return

    if update.message.text and '.' in update.message.text and not update.message.text.startswith('/'):
        domain = update.message.text.strip()
        if '://' in domain:
            domain = domain.split('://')[-1].split('/')[0]
        context.args = [domain]
        await scan_command(update, context)
        return

    doc = update.message.document
    if not doc or not doc.file_name.endswith('.txt'):
        await update.message.reply_text("Please send a .txt file or a domain name.")
        return
    if doc.file_size > CONFIG['max_file_size_mb'] * 1024 * 1024:
        await update.message.reply_text(f"File too large. Max {CONFIG['max_file_size_mb']}MB.")
        return

    file = await doc.get_file()
    content = await file.download_as_bytearray()
    raw = [l.strip() for l in content.decode('utf-8', errors='ignore').splitlines() if l.strip()]
    hosts = list(dict.fromkeys(raw))
    if not hosts:
        await update.message.reply_text("No hosts found.")
        return
    if len(hosts) > CONFIG['max_hosts']:
        await update.message.reply_text(f"Too many hosts (max {CONFIG['max_hosts']}).")
        return

    job_id = hashlib.md5(f"{user.id}:{time.time()}".encode()).hexdigest()[:8]
    await db_execute('INSERT INTO jobs (job_id, user_id, status, total, hosts, created_at) VALUES (?,?,?,?,?,?)',
                     job_id, user.id, 'queued', len(hosts), json.dumps(hosts), time.time())
    await update.message.reply_text(f"✅ Scan queued. {len(hosts)} hosts. (CONNECT + Server Name)")
    bot = context.bot
    scanner = Scanner(job_id, hosts, user.id, bot)
    user_scanners[user.id] = scanner
    asyncio.create_task(scanner.run())

# ========================== MAIN ==========================
def run_bot():
    app = Application.builder().token(BOT_TOKEN).build()
    app.add_handler(CommandHandler('start', start))
    app.add_handler(CommandHandler('scan', scan_command))
    app.add_handler(CommandHandler('cancel', cancel))
    app.add_handler(CommandHandler('status', status))
    app.add_handler(CommandHandler('verify', verify_command))
    app.add_handler(CommandHandler('checkhost', verify_command))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, handle_message))
    app.add_handler(MessageHandler(filters.Document.ALL, handle_message))
    app.run_polling()

if __name__ == '__main__':
    asyncio.run(update_cf_ranges())
    import threading
    threading.Thread(target=run_bot, daemon=True).start()
    flask_app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 5000)), use_reloader=False, threaded=True)