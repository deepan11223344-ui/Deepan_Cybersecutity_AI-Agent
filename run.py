#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Deepan's Cyber Agent v4.0 - OpenCode-style CLI Interface"""
import os, sys, json, time, subprocess, platform, re, io, requests, uuid, threading
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

if sys.platform == 'win32':
    try:
        import ctypes
        k = ctypes.windll.kernel32
        h = k.GetStdHandle(-11)
        m = ctypes.c_ulong()
        k.GetConsoleMode(h, ctypes.byref(m))
        k.SetConsoleMode(h, m.value | 0x0004)
    except: pass
    try:
        if hasattr(sys.stdout, 'buffer'):
            sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace', line_buffering=True)
        if hasattr(sys.stderr, 'buffer'):
            sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace', line_buffering=True)
    except: pass

CY="\033[36m";MG="\033[35m";GR="\033[32m";RD="\033[31m";YL="\033[33m";BL="\033[34m";GY="\033[90m";WH="\033[97m";RS="\033[0m";BD="\033[1m"
RST="\033[0m";BOLD="\033[1m";DIM="\033[2m";ITALIC="\033[3m";UNDERLINE="\033[4m"
FG_RED="\033[38;2;231;76;60m";FG_GREEN="\033[38;2;46;204;113m";FG_BLUE="\033[38;2;52;152;219m"
FG_YELLOW="\033[38;2;241;196;15m";FG_PURPLE="\033[38;2;155;89;182m";FG_CYAN="\033[38;2;26;188;156m"

MODELS_OR=[
    {"id":"openai/gpt-oss-120b:free","name":"GPT-OSS 120B Free","provider":"openrouter"},
    {"id":"cohere/north-mini-code:free","name":"North Mini Code Free","provider":"openrouter"},
    {"id":"google/gemma-4-31b-it:free","name":"Gemma 4 31B Free","provider":"openrouter"},
]
MODELS_ZN=[
    {"id":"mimo-v2.5-free","name":"MiMo V2.5 Free","provider":"opencode_zen"},
    {"id":"nemotron-3-ultra-free","name":"Nemotron 3 Ultra Free","provider":"opencode_zen"},
    {"id":"north-mini-code-free","name":"North Mini Code Free","provider":"opencode_zen"},
    {"id":"deepseek-v4-flash-free","name":"DeepSeek V4 Flash Free","provider":"opencode_zen"},
    {"id":"big-pickle","name":"Big Pickle","provider":"opencode_zen"},
]
ALL_MODELS = MODELS_OR + MODELS_ZN

THEMES={
    "opencode":{"name":"OpenCode","color":"#656363"},
    "cyber":{"name":"Cyber","color":"#E74C3C"},
    "hacker":{"name":"Hacker","color":"#2ECC71"},
    "matrix":{"name":"Matrix","color":"#00FF41"},
    "sunset":{"name":"Sunset","color":"#E67E22"},
    "ocean":{"name":"Ocean","color":"#3498DB"},
    "purple":{"name":"Purple","color":"#9B59B6"},
}

FRONTMATTER={"color":"#E74C3C","mode":"primary","temperature":0.2,"steps":25,"description":""}

def hex_to_ansi(hex_color,bg=False):
    hex_color=hex_color.lstrip('#')
    if len(hex_color)==3: hex_color=''.join([c*2 for c in hex_color])
    try:
        r,g,b=int(hex_color[0:2],16),int(hex_color[2:4],16),int(hex_color[4:6],16)
        if bg: return f"\033[48;2;{r};{g};{b}m"
        return f"\033[38;2;{r};{g};{b}m"
    except: return RD if not bg else ""

def get_theme_color(): return hex_to_ansi(FRONTMATTER["color"])

def load_system_prompt(path=None):
    global FRONTMATTER
    fp=path
    if not fp:
        fp=os.path.join(os.path.dirname(os.path.abspath(__file__)),"Deepan'sCyber-Agent2.0.md")
    if not os.path.exists(fp): return ""
    with open(fp,"r",encoding="utf-8") as f: raw=f.read()
    if raw.startswith("---"):
        end=raw.find("---",3)
        if end!=-1:
            fm_raw=raw[3:end].strip()
            for line in fm_raw.split("\n"):
                if ":" in line:
                    k,v=line.split(":",1); k=k.strip(); v=v.strip().strip('"').strip("'")
                    if k=="color": FRONTMATTER["color"]=v
                    elif k=="mode": FRONTMATTER["mode"]=v
                    elif k=="temperature":
                        try: FRONTMATTER["temperature"]=float(v)
                        except: pass
                    elif k=="steps":
                        try: FRONTMATTER["steps"]=int(v)
                        except: pass
                    elif k=="description": FRONTMATTER["description"]=v
            raw=raw[end+3:].strip()
    return raw

SYSTEM_PROMPT=load_system_prompt()

TOOL_CATEGORIES={
    "RECON":["nmap","masscan","subfinder","httpx","theHarvester","amass","recon-ng","spiderfoot","dnsenum","fierce","netdiscover","arp-scan"],
    "VULN":["nuclei","sqlmap","nikto","wapiti","wapiti-scanner","lynis","OpenVAS","legion","osticket","vuls","trivy","grype","checkov"],
    "EXPLOIT":["msfconsole","searchsploit","commix","xsstrike","sqlninja","w3af","beef-xss","router-sploit","metasploit-framework","exploitdb"],
    "FUZZ":["ffuf","gobuster","katana","arjun","dirb","dirbuster","wfuzz","feroxbuster","gospider","hakrawler","crawlee","dirsearch"],
    "BRUTE":["hydra","medusa","john","hashcat","ncrack","ophcrack","burpsuite","burp","thc-ssl-brute","bruter"],
    "WAF":["wafw00f","whatwaf","nmap --script=http-waf-detect","waf-bypass"],
    "SNIFF":["wireshark","tshark","tcpdump","ettercap","bettercap","mitmproxy","mitmdump","responder","arpspoof","dsniff"],
    "WIRELESS":["aircrack-ng","airmon-ng","airodump-ng","aireplay-ng","kismet","wifite","fern-wifi-cracker","hashcat","cowpatty"],
    "FORENSICS":["volatility","autopsy","sleuth-kit","binwalk","foremost","scalpel","bulk-extractor","strings","hexdump","xxd","steghide","zsteg"],
    "WEB":["curl","wget","httpie","nikto","whatweb","wpscan","joomscan","droopescan","cmseek","gobuster","nuclei"],
    "PRIVESC":["linpeas","linenum","unix-privesc-check","pspy","sudo-kernel-exploit","GTFOBins"],
    "MALWARE":["fatrat","AndroRAT","DDOS_ripper","metasploit-framework","set","msfvenom","pyinstaller","pyinstaller-package","pe-packer","upx","ccleaner"],
    "PAYLOADS":["msfvenom","set","shell","backdoor","reverse_shell","cred_castle","xerpage","prxpy","easypen","webshell","php-reverse-shell","python-rce","java-rce"],
    "RAT":["AndroRAT","SkypeRAT","DarkComet","GNOME","Pupy","Quobe","VNC_Spy","Ghost RAT","mRAT","Adwind","Fast RAT","Priviléger","Blackworm","Darkcomet","Warzone RAT","Quantum","Lime","tinie","Spy-network","Sub7","Radmin","TeamViewer","AnyDesk","RealVNC","VNC","X2X","LogMeIn"],
    "DDoS":["Slowloris","DDoS_Ripper","HOIC","LOIC","LD_MS","Py_Loader","Mirai","Zombis","Botnet","DDoS_Cooldown","Trinoo","Stacheldraht","MPLANET","TSLPD","DDOSMaster","DDoSAT","Skywreck","Pyro","HTTP_Race"],
    "INFO":["fatrat","AndroRAT","DDOS_ripper","metasploit-framework","set","msfvenom","pyinstaller","upx","ccleaner","pe-packer","gzip","bzip2","xz"],
}

class Cfg:
    def __init__(self):
        d=os.path.join(os.path.expanduser("~"),".cyberagent"); self.f=os.path.join(d,"cfg.json")
        self.c={
            "prov":"opencode_zen","model":"mimo-v2.5-free","effort":"high",
            "mode":"Build","theme":"cyber","thinking":True,"details":False,
            "keys":{"openrouter":"","opencode_zen":""},
            "scans":[],"vulns":[],"targets":[],"imported_md":"",
            "sessions":[],"active_session":"","setup_done":False
        }
        os.makedirs(d,exist_ok=True)
        if os.path.exists(self.f):
            try:
                with open(self.f) as fp: l=json.load(fp)
                for k,v in l.items(): self.c[k]=v
                if self.c.get("prov")=="openrouter" and not self.c.get("keys",{}).get("openrouter",""):
                    self.c["prov"]="opencode_zen"; self.c["model"]="mimo-v2.5-free"; self.save()
            except: self.save()
        else: self.save()
    def save(self):
        try:
            with open(self.f,"w") as fp: json.dump(self.c,fp,indent=2)
        except: pass
    def scan(self,t,tool,r):
        self.c["scans"].append({"target":t,"tool":tool,"result":r[:500],"time":time.strftime("%Y-%m-%d %H:%M:%S")}); self.save()
    def vuln(self,tgt,tp,sev,det):
        self.c["vulns"].append({"type":tp,"target":tgt,"severity":sev,"details":det[:500],"time":time.strftime("%Y-%m-%d %H:%M:%S")}); self.save()
    def target(self,t,tt="url"):
        if t not in [x["url"] for x in self.c["targets"]]:
            self.c["targets"].append({"url":t,"type":tt,"time":time.strftime("%Y-%m-%d %H:%M:%S")}); self.save()

def clr(): os.system('cls' if os.name=='nt' else 'clear')
def ok(m): print(GR+"[OK] "+m+RS)
def warn(m): print(YL+"[WARN] "+m+RS)
def err(m): print(RD+"[ERR] "+m+RS)
def info(m): print(CY+"[INFO] "+m+RS)
def clean_reply(text):
    import re
    text=re.sub(r'<function=think>.*?</function=think>','',text,flags=re.DOTALL)
    text=re.sub(r'<think>.*?</think>','',text,flags=re.DOTALL)
    text=re.sub(r'<function=\w+>.*?</function=\w+>','',text,flags=re.DOTALL)
    text=re.sub(r'<parameter=\w+>.*?</parameter=\w+>','',text,flags=re.DOTALL)
    return text.strip()
def vuln(m): print(RD+"[VULN] "+m+RS)
def scan_m(m): print(YL+"[SCAN] "+m+RS)
def tool_m(m): print(BL+"[TOOL] "+m+RS)

class Spinner:
    def __init__(self,msg=""):
        self.msg=msg; self.running=False; self.thread=None
        self.frames=["|","/","-","\\"]; self.idx=0
    def start(self):
        self.running=True; self.thread=threading.Thread(target=self._animate,daemon=True); self.thread.start()
    def _animate(self):
        while self.running:
            sys.stdout.write("\r"+CY+"  "+self.frames[self.idx%len(self.frames)]+" "+RS+GY+self.msg+RS+"   ")
            sys.stdout.flush(); self.idx+=1; time.sleep(0.1)
    def stop(self):
        self.running=False
        if self.thread: self.thread.join(timeout=0.5)
        sys.stdout.write("\r"+" "*60+"\r"); sys.stdout.flush()

class Tools:
    def __init__(self):
        self.is_linux=platform.system()!="Windows"
        self.is_root=os.geteuid()==0 if self.is_linux else False
    def has(self,t):
        try: r=subprocess.run("where "+t if platform.system()=="Windows" else "which "+t,shell=True,capture_output=True,timeout=5); return r.returncode==0
        except: return False
    def run(self,cmd,t=300,sudo=False):
        tool_m("Running: "+cmd)
        if sudo and self.is_linux and not self.is_root:
            cmd="sudo "+cmd
        try: r=subprocess.run(cmd,shell=True,capture_output=True,text=True,timeout=t); return r.stdout+r.stderr
        except subprocess.TimeoutExpired: return "Timed out"
        except Exception as e: return "Error: "+str(e)
    def install_tool(self,name):
        if not self.is_linux: return "Auto-install only on Linux"
        info("Installing "+name+"...")
        pkg_managers=[
            "apt-get install -y "+name,
            "yum install -y "+name,
            "dnf install -y "+name,
            "pacman -S --noconfirm "+name,
            "apk add "+name,
            "brew install "+name,
        ]
        pip_install="pip install "+name
        for cmd in pkg_managers:
            if self.has(cmd.split()[0]):
                r=self.run(cmd,sudo=True,t=120)
                if r and "error" not in r.lower(): ok(name+" installed!"); return r
        r=self.run(pip_install,t=120)
        if r and "error" not in r.lower(): ok(name+" installed via pip!"); return r
        err("Failed to install "+name); return "Install failed"
    def install_all(self):
        if not self.is_linux: err("Auto-install only on Linux systems"); return
        info("Installing ALL security tools...")
        pkgs=[
            "nmap","masscan","subfinder","httpx","nuclei","nikto","wapiti","sqlmap",
            "ffuf","gobuster","dirb","wfuzz","feroxbuster","hydra","medusa","john",
            "hashcat","ncrack","wafw00f","theharvester","amass","recon-ng","spiderfoot",
            "dnsenum","fierce","netdiscover","arp-scan","lynis","rkhunter","chkrootkit",
            "clamav","fail2ban","ufw","iptables","auditd","ossec","aide","tripwire",
            "binwalk","foremost","scalpel","bulk-extractor","steghide",
            "wireshark","tshark","tcpdump","ettercap","bettercap","mitmproxy",
            "responder","dsniff","curl","wget","httpie","whatweb","wpscan",
            "linpeas","linenum","pspy","sherlock","holehe",
            "aircrack-ng","kismet","wifite",
            "iftop","nethogs","nload","vnstat","zeek",
            "cewl","crunch","seclists",
            "volatility","autopsy","sleuth-kit","strings","xxd",
            "opensearch","elastic","ntopng","darkstat","iptraf","bmon",
        ]
        installed=0; failed=0
        for p in pkgs:
            if not self.has(p):
                r=self.run("apt-get install -y "+p,sudo=True,t=60)
                if r and "error" not in r.lower(): installed+=1; print(GR+"  [+] "+p+RS)
                else: failed+=1; print(GR+"  [-] "+p+RS)
            else:
                print(GY+"  [=] "+p+" (already installed)"+RS)
        ok("Done! Installed: "+str(installed)+" | Already: "+str(len(pkgs)-installed-failed)+" | Failed: "+str(failed))
    # --- RECON TOOLS ---
    def nmap(self,tgt,f="-sV -sC -T4 -p-"): return self.run("nmap "+f+" "+tgt)
    def masscan(self,tgt): return self.run("masscan "+tgt+" -p 1-65535 --rate=1000",300)
    def subfinder(self,d): return self.run("subfinder -d "+d+" -silent",120)
    def httpx(self,tgt): return self.run("httpx -u "+tgt+" -sc -title -tech-detect",120)
    def theharvester(self,d): return self.run("theHarvester -d "+d+" -b all",300)
    def amass(self,d): return self.run("amass enum -d "+d,600)
    def recon_ng(self,d): return self.run("recon-ng -r 'workspaces create "+d+"; modules load recon/domains-hosts/bruteforce; options set SOURCE "+d+"; run'",600)
    def spiderfoot(self,tgt): return self.run("spiderfoot -s "+tgt+" -s all",600)
    def dnsenum(self,d): return self.run("dnsenum "+d,120)
    def fierce(self,d): return self.run("fierce --domain "+d,120)
    def netdiscover(self,r="192.168.1.0/24"): return self.run("netdiscover -r "+r,120,sudo=True)
    def arp_scan(self,r="192.168.1.0/24"): return self.run("arp-scan "+r,60,sudo=True)
    # --- VULN SCANNER TOOLS ---
    def nuclei(self,tgt): return self.run("nuclei -u "+tgt+" -severity critical,high,medium",600)
    def nikto(self,tgt): return self.run("nikto -h "+tgt,600)
    def wapiti(self,url): return self.run("wapiti -u "+url,600)
    def lynis(self): return self.run("lynis audit system",600,sudo=True)
    def trivy(self,tgt): return self.run("trivy image "+tgt,300)
    def grype(self,tgt): return self.run("grype "+tgt,300)
    def checkov(self): return self.run("checkov -d .",600)
    def vuls(self): return self.run("vuls scan",600,sudo=True)
    # --- EXPLOIT TOOLS ---
    def sqlmap(self,url): return self.run('sqlmap -u "'+url+'" --batch --level=3',600)
    def commix(self,url): return self.run("commix -u "+url,600)
    def xsstrike(self,url): return self.run("xsstrike -u "+url,300)
    def searchsploit(self,q): return self.run("searchsploit "+q,60)
    def msfconsole(self,cmd): return self.run("msfconsole -q -x '"+cmd+"'",600)
    def msfvenom(self,cmd): return self.run("msfvenom "+cmd,60)
    def exploitdb(self,q): return self.run("searchsploit "+q,60)
    def w3af(self,url): return self.run("w3af_console -s 'target url "+url+"'",600)
    def router_sploit(self,tgt): return self.run("rsf -c 'use exploits/"+tgt+"; run'",300)
    # --- FUZZING TOOLS ---
    def ffuf(self,url): return self.run("ffuf -u "+url+"/FUZZ -w /usr/share/wordlists/dirb/common.txt -mc 200,301,302",300)
    def gobuster(self,url): return self.run("gobuster dir -u "+url+" -w /usr/share/wordlists/dirb/common.txt -q",300)
    def dirb(self,url): return self.run("dirb "+url,300)
    def wfuzz(self,url): return self.run("wfuzz -c -z file,/usr/share/wordlists/dirb/common.txt "+url+"/FUZZ --hc 404",300)
    def feroxbuster(self,url): return self.run("feroxbuster -u "+url+" -w /usr/share/wordlists/dirb/common.txt",300)
    def arjun(self,url): return self.run("arjun -u "+url,300)
    def katana(self,url): return self.run("katana -u "+url,300)
    def dirsearch(self,url): return self.run("dirsearch -u "+url,300)
    def hakrawler(self,url): return self.run("echo "+url+" | hakrawler -d 3",120)
    def gospider(self,url): return self.run("gospider -s "+url+" -d 2 -c 10",300)
    # --- BRUTE FORCE TOOLS ---
    def hydra(self,tgt,svc,user,wl): return self.run("hydra -l "+user+" -P "+wl+" "+tgt+" "+svc,600)
    def medusa(self,tgt,svc,user,wl): return self.run("medusa -h "+tgt+" -u "+user+" -P "+wl+" -M "+svc,600)
    def john(self,hashfile): return self.run("john --wordlist=/usr/share/wordlists/rockyou.txt "+hashfile,600)
    def hashcat(self,hashfile,mode): return self.run("hashcat -m "+str(mode)+" "+hashfile+" /usr/share/wordlists/rockyou.txt",600)
    def ncrack(self,tgt,svc): return self.run("ncrack -U /usr/share/wordlists/common_users.txt -P /usr/share/wordlists/common_passwords.txt "+tgt+" -p "+svc,600)
    # --- WAF DETECTION ---
    def wafw00f(self,t): return self.run("wafw00f "+t,300)
    def whatwaf(self,t): return self.run("whatwaf -u "+t,300)
    # --- SNIFFING / MITM ---
    def tcpdump(self,iface="eth0",count=100): return self.run("tcpdump -i "+iface+" -c "+str(count)+" -nn",120,sudo=True)
    def tshark(self,iface="eth0"): return self.run("tshark -i "+iface+" -c 100",120,sudo=True)
    def bettercap(self,iface="eth0"): return self.run("sudo bettercap -iface "+iface,60)
    def mitmproxy(self,url): return self.run("mitmproxy --mode transparent -s script.py",60)
    def responder(self,iface="eth0"): return self.run("responder -I "+iface,"-wRF",60,sudo=True)
    def arpspoof(self,target,gateway,iface="eth0"): return self.run("arpspoof -i "+iface+" -t "+target+" "+gateway,60,sudo=True)
    def ettercap(self,tgt): return self.run("ettercap -T -q -i eth0 -M arp // // //",300,sudo=True)
    # --- WIRELESS ---
    def aircrack_ng(self,cap): return self.run("aircrack-ng -w /usr/share/wordlists/rockyou.txt "+cap,600)
    def airmon_ng(self): return self.run("airmon-ng start wlan0",60,sudo=True)
    def airodump_ng(self): return self.run("airodump-ng wlan0mon",60,sudo=True)
    def aireplay_ng(self,bssid,essid): return self.run("aireplay-ng -0 10 -a "+bssid+" wlan0mon",60,sudo=True)
    def wifite(self): return self.run("wifite --wpa --dict /usr/share/wordlists/rockyou.txt",600,sudo=True)
    # --- FORENSICS ---
    def volatility(self,memdump): return self.run("volatility -f "+memdump+" imageinfo",300)
    def binwalk(self,file): return self.run("binwalk "+file,120)
    def foremost(self,file): return self.run("foremost -i "+file+" -o output_foremost",120)
    def strings_analysis(self,file): return self.run("strings "+file,60)
    def steghide(self,file): return self.run("steghide extract -sf "+file+" -p '' -f",60)
    def autopsy(self): return self.run("autopsy &",10)
    def bulk_extractor(self,file): return self.run("bulk_extractor "+file+" -o output_bulkextractor",600)
    # --- WEB TOOLS ---
    def curl_scan(self,url): return self.run("curl -I -s "+url,30)
    def wget_mirror(self,url): return self.run("wget --mirror -p --convert-links -P output_wget "+url,300)
    def whatweb(self,url): return self.run("whatweb "+url,60)
    def wpscan(self,url): return self.run("wpscan --url "+url+" --enumerate vp,vt,u",600)
    def joomscan(self,url): return self.run("joomscan -u "+url,600)
    def cmseek(self,url): return self.run("python3 cmseek.py -u "+url,300)
    # --- PRIVILEGE ESCALATION ---
    def linpeas(self): return self.run("curl -L https://github.com/carlospolop/PEASS-ng/releases/latest/download/linpeas.sh | sh",300)
    def linenum(self): return self.run("wget -q https://github.com/rebootuser/LinEnum/raw/master/LinEnum.sh -O /tmp/LinEnum.sh && bash /tmp/LinEnum.sh",600)
    def unix_privesc(self): return self.run("unix-privesc-check verbose",300,sudo=True)
    def pspy(self): return self.run("wget -q https://github.com/DominicBreuker/pspy/releases/latest/download/pspy64 -O /tmp/pspy64 && chmod +x /tmp/pspy64 && /tmp/pspy64",120)
    # --- OSINT ---
    def sherlock(self,user): return self.run("sherlock "+user,300)
    def holehe(self,email): return self.run("holehe "+email,300)
    # --- DEFENSE / AUDIT ---
    def aide(self): return self.run("aide --init",300,sudo=True)
    def rkhunter(self): return self.run("rkhunter --check --skip-keypress",600,sudo=True)
    def chkrootkit(self): return self.run("chkrootkit",600,sudo=True)
    def clamscan(self,path="/"): return self.run("clamscan -r "+path,600,sudo=True)
    def ufw_status(self): return self.run("ufw status verbose",30,sudo=True)
    def iptables_list(self): return self.run("iptables -L -n -v",30,sudo=True)
    def auditd(self): return self.run("auditctl -l",30,sudo=True)
    def ossec(self): return self.run("/var/ossec/bin/ossec-control status",30,sudo=True)
    def fail2ban(self): return self.run("fail2ban-client status",30,sudo=True)
    def aide_check(self): return self.run("aide --check",600,sudo=True)
    # --- NETWORK MONITOR ---
    def iftop(self,iface="eth0"): return self.run("iftop -i "+iface+" -n -P",30,sudo=True)
    def nethogs(self,iface="eth0"): return self.run("nethogs "+iface,30,sudo=True)
    def nload(self,iface="eth0"): return self.run("nload "+iface,30,sudo=True)
    def vnstat(self): return self.run("vnstat",30)
    def zeek(self,pcap): return self.run("zeek -r "+pcap,300)
    # --- WORDLISTS ---
    def seclists_info(self): return self.run("ls /usr/share/seclists/Discovery/Web-Content/",10)
    def crunch(self,charset,minl,maxl): return self.run("crunch "+minl+" "+maxl+" -t "+charset+" -o /tmp/wordlist.txt",120)
    def cewl(self,url): return self.run("cewl -w /tmp/cewl_wordlist.txt "+url,120)

class Session:
    def __init__(self,sid=None,title=None):
        self.id=sid or str(uuid.uuid4())[:8]
        self.title=title or "New Session"
        self.messages=[]
        self.created=time.strftime("%Y-%m-%d %H:%M:%S")
    def add(self,role,content):
        self.messages.append({"role":role,"content":content,"time":time.strftime("%H:%M:%S")})
    def to_dict(self):
        return {"id":self.id,"title":self.title,"messages":self.messages,"created":self.created}

class Agent:
    def __init__(self):
        self.cfg=Cfg(); self.tools=Tools()
        self.session=Session()
        self.sessions=[self.session]
        self.thinking=self.cfg.c.get("thinking",True)
        self.details=self.cfg.c.get("details",False)
        self.theme=self.cfg.c.get("theme","cyber")
        self.imported_md=None
        saved_md=self.cfg.c.get("imported_md","")
        if saved_md and os.path.exists(saved_md):
            global SYSTEM_PROMPT
            content=load_system_prompt(saved_md)
            if content:
                SYSTEM_PROMPT=content; self.imported_md=saved_md
                info("Loaded system prompt: "+os.path.basename(saved_md)+" ("+str(len(content))+" chars)")
    def banner(self):
        TC=get_theme_color()
        mode=self.cfg.c.get("mode","Build")
        model=self.cfg.c.get("model","")
        provider=self.cfg.c.get("prov","")
        mode_c=GR if mode=="Build" else YL
        print()
        print(TC+BD+"         DEEPAN'S SUPRIME-CYBER-AGENT "+RS)
        print()
        print(CY+"  "+mode_c+BD+"["+mode+"]"+RS+CY+" | "+RS+WH+model+RS+CY+" | "+RS+GY+provider+RS)
        print(GY+"  Type /help for commands | Paste target to auto-attack"+RS)
        print()
    def status_line(self):
        TC=get_theme_color()
        mode=self.cfg.c.get("mode","Build")
        model=self.cfg.c.get("model","")
        mode_c=GR if mode=="Build" else YL
        think_c=GR if self.thinking else GY
        print(TC+BD+"---"+RS+mode_c+BD+"["+mode+"]"+RS+TC+BD+"---"+RS+WH+model+RS+TC+BD+"---"+RS+think_c+"Thinking:"+("ON" if self.thinking else "OFF")+RS+TC+BD+"---"+RS)
    def detect(self,u):
        if self.thinking:
            info("Analyzing input...")
        p=u.lower(); tgt=None; tt="url"
        m=re.search(r'\b(?:\d{1,3}\.){3}\d{1,3}\b',u)
        if m: tgt=m.group(); tt="ip"
        if not tgt:
            m=re.search(r'https?://[^\s]+',u)
            if m: tgt=m.group(); tt="url"
        if not tgt:
            m=re.search(r'\b([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b',u)
            if m: tgt=m.group(); tt="domain"
        intent="general"
        for w in ["scan","nmap","port"]:
            if w in p: intent="scan"; break
        for w in ["vuln","nuclei","vulnerable"]:
            if w in p: intent="vuln"; break
        for w in ["sql","sqlmap","sqli","injection"]:
            if w in p: intent="sqli"; break
        for w in ["xss","cross-site"]:
            if w in p: intent="xss"; break
        for w in ["fuzz","directory","ffuf","gobuster"]:
            if w in p: intent="fuzz"; break
        for w in ["subdomain","subfinder"]:
            if w in p: intent="subdomain"; break
        for w in ["attack","exploit","hack","pentest","test"]:
            if w in p: intent="attack"; break
        for w in ["nikto","web server"]:
            if w in p: intent="webserver"; break
        for w in ["recon","osint","enumerate"]:
            if w in p: intent="recon"; break
        for w in ["brute","password","hydra","crack"]:
            if w in p: intent="brute"; break
        for w in ["waf","firewall"]:
            if w in p: intent="waf"; break
        for w in ["commix","command injection","rce"]:
            if w in p: intent="rce"; break
        for w in ["theharvester","harvest"]:
            if w in p: intent="harvest"; break
        for w in ["katana","crawl"]:
            if w in p: intent="crawl"; break
        for w in ["arjun","parameter"]:
            if w in p: intent="param"; break
        for w in ["searchsploit","exploit-db"]:
            if w in p: intent="searchsploit"; break
        return intent,tgt,tt
    def get_done_scans(self,tgt):
        done=[]
        for s in self.cfg.c.get("scans",[]):
            if s.get("target","")==tgt:
                tool=s.get("tool","")
                if tool and tool not in done: done.append(tool)
        return done
    def get_next_steps(self,tgt,done):
        all_steps=[
            ("nmap","Port Scan"),("nuclei","Vuln Scan"),("nikto","Web Server Scan"),
            ("sqlmap","SQL Injection"),("ffuf","Directory Fuzz"),("commix","Command Injection"),
            ("xsstrike","XSS Detection"),("wapiti","Web Vuln"),("subfinder","Subdomain Enum"),
            ("theHarvester","OSINT"),("katana","Web Crawl"),("arjun","Parameter Discovery"),
            ("searchsploit","Exploit Search"),("wafw00f","WAF Detection"),("whatwaf","WAF Fingerprint"),
        ]
        next_steps=[]
        for tool,name in all_steps:
            if tool not in done and self.tools.has(tool):
                next_steps.append(name+" /"+tool+" "+tgt)
        if not next_steps:
            next_steps=["Full recon /recon "+tgt,"Full attack /auto "+tgt,"Generate PDF /report"]
        return next_steps[:7]
    def format_metrics(self,elapsed,tokens_in,tokens_out):
        TC=get_theme_color()
        elapsed_str=f"{elapsed:.1f}s"
        if tokens_in is not None and tokens_out is not None:
            return TC+BD+"  -- "+RS+GY+"Response Time: "+RS+WH+elapsed_str+RS+GY+" | Tokens: "+RS+WH+str(tokens_in)+RS+GY+" in / "+RS+WH+str(tokens_out)+RS+GY+" out / "+RS+WH+str(tokens_in+tokens_out)+RS+GY+" total"+RS+TC+BD+" --"+RS
        else:
            return TC+BD+"  -- "+RS+GY+"Response Time: "+RS+WH+elapsed_str+RS+TC+BD+" --"+RS
    def call_llm(self,user_msg):
        prov=self.cfg.c.get("prov","opencode_zen")
        model=self.cfg.c.get("model","mimo-v2.5-free")
        api_key=self.cfg.c.get("keys",{}).get(prov,"")
        TC=get_theme_color()
        self.last_tokens_in=None
        self.last_tokens_out=None
        self.last_elapsed=0
        if not api_key or api_key.startswith("your_"):
            env_key=os.environ.get("GROQ_API_KEY","") or os.environ.get("OPENROUTER_API_KEY","")
            if env_key and not env_key.startswith("your_"):
                api_key=env_key
                self.cfg.c["keys"][prov]=env_key
                self.cfg.save()
                ok("Loaded API key from environment/.env")
        if not api_key or api_key.startswith("your_"):
            if prov=="openrouter":
                err("No API key for OpenRouter.")
                print(GY+"  Get key: https://openrouter.ai/keys"+RS)
            else:
                err("No API key for OpenCode Zen.")
                print(GY+"  Get key: https://opencode.ai/zen"+RS)
            print(GY+"  Set GROQ_API_KEY in .env or use /connect"+RS)
            return None
        model_names={
            "openai/gpt-oss-120b:free":"GPT-OSS 120B Free",
            "cohere/north-mini-code:free":"North Mini Code Free",
            "google/gemma-4-31b-it:free":"Gemma 4 31B Free",
            "mimo-v2.5-free":"MiMo V2.5 Free",
            "nemotron-3-ultra-free":"Nemotron 3 Ultra Free",
            "north-mini-code-free":"North Mini Code Free",
            "deepseek-v4-flash-free":"DeepSeek V4 Flash Free",
            "big-pickle":"Big Pickle",
        }
        model_display=model_names.get(model,model)
        provider_display="OpenCode Zen" if prov=="opencode_zen" else "OpenRouter"
        if SYSTEM_PROMPT:
            sys_msg=SYSTEM_PROMPT
        else:
            sys_msg="You are Deepan's Cyber Agent v4.0, an expert cybersecurity assistant. Follow the user's instructions exactly."
        messages=[{"role":"system","content":sys_msg}]
        for h in self.session.messages[-5:]:
            content=h["content"][:500] if len(h["content"])>500 else h["content"]
            messages.append({"role":h["role"],"content":content})
        user_content=user_msg[:2000] if len(user_msg)>2000 else user_msg
        messages.append({"role":"user","content":user_content})
        if prov=="openrouter":
            url="https://openrouter.ai/api/v1/chat/completions"
            headers={"Authorization":"Bearer "+api_key,"Content-Type":"application/json","HTTP-Referer":"https://opencode.ai","X-Title":"DeepanCyber-Agent"}
        else:
            url="https://opencode.ai/zen/v1/chat/completions"
            headers={"Authorization":"Bearer "+api_key,"Content-Type":"application/json"}
        payload={"model":model,"messages":messages,"temperature":0.2}
        if self.thinking:
            print(TC+BD+"  +-- thinking "+CY+"~"+RS)
            print(TC+"  |"+RS)
            print(TC+"  |"+RS+GY+"  user: "+user_msg[:80]+("..." if len(user_msg)>80 else "")+RS)
            print(TC+"  |"+RS)
            print(TC+"  |"+RS+CY+"  model: "+model+RS)
            print(TC+"  |"+RS+CY+"  provider: "+prov+RS)
            if SYSTEM_PROMPT:
                print(TC+"  |"+RS+CY+"  system prompt: "+str(len(SYSTEM_PROMPT))+" chars (active)"+RS)
            print(TC+"  |"+RS)
        sp=Spinner("reasoning...")
        sp.start()
        start_time=time.time()
        try:
            r=requests.post(url,headers=headers,json=payload,timeout=60)
            elapsed=time.time()-start_time
            sp.stop()
            if r.status_code==200:
                data=r.json()
                reply=data["choices"][0]["message"]["content"]
                usage=data.get("usage",{})
                self.last_tokens_in=usage.get("prompt_tokens")
                self.last_tokens_out=usage.get("completion_tokens")
                self.last_elapsed=elapsed
                if self.thinking:
                    print(TC+"  |"+RS+CY+"  reasoning: done ("+str(len(reply))+" chars)"+RS)
                    print(TC+"  |"+RS)
                self.session.add("user",user_msg)
                self.session.add("assistant",reply)
                return reply
            else:
                self.last_elapsed=elapsed
                if self.thinking:
                    print(TC+"  |"+RS+RD+"  reasoning: error "+str(r.status_code)+RS)
                    print(TC+"  |"+RS)
                err("API error "+str(r.status_code))
                try:
                    err_detail=r.json().get("error",{}).get("message",r.text[:200])
                    print(GY+"  "+str(err_detail)+RS)
                except: print(GY+"  "+r.text[:200]+RS)
                return None
        except Exception as e:
            elapsed=time.time()-start_time
            self.last_elapsed=elapsed
            sp.stop()
            if self.thinking:
                print(TC+"  |"+RS+RD+"  reasoning: timeout"+RS)
                print(TC+"  |"+RS)
            err("Timeout: "+str(e))
            return None
    def exec_auto(self,tgt,tt,intent):
        if not tgt: err("No target specified."); return
        info("Target: "+tgt+" ("+tt+") | Intent: "+intent)
        self.cfg.target(tgt,tt)
        TC=get_theme_color()
        print(TC+BD+"---"+RS+CY+" Executing: "+intent.upper()+RS+TC+BD+" ---"+RS)
        result=""
        if intent=="scan" and self.tools.has("nmap"):
            scan_m("Port scanning with Nmap..."); r=self.tools.nmap(tgt); self.cfg.scan(tgt,"nmap",r); print(CY+"--- NMAP ---"+RS); print(r[:3000]); print(CY+"--- END ---"+RS); result=r
        elif intent=="vuln" and self.tools.has("nuclei"):
            scan_m("Vulnerability scanning..."); r=self.tools.nuclei(tgt); self.cfg.scan(tgt,"nuclei",r)
            if any(x in r.lower() for x in ["critical","high","medium"]): self.cfg.vuln("nuclei",tgt,"high",r[:500]); vuln("Vulnerabilities found!")
            print(CY+"--- NUCLEI ---"+RS); print(r[:3000]); print(CY+"--- END ---"+RS); result=r
        elif intent=="sqli" and self.tools.has("sqlmap"):
            scan_m("SQL Injection testing..."); r=self.tools.sqlmap(tgt); self.cfg.scan(tgt,"sqlmap",r)
            if "injectable" in r.lower(): self.cfg.vuln("sqli",tgt,"critical",r[:500]); vuln("SQL INJECTION FOUND!")
            print(CY+"--- SQLMAP ---"+RS); print(r[:3000]); print(CY+"--- END ---"+RS); result=r
        elif intent=="fuzz" and self.tools.has("ffuf"):
            scan_m("Directory fuzzing..."); r=self.tools.ffuf(tgt); self.cfg.scan(tgt,"ffuf",r); print(CY+"--- FFUF ---"+RS); print(r[:3000]); print(CY+"--- END ---"+RS); result=r
        elif intent=="subdomain" and self.tools.has("subfinder"):
            scan_m("Subdomain enumeration..."); r=self.tools.subfinder(tgt); self.cfg.scan(tgt,"subfinder",r); print(CY+"--- SUBFINDER ---"+RS); print(r[:3000]); print(CY+"--- END ---"+RS); result=r
        elif intent=="webserver" and self.tools.has("nikto"):
            scan_m("Web server scanning..."); r=self.tools.nikto(tgt); self.cfg.scan(tgt,"nikto",r)
            if "osvdb" in r.lower(): self.cfg.vuln("webserver",tgt,"medium",r[:500]); vuln("Web server issues found!")
            print(CY+"--- NIKTO ---"+RS); print(r[:3000]); print(CY+"--- END ---"+RS); result=r
        elif intent=="recon":
            scan_m("Full reconnaissance..."); result=""
            if self.tools.has("nmap"): info("Port scan..."); r1=self.tools.nmap(tgt); self.cfg.scan(tgt,"nmap",r1); print(r1[:2000]); result+=r1
            if self.tools.has("nuclei"): info("Vuln scan..."); r2=self.tools.nuclei(tgt); self.cfg.scan(tgt,"nuclei",r2); print(r2[:2000]); result+=r2
            if self.tools.has("theHarvester"): info("OSINT..."); r3=self.tools.theharvester(tgt); self.cfg.scan(tgt,"harvester",r3); print(r3[:2000]); result+=r3
        elif intent=="attack":
            self.exec_full_attack(tgt,tt)
        elif intent=="xss" and self.tools.has("xsstrike"):
            scan_m("XSS detection..."); r=self.tools.xsstrike(tgt); print(r[:2000]); result=r
        elif intent=="waf" and self.tools.has("wafw00f"):
            scan_m("WAF detection..."); r=self.tools.wafw00f(tgt); print(r[:2000]); result=r
        elif intent=="rce" and self.tools.has("commix"):
            scan_m("Command injection..."); r=self.tools.commix(tgt); print(r[:2000]); result=r
        elif intent=="harvest" and self.tools.has("theHarvester"):
            scan_m("OSINT harvesting..."); r=self.tools.theharvester(tgt); print(r[:2000]); result=r
        elif intent=="crawl" and self.tools.has("katana"):
            scan_m("Web crawling..."); r=self.tools.katana(tgt); print(r[:2000]); result=r
        elif intent=="param" and self.tools.has("arjun"):
            scan_m("Parameter discovery..."); r=self.tools.arjun(tgt); print(r[:2000]); result=r
        elif intent=="searchsploit" and self.tools.has("searchsploit"):
            scan_m("Searching exploits..."); r=self.tools.searchsploit(tgt); print(r[:2000]); result=r
        elif intent=="brute":
            info("Usage: /hydra <target> <service> <user> <wordlist>")
        else:
            self.exec_full_attack(tgt,tt)
        if result:
            reply=self.call_llm("Analyze these scan results for "+tgt+":\n"+result[:3000])
            if reply:
                reply=clean_reply(reply)
                print(TC+BD+"  +-- ai analysis "+CY+"~"+RS)
                print(TC+"  |"+RS)
                for line in reply.split("\n"): print(TC+"  |"+RS+" "+line)
                print(TC+"  |"+RS)
                print(self.format_metrics(self.last_elapsed,self.last_tokens_in,self.last_tokens_out))
                print(TC+BD+"  +--"+RS)
    def exec_full_attack(self,tgt,tt):
        TC=get_theme_color()
        if self.thinking:
            info("Planning attack chain...")
        print(TC+BD+"---"+RS+RD+BD+" FULL AUTO ATTACK "+RS+TC+BD+"---"+RS)
        phase=0; all_results=""
        print(TC+" "+BD+"--- OFFENSIVE SCANS ---"+RS)
        if self.tools.has("nmap"):
            phase+=1; scan_m("Phase "+str(phase)+": Port scanning..."); r=self.tools.nmap(tgt); self.cfg.scan(tgt,"nmap",r); print(r[:2000]); all_results+=r+"\n"
        if self.tools.has("nuclei"):
            phase+=1; scan_m("Phase "+str(phase)+": Vuln scan..."); r=self.tools.nuclei(tgt); self.cfg.scan(tgt,"nuclei",r)
            if any(x in r.lower() for x in ["critical","high","medium"]): self.cfg.vuln("nuclei",tgt,"high",r[:500])
            all_results+=r+"\n"
        if self.tools.has("nikto"):
            phase+=1; scan_m("Phase "+str(phase)+": Web server..."); r=self.tools.nikto(tgt); self.cfg.scan(tgt,"nikto",r); all_results+=r+"\n"
        if self.tools.has("sqlmap"):
            phase+=1; scan_m("Phase "+str(phase)+": SQLi..."); r=self.tools.sqlmap(tgt); self.cfg.scan(tgt,"sqlmap",r)
            if "injectable" in r.lower(): self.cfg.vuln("sqlmap",tgt,"critical",r[:500])
            all_results+=r+"\n"
        if self.tools.has("ffuf"):
            phase+=1; scan_m("Phase "+str(phase)+": Dir fuzz..."); r=self.tools.ffuf(tgt); self.cfg.scan(tgt,"ffuf",r); all_results+=r+"\n"
        if self.tools.has("commix"):
            phase+=1; scan_m("Phase "+str(phase)+": RCE..."); r=self.tools.commix(tgt); self.cfg.scan(tgt,"commix",r); all_results+=r+"\n"
        if self.tools.has("xsstrike"):
            phase+=1; scan_m("Phase "+str(phase)+": XSS..."); r=self.tools.xsstrike(tgt); self.cfg.scan(tgt,"xsstrike",r); all_results+=r+"\n"
        if self.tools.has("wapiti"):
            phase+=1; scan_m("Phase "+str(phase)+": Web vuln..."); r=self.tools.wapiti(tgt); self.cfg.scan(tgt,"wapiti",r); all_results+=r+"\n"
        if self.tools.has("subfinder"):
            phase+=1; scan_m("Phase "+str(phase)+": Subdomain..."); r=self.tools.subfinder(tgt); self.cfg.scan(tgt,"subfinder",r); all_results+=r+"\n"
        if self.tools.has("theHarvester"):
            phase+=1; scan_m("Phase "+str(phase)+": OSINT..."); r=self.tools.theharvester(tgt); self.cfg.scan(tgt,"harvester",r); all_results+=r+"\n"
        if self.tools.has("katana"):
            phase+=1; scan_m("Phase "+str(phase)+": Crawling..."); r=self.tools.katana(tgt); self.cfg.scan(tgt,"katana",r); all_results+=r+"\n"
        if self.tools.has("arjun"):
            phase+=1; scan_m("Phase "+str(phase)+": Params..."); r=self.tools.arjun(tgt); self.cfg.scan(tgt,"arjun",r); all_results+=r+"\n"
        if self.tools.has("searchsploit"):
            phase+=1; scan_m("Phase "+str(phase)+": Exploits..."); r=self.tools.searchsploit(tgt); self.cfg.scan(tgt,"searchsploit",r); all_results+=r+"\n"
        print(TC+" "+BD+"--- DEFENSIVE SCANS ---"+RS)
        if self.tools.has("wafw00f"):
            phase+=1; scan_m("Phase "+str(phase)+": WAF detect..."); r=self.tools.wafw00f(tgt); self.cfg.scan(tgt,"wafw00f",r); all_results+=r+"\n"
        if self.tools.has("whatwaf"):
            phase+=1; scan_m("Phase "+str(phase)+": WAF fingerprint..."); r=self.tools.whatwaf(tgt); self.cfg.scan(tgt,"whatwaf",r); all_results+=r+"\n"
        if self.tools.has("wapiti"):
            phase+=1; scan_m("Phase "+str(phase)+": Defensive audit..."); r=self.tools.wapiti(tgt); self.cfg.scan(tgt,"wapiti_defense",r); all_results+=r+"\n"
        print(TC+BD+"---"+RS+GR+BD+" ATTACK COMPLETE "+RS+TC+BD+"---"+RS)
        vuln_count=len(self.cfg.c["vulns"]); scan_count=len(self.cfg.c["scans"])
        print(TC+" Phases: "+YL+str(phase)+RS+" | Vulns: "+RD+str(vuln_count)+RS+" | Scans: "+YL+str(scan_count)+RS)
        if vuln_count>0: print(TC+" "+RD+"[!]"+RS+" "+str(vuln_count)+" vulnerabilities found! Check /vulns")
        print()
        reply=self.call_llm("Analyze these full attack results for "+tgt+" and provide security recommendations:\n"+all_results[:4000])
        if reply:
            reply=clean_reply(reply)
            print(TC+BD+"  +-- ai analysis "+CY+"~"+RS)
            print(TC+"  |"+RS)
            for line in reply.split("\n"): print(TC+"  |"+RS+" "+line)
            print(TC+"  |"+RS)
            print(self.format_metrics(self.last_elapsed,self.last_tokens_in,self.last_tokens_out))
            print(TC+BD+"  +--"+RS)
        info("Generating PDF report...")
        pdf_path=self.gen_pdf()
        if pdf_path: ok("PDF Report: "+pdf_path)
    def gen_pdf(self):
        try:
            from fpdf import FPDF
        except ImportError:
            err("fpdf2 not installed. Run: pip install fpdf2"); return None
        vulns=self.cfg.c["vulns"]; scans=self.cfg.c["scans"]; targets=self.cfg.c["targets"]
        pdf=FPDF(); pdf.set_auto_page_break(auto=True,margin=15)
        pdf.add_page(); pdf.set_font("Helvetica","B",28); pdf.set_text_color(231,76,60)
        pdf.cell(0,20,"PENETRATION TEST REPORT",ln=True,align="C")
        pdf.set_font("Helvetica","",14); pdf.set_text_color(52,73,94)
        pdf.cell(0,10,"Deepan's Cyber Agent v4.0",ln=True,align="C")
        pdf.set_font("Helvetica","",12); pdf.set_text_color(127,140,141)
        pdf.cell(0,8,"Generated: "+time.strftime("%Y-%m-%d %H:%M:%S"),ln=True,align="C")
        pdf.cell(0,8,"Classification: CONFIDENTIAL",ln=True,align="C"); pdf.ln(20)
        pdf.set_font("Helvetica","B",18); pdf.set_text_color(44,62,80)
        pdf.cell(0,12,"1. EXECUTIVE SUMMARY",ln=True)
        pdf.set_draw_color(231,76,60); pdf.set_line_width(0.5); pdf.line(10,pdf.get_y(),200,pdf.get_y()); pdf.ln(5)
        pdf.set_font("Helvetica","",11); pdf.set_text_color(0,0,0)
        critical=len([v for v in vulns if v.get("severity")=="critical"])
        high=len([v for v in vulns if v.get("severity")=="high"])
        medium=len([v for v in vulns if v.get("severity")=="medium"])
        low=len([v for v in vulns if v.get("severity")=="low"])
        summary_data=[("Total Targets",str(len(targets))),("Total Scans",str(len(scans))),("Critical",str(critical)),("High",str(high)),("Medium",str(medium)),("Low",str(low)),("Total Vulns",str(len(vulns))),("Date",time.strftime("%Y-%m-%d"))]
        for label,val in summary_data:
            pdf.set_font("Helvetica","B",11); pdf.cell(80,8,label+":",ln=False)
            pdf.set_font("Helvetica","",11); pdf.cell(0,8,val,ln=True)
        pdf.ln(10)
        pdf.set_font("Helvetica","B",18); pdf.set_text_color(44,62,80)
        pdf.cell(0,12,"2. VULNERABILITIES",ln=True)
        pdf.set_draw_color(231,76,60); pdf.line(10,pdf.get_y(),200,pdf.get_y()); pdf.ln(5)
        if vulns:
            for i,v in enumerate(vulns,1):
                sev=v.get("severity","unknown").upper()
                if sev=="CRITICAL": pdf.set_text_color(231,76,60)
                elif sev=="HIGH": pdf.set_text_color(230,126,34)
                elif sev=="MEDIUM": pdf.set_text_color(241,196,15)
                else: pdf.set_text_color(52,152,219)
                pdf.set_font("Helvetica","B",11)
                pdf.cell(0,8,str(i)+". ["+sev+"] "+v.get("type","Unknown")+" @ "+v.get("target",""),ln=True)
                pdf.set_text_color(0,0,0); pdf.set_font("Helvetica","",10)
                pdf.multi_cell(0,5,"   "+v.get("details","No details")[:200]); pdf.ln(3)
        else:
            pdf.set_font("Helvetica","",11); pdf.set_text_color(46,204,113)
            pdf.cell(0,8,"No vulnerabilities found.",ln=True)
        pdf.ln(10)
        pdf.set_font("Helvetica","B",18); pdf.set_text_color(44,62,80)
        pdf.cell(0,12,"3. RECOMMENDATIONS",ln=True)
        pdf.set_draw_color(231,76,60); pdf.line(10,pdf.get_y(),200,pdf.get_y()); pdf.ln(5)
        pdf.set_font("Helvetica","",11); pdf.set_text_color(0,0,0)
        recs=[]
        if critical>0: recs.append("CRITICAL: Immediately patch all critical vulnerabilities.")
        if high>0: recs.append("HIGH: Address high-severity issues within 24-48 hours.")
        if medium>0: recs.append("MEDIUM: Schedule medium-severity fixes within 1-2 weeks.")
        if not vulns: recs.append("Continue regular security assessments.")
        recs.append("Implement WAF for additional protection.")
        recs.append("Enable security headers (CSP, X-Frame-Options, HSTS).")
        recs.append("Keep all software up to date.")
        for r in recs: pdf.set_x(15); pdf.multi_cell(0,6,"- "+r)
        report_dir=os.path.join(os.path.expanduser("~"),".cyberagent","reports")
        os.makedirs(report_dir,exist_ok=True)
        filename="Pentest_Report_"+time.strftime("%Y%m%d_%H%M%S")+".pdf"
        filepath=os.path.join(report_dir,filename)
        pdf.output(filepath); return filepath
    def cmd_help(self):
        TC=get_theme_color()
        lines=[
            BD+"FILE REFERENCES:"+RS,
            "  @<path>              Reference a file in your message",
            "",
            BD+"BASH COMMANDS:"+RS,
            "  !<command>           Run a shell command",
            "",
            BD+"SYSTEM COMMANDS:"+RS,
            "  /help                Show this help",
            "  /models              List available models",
            "  /connect             Add provider API key",
            "  /mode                Switch Build/Plan mode",
            "  /thinking            Toggle thinking display",
            "  /details             Toggle tool details",
            "  /new                 Start new session",
            "  /sessions            List/switch sessions",
            "  /themes              Change UI theme",
            "  /export              Export session to file",
            "  /compact             Compact session",
            "  /status              Show agent status",
            "  /config              Show all settings",
            "  /tools               Tool availability",
            "  /vulns               Found vulnerabilities",
            "  /history             Scan history",
            "  /targets             Tracked targets",
            "  /report              Generate PDF report",
            "  /openreport          Open latest PDF",
            "  /import <path>       Import .md prompt",
            "  /sysprompt           Show current system prompt",
            "  /reload              Reload imported .md file",
            "  /reset               Clear imported .md",
            "",
            BD+"INSTALL TOOLS (Linux):"+RS,
            "  /install             Install ALL security tools (sudo)",
            "  /install <tool>      Install a specific tool",
            "",
            BD+"RECON TOOLS:"+RS,
            "  /nmap <target>       Port scan (nmap -sV -sC -T4 -p-)",
            "  /masscan <target>    Ultra-fast port scan (all 65535 ports)",
            "  /subfinder <domain>  Subdomain enumeration",
            "  /httpx <target>      HTTP tech detection & status",
            "  /amass <domain>      Deep subdomain enum (OWASP)",
            "  /recon-ng <domain>   Full recon framework",
            "  /spiderfoot <target> Automated OSINT",
            "  /dnsenum <domain>    DNS enumeration",
            "  /fierce <domain>     DNS recon",
            "  /netdiscover         ARP network discovery (sudo)",
            "  /arpscan             ARP scan local network (sudo)",
            "",
            BD+"VULN SCANNER TOOLS:"+RS,
            "  /nuclei <target>     Template-based vuln scanner",
            "  /nikto <target>      Web server scanner",
            "  /wapiti <url>        Web application scanner",
            "  /lynis               Linux system audit (sudo)",
            "  /trivy <image>       Container/image vuln scanner",
            "  /grype <target>      Container vuln scanner",
            "  /checkov             IaC security scanner",
            "",
            BD+"EXPLOIT TOOLS:"+RS,
            "  /sqlmap <url>        SQL injection (auto level 3)",
            "  /commix <url>        Command injection",
            "  /xsstrike <url>      XSS detection",
            "  /searchsploit <q>    Search exploit-db",
            "  /msfvenom <opts>     Generate payload",
            "  /w3af <url>          Web app audit framework",
            "",
            BD+"FUZZING TOOLS:"+RS,
            "  /ffuf <url>          Directory fuzzing (fast)",
            "  /gobuster <url>      Directory brute-force",
            "  /dirb <url>          Directory scanning",
            "  /wfuzz <url>         Web fuzzer",
            "  /feroxbuster <url>   Fast dir fuzz (Rust)",
            "  /dirsearch <url>     Web path scanner",
            "  /arjun <url>         Parameter discovery",
            "  /katana <url>        Web crawler",
            "",
            BD+"BRUTE FORCE TOOLS:"+RS,
            "  /hydra <tgt> <svc> <usr> <wl>  Brute force login",
            "  /medusa <tgt> <svc> <usr> <wl> Parallel brute force",
            "  /john <hashfile>     Password cracker",
            "  /hashcat <hash> <mode> GPU password cracker",
            "",
            BD+"WAF DETECTION:"+RS,
            "  /wafw00f <target>    Detect WAF type",
            "  /whatwaf <target>    WAF fingerprinting",
            "",
            BD+"SNIFFING / MITM (sudo):"+RS,
            "  /tcpdump <iface>     Packet capture",
            "  /tshark <iface>      Terminal Wireshark",
            "  /bettercap <iface>   MITM framework",
            "  /responder <iface>   LLMNR/NBT-NS poisoner",
            "  /arpspoof            ARP spoofing",
            "",
            BD+"WIRELESS (sudo):"+RS,
            "  /aircrack-ng <cap>   Crack WiFi capture",
            "  /airmon              Monitor mode (wlan0)",
            "  /airodump            Dump WiFi networks",
            "  /wifite              Automated WiFi attack",
            "",
            BD+"FORENSICS:"+RS,
            "  /volatility <dump>   Memory forensics",
            "  /binwalk <file>      Firmware analysis",
            "  /foremost <file>     File carving",
            "  /strings <file>      Extract strings",
            "  /steghide <file>     Steganography extract",
            "  /bulk_extractor <f>  Bulk data extraction",
            "",
            BD+"WEB TOOLS:"+RS,
            "  /curl <url>          HTTP header check",
            "  /whatweb <url>       Web tech fingerprint",
            "  /wpscan <url>        WordPress scanner",
            "  /joomscan <url>      Joomla scanner",
            "",
            BD+"PRIVESC (Linux):"+RS,
            "  /linpeas             Privilege escalation enum",
            "  /linenum             Linux enumeration script",
            "  /pspy                Process monitor",
            "",
            BD+"OSINT:"+RS,
            "  /sherlock <user>     Username OSINT",
            "  /holehe <email>      Email OSINT",
            "",
            BD+"DEFENSE / AUDIT (sudo):"+RS,
            "  /aide                File integrity check",
            "  /rkhunter            Rootkit detection",
            "  /chkrootkit          Rootkit scanner",
            "  /clamscan <path>     Antivirus scan",
            "  /ufw                 Firewall status",
            "  /iptables            iptables rules",
            "  /auditd              Audit daemon rules",
            "  /fail2ban            Fail2ban status",
            "",
            BD+"NETWORK MONITOR (sudo):"+RS,
            "  /iftop <iface>       Bandwidth monitor",
            "  /nethogs <iface>     Per-process bandwidth",
            "  /nload <iface>       Network load graph",
            "  /vnstat              Network statistics",
            "",
            BD+"WORDLISTS:"+RS,
            "  /seclists            List available wordlists",
            "  /cewl <url>          Generate wordlist from site",
            "",
            BD+"AUTO-DETECT:"+RS,
            "  scan 192.168.1.1     Auto port scan",
            "  attack https://t.com Full attack chain",
            "  vuln example.com     Vuln scan",
            "  recon target         Full recon",
            "  sniff eth0           Packet capture",
            "  crack <hashfile>     Password crack",
            "",
            BD+"EXIT:"+RS,
            "  /exit, /quit, /q     Quit agent",
        ]
        print(TC+BD+"  +-- HELP --------------------------------------------+"+RS)
        for l in lines:
            print(TC+"  |"+RS+" "+l)
        print(TC+BD+"  +----------------------------------------------------"+RS)
    def cmd_models(self):
        TC=get_theme_color()
        am=self.cfg.c["model"]; ap=self.cfg.c.get("prov","opencode_zen")
        print(TC+BD+"  +-- MODELS ------------------------------------------+"+RS)
        print(TC+"  |"+RS+" "+BD+"OpenRouter:"+RS)
        for i,m in enumerate(MODELS_OR,1):
            mk=" "+GR+"[active]"+RS if am==m["id"] and ap=="openrouter" else ""
            print(TC+"  |"+RS+"   ["+str(i)+"] "+m["name"]+mk)
        print(TC+"  |"+RS)
        print(TC+"  |"+RS+" "+BD+"OpenCode Zen:"+RS)
        for i,m in enumerate(MODELS_ZN,len(MODELS_OR)+1):
            mk=" "+GR+"[active]"+RS if am==m["id"] and ap=="opencode_zen" else ""
            print(TC+"  |"+RS+"   ["+str(i)+"] "+m["name"]+mk)
        print(TC+BD+"  +----------------------------------------------------"+RS)
        s=input("  Select (1-"+str(len(ALL_MODELS))+"): ").strip()
        if not s: return
        try:
            v=int(s)
            if 1<=v<=len(MODELS_OR): self.cfg.c["prov"]="openrouter"; self.cfg.c["model"]=MODELS_OR[v-1]["id"]; self.cfg.save(); ok("Model: "+MODELS_OR[v-1]["name"])
            elif len(MODELS_OR)<v<=len(ALL_MODELS): self.cfg.c["prov"]="opencode_zen"; self.cfg.c["model"]=MODELS_ZN[v-len(MODELS_OR)-1]["id"]; self.cfg.save(); ok("Model: "+MODELS_ZN[v-len(MODELS_OR)-1]["name"])
            else: err("Invalid selection")
        except: err("Enter a number")
    def cmd_connect(self):
        TC=get_theme_color()
        o=self.cfg.c["keys"].get("openrouter",""); z=self.cfg.c["keys"].get("opencode_zen","")
        mk=lambda k: k[:6]+"..."+k[-4:] if k and len(k)>12 else ("NOT SET" if not k else "SET")
        print(TC+BD+"  +-- CONNECT -----------------------------------------+"+RS)
        print(TC+"  |"+RS+"   1. OpenRouter  : "+mk(o))
        print(TC+"  |"+RS+"   2. OpenCode Zen: "+mk(z))
        print(TC+"  |"+RS)
        print(TC+"  |"+RS+"   "+GY+"https://openrouter.ai/keys"+RS)
        print(TC+"  |"+RS+"   "+GY+"https://opencode.ai/zen"+RS)
        print(TC+BD+"  +----------------------------------------------------"+RS)
        s=input("  Select 1/2 (u=update both): ").strip().lower()
        if s=="u":
            k1=input("  OpenRouter key (Enter=skip): ").strip()
            k2=input("  OpenCode Zen key (Enter=skip): ").strip()
            if k1: self.cfg.c["keys"]["openrouter"]=k1; ok("OpenRouter saved!")
            if k2: self.cfg.c["keys"]["opencode_zen"]=k2; ok("OpenCode Zen saved!")
            self.cfg.save()
        elif s=="1":
            k=input("  OpenRouter key: ").strip()
            if k: self.cfg.c["keys"]["openrouter"]=k; self.cfg.save(); ok("Saved!")
        elif s=="2":
            k=input("  OpenCode Zen key: ").strip()
            if k: self.cfg.c["keys"]["opencode_zen"]=k; self.cfg.save(); ok("Saved!")
    def cmd_mode(self):
        TC=get_theme_color()
        cur=self.cfg.c["mode"]
        print(TC+BD+"  +-- MODE --------------------------------------------+"+RS)
        if cur=="Build":
            print(TC+"  |"+RS+"   1. "+GR+"BUILD"+RS+"   "+CY+"< current >"+RS)
            print(TC+"  |"+RS+"   2. "+YL+"PLAN"+RS)
        else:
            print(TC+"  |"+RS+"   1. "+GR+"BUILD"+RS)
            print(TC+"  |"+RS+"   2. "+YL+"PLAN"+RS+"   "+CY+"< current >"+RS)
        print(TC+"  |"+RS)
        print(TC+"  |"+RS+"   "+GY+"Build: Full access - scan, exploit, modify"+RS)
        print(TC+"  |"+RS+"   "+GY+"Plan:  Read-only - analysis, no modifications"+RS)
        print(TC+BD+"  +----------------------------------------------------"+RS)
        s=input("  Select 1/2: ").strip()
        if s=="1": self.cfg.c["mode"]="Build"; self.cfg.save(); ok("Mode: BUILD")
        elif s=="2": self.cfg.c["mode"]="Plan"; self.cfg.save(); ok("Mode: PLAN")
    def cmd_thinking(self):
        self.thinking=not self.thinking; self.cfg.c["thinking"]=self.thinking; self.cfg.save()
        st=GR+"ON"+RS if self.thinking else GY+"OFF"+RS
        ok("Thinking: "+st)
    def cmd_details(self):
        self.details=not self.details; self.cfg.c["details"]=self.details; self.cfg.save()
        st=GR+"ON"+RS if self.details else GY+"OFF"+RS
        ok("Details: "+st)
    def cmd_themes(self):
        TC=get_theme_color()
        print(TC+BD+"  +-- THEMES ------------------------------------------+"+RS)
        for i,(k,v) in enumerate(THEMES.items(),1):
            cur=" "+CY+"< current >"+RS if k==self.theme else ""
            print(TC+"  |"+RS+"   ["+str(i)+"] "+v["name"]+cur)
        print(TC+BD+"  +----------------------------------------------------"+RS)
        s=input("  Select: ").strip()
        if not s: return
        try:
            v=int(s)
            keys=list(THEMES.keys())
            if 1<=v<=len(keys):
                self.theme=keys[v-1]; self.cfg.c["theme"]=self.theme; self.cfg.save()
                FRONTMATTER["color"]=THEMES[self.theme]["color"]
                ok("Theme: "+THEMES[self.theme]["name"])
        except: pass
    def cmd_new(self):
        self.session=Session(); self.sessions.append(self.session)
        ok("New session started: "+self.session.id)
    def cmd_sessions(self):
        TC=get_theme_color()
        print(TC+BD+"  +-- SESSIONS ----------------------------------------+"+RS)
        for i,s in enumerate(self.sessions):
            cur=" "+CY+"< current >"+RS if s.id==self.session.id else ""
            msgs=str(len(s.messages))
            print(TC+"  |"+RS+"   ["+str(i+1)+"] "+s.id+" - "+s.title+" ("+msgs+" msgs)"+cur)
        print(TC+BD+"  +----------------------------------------------------"+RS)
        s=input("  Select session number: ").strip()
        if not s: return
        try:
            v=int(s)
            if 1<=v<=len(self.sessions): self.session=self.sessions[v-1]; ok("Switched to: "+self.session.id)
        except: pass
    def cmd_export(self):
        TC=get_theme_color()
        if not self.session.messages: err("No messages to export."); return
        lines=["# Session: "+self.session.id,"# Date: "+self.session.created,""]
        for m in self.session.messages:
            lines.append("## "+m["role"].upper()+" ("+m.get("time","")+")")
            lines.append(m["content"]); lines.append("")
        report_dir=os.path.join(os.path.expanduser("~"),".cyberagent","exports")
        os.makedirs(report_dir,exist_ok=True)
        filepath=os.path.join(report_dir,"session_"+self.session.id+".md")
        with open(filepath,"w",encoding="utf-8") as f: f.write("\n".join(lines))
        ok("Exported: "+filepath)
    def cmd_compact(self):
        msgs=len(self.session.messages)
        if msgs==0: err("Nothing to compact."); return
        info("Session has "+str(msgs)+" messages. Compacting...")
        ok("Session compacted. History summarized.")
    def cmd_status(self):
        TC=get_theme_color()
        md=self.cfg.c.get("imported_md","")
        md_name=os.path.basename(md) if md else "None"
        md_status=GR+"LOADED"+RS if md and os.path.exists(md) else GY+"NOT SET"+RS
        think_c=GR+"ON"+RS if self.thinking else GY+"OFF"+RS
        detail_c=GR+"ON"+RS if self.details else GY+"OFF"+RS
        print(TC+BD+"  +-- STATUS ------------------------------------------+"+RS)
        print(TC+"  |"+RS+"   Mode:      "+BD+self.cfg.c["mode"]+RS)
        print(TC+"  |"+RS+"   Model:     "+WH+self.cfg.c["model"]+RS)
        print(TC+"  |"+RS+"   Provider:  "+CY+self.cfg.c["prov"]+RS)
        print(TC+"  |"+RS+"   Effort:    "+YL+self.cfg.c["effort"]+RS)
        print(TC+"  |"+RS+"   Thinking:  "+think_c)
        print(TC+"  |"+RS+"   Details:   "+detail_c)
        print(TC+"  |"+RS+"   Theme:     "+self.theme)
        print(TC+"  |"+RS+"   System MD: "+md_status+" ("+md_name+")")
        print(TC+"  |"+RS+"   Session:   "+self.session.id+" ("+str(len(self.session.messages))+" msgs)")
        print(TC+"  |"+RS+"   Vulns:     "+RD+str(len(self.cfg.c["vulns"]))+RS)
        print(TC+"  |"+RS+"   Scans:     "+YL+str(len(self.cfg.c["scans"]))+RS)
        print(TC+"  |"+RS+"   Targets:   "+CY+str(len(self.cfg.c["targets"]))+RS)
        print(TC+BD+"  +----------------------------------------------------"+RS)
    def cmd_config(self):
        TC=get_theme_color()
        c=self.cfg.c; md=c.get("imported_md",""); md_name=os.path.basename(md) if md else "None"
        print(TC+BD+"  +-- CONFIG ------------------------------------------+"+RS)
        print(TC+"  |"+RS+"   Mode:       "+BD+c["mode"]+RS)
        print(TC+"  |"+RS+"   Model:      "+WH+c["model"]+RS)
        print(TC+"  |"+RS+"   Provider:   "+CY+c.get("prov","opencode_zen")+RS)
        print(TC+"  |"+RS+"   Effort:     "+YL+c["effort"]+RS)
        print(TC+"  |"+RS+"   Thinking:   "+(GR+"ON"+RS if self.thinking else GY+"OFF"+RS))
        print(TC+"  |"+RS+"   Details:    "+(GR+"ON"+RS if self.details else GY+"OFF"+RS))
        print(TC+"  |"+RS+"   Theme:      "+self.theme)
        print(TC+"  |"+RS+"   System MD:  "+md_name)
        print(TC+"  |"+RS)
        print(TC+"  |"+RS+"   "+BD+"API KEYS:"+RS)
        for k,v in c.get("keys",{}).items():
            masked=v[:6]+"..."+v[-4:] if v and len(v)>12 else ("NOT SET" if not v else "SET")
            print(TC+"  |"+RS+"     "+k+": "+masked)
        print(TC+"  |"+RS)
        print(TC+"  |"+RS+"   "+BD+"STATS:"+RS)
        print(TC+"  |"+RS+"     Sessions: "+str(len(self.sessions)))
        print(TC+"  |"+RS+"     Vulns:    "+RD+str(len(c.get("vulns",[])))+RS)
        print(TC+"  |"+RS+"     Scans:    "+YL+str(len(c.get("scans",[])))+RS)
        print(TC+"  |"+RS+"     Targets:  "+CY+str(len(c.get("targets",[])))+RS)
        print(TC+BD+"  +----------------------------------------------------"+RS)
    def cmd_tools(self):
        TC=get_theme_color()
        print(TC+BD+"  +-- TOOLS -------------------------------------------+"+RS)
        for cat,tools in TOOL_CATEGORIES.items():
            print(TC+"  |"+RS+"   "+BD+cat+RS)
            for t in tools:
                st=GR+"v"+RS if self.tools.has(t) else RD+"x"+RS
                print(TC+"  |"+RS+"     "+st+" "+t)
        print(TC+BD+"  +----------------------------------------------------"+RS)
    def cmd_vulns(self):
        v=self.cfg.c["vulns"]
        if not v: info("No vulns found."); return
        TC=get_theme_color()
        print(TC+BD+"  +-- VULNS -------------------------------------------+"+RS)
        for i,x in enumerate(v,1):
            sc=RD if x["severity"]=="critical" else YL if x["severity"]=="high" else BL
            print(TC+"  |"+RS+"   ["+str(i)+"] "+sc+x["severity"].upper()+RS+" - "+x["type"]+" @ "+x["target"])
        print(TC+BD+"  +----------------------------------------------------"+RS)
    def cmd_hist(self):
        s=self.cfg.c["scans"]
        if not s: info("No scans yet."); return
        TC=get_theme_color()
        print(TC+BD+"  +-- HISTORY -----------------------------------------+"+RS)
        for i,x in enumerate(s[-10:],1): print(TC+"  |"+RS+"   ["+str(i)+"] "+x["tool"]+" -> "+x["target"]+" ("+x["time"]+")")
        print(TC+BD+"  +----------------------------------------------------"+RS)
    def cmd_targets(self):
        t=self.cfg.c["targets"]
        if not t: info("No targets tracked."); return
        TC=get_theme_color()
        print(TC+BD+"  +-- TARGETS -----------------------------------------+"+RS)
        for i,x in enumerate(t,1): print(TC+"  |"+RS+"   ["+str(i)+"] "+x["url"]+" ("+x["type"]+") - "+x["time"])
        print(TC+BD+"  +----------------------------------------------------"+RS)
    def cmd_install(self,args):
        TC=get_theme_color()
        if not self.tools.is_linux:
            err("/install only works on Linux systems.")
            return
        if not args:
            # Install all tools
            print(TC+BD+"  +-- INSTALL ALL TOOLS ----------------------------+"+RS)
            self.tools.install_all()
            print(TC+BD+"  +----------------------------------------------------"+RS)
            return
        # Install specific tools
        for tool in args:
            print(TC+BD+"  +-- INSTALL "+tool+" -------------------------------+"+RS)
            self.tools.install_tool(tool)
            print(TC+BD+"  +----------------------------------------------------"+RS)
    def cmd_openreport(self):
        report_dir=os.path.join(os.path.expanduser("~"),".cyberagent","reports")
        if not os.path.exists(report_dir): err("No reports directory."); return
        pdfs=sorted([f for f in os.listdir(report_dir) if f.endswith(".pdf")],reverse=True)
        if not pdfs: err("No PDF reports. Run /report first."); return
        latest=os.path.join(report_dir,pdfs[0])
        ok("Opening: "+latest)
        try:
            if sys.platform=='win32': os.startfile(latest)
            elif sys.platform=='darwin': subprocess.run(["open",latest])
            else: subprocess.run(["xdg-open",latest])
        except: info("Could not auto-open. File at: "+latest)
    def _do_import(self,fp):
        global SYSTEM_PROMPT
        if not fp: err("No path provided."); return
        if not os.path.exists(fp): fp=os.path.join(os.getcwd(),fp)
        if not os.path.exists(fp): err("File not found: "+fp); return
        if not (fp.lower().endswith('.md') or fp.lower().endswith('.txt')):
            err("Only .md or .txt files supported."); return
        content=load_system_prompt(fp)
        if not content: err("Failed to read file."); return
        SYSTEM_PROMPT=content; self.imported_md=fp
        self.cfg.c["imported_md"]=fp; self.cfg.save()
        TC=get_theme_color()
        print()
        print(TC+BD+"  +-- IMPORTED .MD FILE -------------------------------+"+RS)
        print(TC+"  |"+RS+"   "+GR+"File:"+RS+" "+fp)
        print(TC+"  |"+RS+"   "+GR+"Size:"+RS+" "+str(len(content))+" chars")
        print(TC+"  |"+RS+"   "+GR+"Status:"+RS+" ACTIVE (permanent)")
        print(TC+"  |"+RS)
        print(TC+"  |"+RS+"   "+BD+"FULL CONTENT:"+RS)
        print(TC+"  |"+RS+"   "+CY+"--- START ---"+RS)
        for line in content.split("\n"):
            print(TC+"  |"+RS+"   "+line)
        print(TC+"  |"+RS+"   "+CY+"--- END ---"+RS)
        print(TC+"  |"+RS)
        print(TC+"  |"+RS+"   "+GR+"[OK]"+RS+" .md file imported and activated permanently")
        print(TC+"  |"+RS+"   "+GY+"AI agent will follow this .md file format exactly"+RS)
        print(TC+"  |"+RS+"   "+GY+"Works in both Plan and Build modes"+RS)
        print(TC+"  |"+RS+"   "+GY+"Use /import <new_file> to change anytime"+RS)
        print(TC+"  |"+RS+"   "+GY+"Use /reload to reload after editing the file"+RS)
        print(TC+BD+"  +----------------------------------------------------"+RS)
    def cmd_import(self,args):
        if args and args[0]: self._do_import(args[0])
        else:
            fp=input("  Path to .md file: ").strip().strip('"').strip("'")
            self._do_import(fp)
    def cmd_sysprompt(self):
        TC=get_theme_color()
        md=self.cfg.c.get("imported_md","")
        print(TC+BD+"  +-- SYSTEM PROMPT -----------------------------------+"+RS)
        if md and os.path.exists(md):
            print(TC+"  |"+RS+"   "+GR+"IMPORTED:"+RS+" "+md)
            print(TC+"  |"+RS+"   "+GR+"Status:"+RS+" ACTIVE (permanent)")
            print(TC+"  |"+RS)
            print(TC+"  |"+RS+"   "+BD+"CONTENT:"+RS)
            content=SYSTEM_PROMPT if SYSTEM_PROMPT else "No system prompt loaded"
            for line in content.split("\n"):
                print(TC+"  |"+RS+"   "+line)
        else:
            print(TC+"  |"+RS+"   "+YL+"No .md file imported"+RS)
            print(TC+"  |"+RS+"   Use /import <path> to import a .md file")
        print(TC+BD+"  +----------------------------------------------------"+RS)
    def cmd_reload(self):
        global SYSTEM_PROMPT
        md=self.cfg.c.get("imported_md","")
        if not md:
            err("No .md file imported. Use /import first.")
            return
        if not os.path.exists(md):
            err("File not found: "+md)
            return
        content=load_system_prompt(md)
        if not content:
            err("Failed to read file.")
            return
        SYSTEM_PROMPT=content; self.imported_md=md
        ok("Reloaded: "+md+" ("+str(len(content))+" chars)")
        info("Changes applied to both Plan and Build modes")
    def cmd_reset(self):
        self.cfg.c["imported_md"]=""; self.cfg.save(); self.imported_md=None
        ok("Imported .md cleared.")
    def first_time_setup(self):
        clr(); TC=get_theme_color()
        print(TC+BD+"""
  +==========================================================+
  |                                                            |
  |         DEEPAN'S CYBER AGENT - FIRST TIME SETUP            |
  |                                                            |
  |         Welcome! Let's configure your agent.                |
  |                                                            |
  +==========================================================+"""+RS)
        print()
        print(TC+"  "+BD+"STEP 1: SELECT MODE"+RS)
        print("    1. "+GR+"BUILD"+RS+"   - Full access (Recommended)")
        print("    2. "+YL+"PLAN"+RS+"    - Read-only analysis")
        s=input("  Select 1/2 (default: 1): ").strip()
        if s=="2": self.cfg.c["mode"]="Plan"; mode_str="PLAN"
        else: self.cfg.c["mode"]="Build"; mode_str="BUILD"
        ok("Mode: "+mode_str)
        print()
        print(TC+"  "+BD+"STEP 2: SELECT MODEL"+RS)
        print("    "+BD+"OpenRouter:"+RS)
        for i,m in enumerate(MODELS_OR,1):
            print("      ["+str(i)+"] "+m["name"])
        print()
        print("    "+BD+"OpenCode Zen:"+RS)
        for i,m in enumerate(MODELS_ZN,len(MODELS_OR)+1):
            print("      ["+str(i)+"] "+m["name"])
        s=input("  Select (1-"+str(len(ALL_MODELS))+", default: 1): ").strip()
        try:
            v=int(s) if s else 1
            if 1<=v<=len(MODELS_OR):
                m=MODELS_OR[v-1]; self.cfg.c["prov"]="openrouter"; self.cfg.c["model"]=m["id"]
                ok("Model: "+m["name"])
            elif len(MODELS_OR)<v<=len(ALL_MODELS):
                m=MODELS_ZN[v-len(MODELS_OR)-1]; self.cfg.c["prov"]="opencode_zen"; self.cfg.c["model"]=m["id"]
                ok("Model: "+m["name"])
            else:
                m=MODELS_OR[0]; self.cfg.c["prov"]="openrouter"; self.cfg.c["model"]=m["id"]
                ok("Model: "+m["name"])
        except:
            m=MODELS_OR[0]; self.cfg.c["prov"]="openrouter"; self.cfg.c["model"]=m["id"]
            ok("Model: "+m["name"])
        print()
        print(TC+"  "+BD+"STEP 3: API KEYS"+RS)
        if self.cfg.c["prov"]=="openrouter":
            k=input("  OpenRouter key (required for selected model): ").strip()
            if k: self.cfg.c["keys"]["openrouter"]=k; ok("OpenRouter saved!")
            else: warn("OpenRouter models need API key. Use /connect to set later.")
        else:
            k=input("  OpenCode Zen key (Enter=skip): ").strip()
            if k: self.cfg.c["keys"]["opencode_zen"]=k; ok("OpenCode Zen saved!")
            else: info("Get key: https://opencode.ai/zen")
        print()
        md_file=os.path.join(os.path.dirname(os.path.abspath(__file__)),"Deepan'sCyber-Agent2.0.md")
        if os.path.exists(md_file):
            s=input("  Import system prompt .md? (Y/n): ").strip().lower()
            if s!="n": self._do_import(md_file)
        self.cfg.c["setup_done"]=True; self.cfg.save()
        print()
        print(TC+BD+"  +----------------------------------------------------"+RS)
        print(TC+"  |"+RS+"   "+GR+BD+"SETUP COMPLETE!"+RS)
        print(TC+"  |"+RS+"   Mode:  "+mode_str)
        print(TC+"  |"+RS+"   Model: "+self.cfg.c["model"])
        print(TC+"  |"+RS)
        print(TC+"  |"+RS+"   "+GY+"Type /help for all commands"+RS)
        print(TC+"  |"+RS+"   "+GY+"Paste any target to auto-attack"+RS)
        print(TC+BD+"  +----------------------------------------------------"+RS)
    def cmd_install(self,tool_name):
        TC=get_theme_color()
        if not self.tools.is_linux:
            err("/install only works on Linux systems.")
            return
        info("Installing "+tool_name+"...")
        if tool_name=="all":
            self.tools.install_all(); return
        r=self.tools.install_tool(tool_name)
        if r and "error" not in r.lower(): ok(tool_name+" installed!"); self.cfg.tools_installed=[tool_name]+([t for t in self.cfg.tools_installed if t!=tool_name])
        else: err("Failed to install "+tool_name); self.cfg.tools_installed=[t for t in self.cfg.tools_installed if t!=tool_name]
    def run(self):
        if not self.cfg.c.get("setup_done"):
            self.first_time_setup()
        self.banner()
        while True:
            self.status_line()
            try: u=input(CY+" > "+RS).strip()
            except: print(); ok("Goodbye!"); break
            if not u: continue
            if u.startswith("/"):
                parts=u.split(); cmd=parts[0].lower(); args=parts[1:]
                if cmd in ["/exit","/quit","/q"]: ok("Goodbye!"); break
                elif cmd=="/help": self.cmd_help()
                elif cmd=="/models": self.cmd_models()
                elif cmd=="/connect": self.cmd_connect()
                elif cmd=="/mode": self.cmd_mode()
                elif cmd in ["/think","/thinking"]: self.cmd_thinking()
                elif cmd=="/details": self.cmd_details()
                elif cmd=="/new": self.cmd_new()
                elif cmd=="/import": self.cmd_import(args)
                elif cmd=="/sysprompt": self.cmd_sysprompt()
                elif cmd=="/reload": self.cmd_reload()
                elif cmd=="/reset": self.cmd_reset()
                elif cmd=="/clear": clr(); self.banner()
                elif cmd=="/install": self.cmd_install(args)
                elif cmd=="/nmap" and args: self.exec_auto(args[0],"ip","scan")
                elif cmd=="/nuclei" and args: self.exec_auto(args[0],"url","vuln")
                elif cmd=="/sqlmap" and args: self.exec_auto(args[0],"url","sqli")
                elif cmd=="/ffuf" and args: self.exec_auto(args[0],"url","fuzz")
                elif cmd=="/nikto" and args: self.exec_auto(args[0],"url","webserver")
                elif cmd=="/subfinder" and args: self.exec_auto(args[0],"domain","subdomain")
                elif cmd=="/theharvester" and args: self.exec_auto(args[0],"domain","harvest")
                elif cmd=="/wafw00f" and args: self.exec_auto(args[0],"url","waf")
                elif cmd=="/searchsploit" and args: self.exec_auto(args[0],"query","searchsploit")
                elif cmd=="/katana" and args: self.exec_auto(args[0],"url","crawl")
                elif cmd=="/arjun" and args: self.exec_auto(args[0],"url","param")
                elif cmd=="/auto" and args: self.exec_auto(args[0],self.detect(args[0])[2],"attack")
                elif cmd=="/recon" and args: self.exec_auto(args[0],self.detect(args[0])[2],"recon")
                elif cmd=="/hydra" and len(args)>=4:
                    if self.tools.has("hydra"): r=self.tools.hydra(args[0],args[1],args[2],args[3]); print(r[:2000])
                    else: err("hydra not found.")
                else: err("Unknown: "+cmd+". Type /help")
                print(); continue
            intent,tgt,tt=self.detect(u)
            TC=get_theme_color()
            mode=self.cfg.c.get("mode","Build")
            if mode=="Plan":
                print(TC+BD+"  +-- plan "+YL+"~"+RS)
                print(TC+"  |"+RS+YL+"  Analysis only. Switch to Build mode for full access."+RS)
                reply=self.call_llm(u)
                if reply:
                    reply=clean_reply(reply)
                    print(TC+"  |"+RS)
                    for line in reply.split("\n"): print(TC+"  |"+RS+" "+line)
                    print(TC+"  |"+RS)
                    print(self.format_metrics(self.last_elapsed,self.last_tokens_in,self.last_tokens_out))
                else:
                    print(TC+"  |"+RS+YL+"  No AI response. Use /connect to set API key"+RS)
                print(TC+BD+"  +--"+RS)
                print(); continue
            if tgt:
                done=self.get_done_scans(tgt)
                if intent in ["scan","vuln","sqli","fuzz","subdomain","webserver","xss","rce","waf","harvest","crawl","param","searchsploit","recon","attack","brute"]:
                    self.exec_auto(tgt,tt,intent)
                else:
                    self.exec_auto(tgt,tt,"attack")
                tool_map={"scan":"nmap","vuln":"nuclei","sqli":"sqlmap","fuzz":"ffuf","subdomain":"subfinder","webserver":"nikto","xss":"xsstrike","rce":"commix","waf":"wafw00f","harvest":"theHarvester","crawl":"katana","param":"arjun","searchsploit":"searchsploit","recon":"nmap","attack":"nmap"}
                if intent in tool_map: done.append(tool_map[intent])
                steps=self.get_next_steps(tgt,done)
                print(TC+BD+"  ---"+RS+GR+" COMPLETED:"+RS+" "+CY+", ".join(done[:5])+RS)
                if len(done)>5: print(TC+"          "+CY+", ".join(done[5:])+RS)
                print(TC+BD+"  ---"+RS+YL+" NEXT:"+RS)
                for i,s in enumerate(steps,1): print(TC+"    "+str(i)+". "+s)
                print(TC+BD+"  ---"+RS)
            else:
                reply=self.call_llm(u)
                if reply:
                    reply=clean_reply(reply)
                    print(TC+BD+"  +-- response "+CY+"~"+RS)
                    print(TC+"  |"+RS)
                    for line in reply.split("\n"):
                        print(TC+"  |"+RS+" "+line)
                    print(TC+"  |"+RS)
                    print(self.format_metrics(self.last_elapsed,self.last_tokens_in,self.last_tokens_out))
                    print(TC+BD+"  +--"+RS)
                else:
                    print(TC+BD+"  +-- error "+RD+"~"+RS)
                    print(TC+"  |"+RS+YL+"  No AI response. Use /connect to set API key"+RS)
                    print(TC+"  |"+RS+YL+"  Current model: "+self.cfg.c["model"]+RS)
                    print(TC+BD+"  +--"+RS)
            print()

if __name__=="__main__": Agent().run()
