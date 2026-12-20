import os
import sys
import time
import threading
import ctypes

# Sharp text on screens with Windows scaling (125%, 150%...)
try:
    ctypes.windll.shcore.SetProcessDpiAwareness(1)
except Exception:
    try:
        ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass

import FreeSimpleGUI as sg

# Always work from the project folder, so rules.txt / model.pkl are found
# even if the program is started from another folder.
# (When running as SNDS.exe, that is the folder the .exe is in.)
if getattr(sys, "frozen", False):
    os.chdir(os.path.dirname(os.path.abspath(sys.executable)))
else:
    os.chdir(os.path.dirname(os.path.abspath(__file__)))


def resource_path(name):
    """Files packed inside SNDS.exe (logo, icon) or in the assets folder."""
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(sys.argv[0] if getattr(sys, "frozen", False) else __file__)))
    return os.path.join(base, "assets", name)


APP_ICON = resource_path("snds.ico")
LOGO_BIG = resource_path("snds_logo.png")
LOGO_SMALL = resource_path("snds_logo_small.png")

# ---------------- Project information (shown on the start screen) ----------------
PROJECT_TITLE = "Smart Network Defense System"
PROJECT_TYPE = "Graduation Project"
STUDENT_NAME = "Omar Ramah"
UNIVERSITY = "Arab Open University (AOU)"

sg.theme("DarkBlue3")
sg.set_options(
    font=("Segoe UI", 10),
    background_color="#0B1220",
    text_color="#E5E7EB",
    element_background_color="#0B1220",
    text_element_background_color="#0B1220",
    button_color=("#FFFFFF", "#087E8B"),
    icon=APP_ICON if os.path.exists(APP_ICON) else None
)


def fatal_error(message):
    """Show an error box and close (so SNDS.exe never just disappears)."""
    try:
        close_splash()
    except Exception:
        pass
    sg.popup_error(message, title="SNDS - Error", keep_on_top=True)
    sys.exit(1)


# ---------------- Start screen (splash) ----------------
SPLASH_MIN_SECONDS = 3.0
splash_started = time.time()
BG = "#0B1220"


def make_splash():
    logo = [sg.Image(filename=LOGO_BIG, background_color=BG)] if os.path.exists(LOGO_BIG) else []
    layout = [
        [sg.Push(background_color=BG), *logo, sg.Push(background_color=BG)],
        [sg.Text("SNDS", font=("Segoe UI", 30, "bold"), text_color="#FFFFFF",
                 background_color=BG, justification="center", expand_x=True)],
        [sg.Text(PROJECT_TITLE.upper(), font=("Segoe UI", 11, "bold"), text_color="#94A3B8",
                 background_color=BG, justification="center", expand_x=True)],
        [sg.Text("", background_color=BG, font=("Segoe UI", 4))],
        [sg.Text(PROJECT_TYPE.upper(), font=("Segoe UI", 13, "bold"), text_color="#2DD4BF",
                 background_color=BG, justification="center", expand_x=True)],
        [sg.Text(f"Developed by  {STUDENT_NAME}", font=("Segoe UI", 12), text_color="#E5E7EB",
                 background_color=BG, justification="center", expand_x=True)],
        [sg.Text(UNIVERSITY, font=("Segoe UI", 11), text_color="#38BDF8",
                 background_color=BG, justification="center", expand_x=True)],
        [sg.Text("", background_color=BG, font=("Segoe UI", 6))],
        [sg.ProgressBar(100, orientation="h", size=(38, 6), key="-splash-bar-",
                        bar_color=("#2DD4BF", "#1E293B"), border_width=0)],
        [sg.Text("Starting...", key="-splash-status-", font=("Segoe UI", 9), text_color="#94A3B8",
                 background_color=BG, justification="center", expand_x=True)],
    ]
    return sg.Window("SNDS", layout, no_titlebar=True, keep_on_top=True, finalize=True,
                     background_color=BG, element_justification="center",
                     margins=(40, 25), grab_anywhere=True)


try:
    splash = make_splash()
except Exception:
    splash = None


def splash_step(text, percent):
    if splash is None:
        return
    try:
        splash["-splash-status-"].update(value=text)
        splash["-splash-bar-"].update(current_count=percent)
        splash.read(timeout=10)
    except Exception:
        pass


def close_splash():
    global splash
    if splash is None:
        return
    remaining = SPLASH_MIN_SECONDS - (time.time() - splash_started)
    while remaining > 0:
        splash.read(timeout=50)
        remaining = SPLASH_MIN_SECONDS - (time.time() - splash_started)
    splash.close()
    splash = None


splash_step("Loading network libraries...", 10)
import scapy.all as scp
import scapy.arch.windows as scpwinarch
from scapy.all import AsyncSniffer, IP, TCP, UDP, ICMP, Raw
splash_step("Loading stream analysis...", 35)
import pyshark
import codecs
import socket
from collections import defaultdict
import json
import csv
import logging
import re
import ipaddress
import pickle
import numpy
import winsound
import warnings
splash_step("Loading AI libraries...", 55)
import sklearn.ensemble  # noqa: F401  (needed to load model.pkl)

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
# sklearn prints a warning on every prediction (feature names) - it slows things down
warnings.filterwarnings("ignore", category=UserWarning)
# Let the GUI thread get its turn faster while the capture thread is busy
sys.setswitchinterval(0.001)

os.makedirs("temp", exist_ok=True)
os.makedirs("savedpcap", exist_ok=True)
os.makedirs("logs", exist_ok=True)

# ---------------- Alert log (saved to logs/alerts.csv) ----------------
ALERT_LOG_PATH = os.path.join("logs", "alerts.csv")
ALERT_LOG_FIELDS = ["time", "source", "message", "protocol",
                    "src_ip", "src_port", "dst_ip", "dst_port"]
alert_log_lock = threading.Lock()
alert_log_last_times = {}


def log_alert(source, pkt, message):
    """Append one alert to logs/alerts.csv (RULE, PORT SCAN or AI).
    The same alert between the same two IPs is written at most once
    every ALERT_COOLDOWN seconds, so the log doesn't flood."""
    try:
        if pkt is not None and pkt.haslayer(IP):
            log_key = (source, message, pkt[IP].src, pkt[IP].dst)
        else:
            log_key = (source, message)
        now_log = time.time()
        if now_log - alert_log_last_times.get(log_key, 0) < ALERT_COOLDOWN:
            return
        alert_log_last_times[log_key] = now_log

        protocol = src_ip = dst_ip = src_port = dst_port = ""
        if pkt is not None and pkt.haslayer(IP):
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
            protocol = {1: "icmp", 6: "tcp", 17: "udp"}.get(pkt[IP].proto, str(pkt[IP].proto))
            if pkt.haslayer(TCP) or pkt.haslayer(UDP):
                transport = pkt[TCP] if pkt.haslayer(TCP) else pkt[UDP]
                src_port = transport.sport
                dst_port = transport.dport

        row = {
            "time": time.strftime("%Y-%m-%d %H:%M:%S"),
            "source": source,
            "message": " ".join(str(message).split()),
            "protocol": protocol,
            "src_ip": src_ip,
            "src_port": src_port,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
        }

        with alert_log_lock:
            new_file = not os.path.exists(ALERT_LOG_PATH)
            with open(ALERT_LOG_PATH, "a", newline="", encoding="utf-8") as log_file:
                writer = csv.DictWriter(log_file, fieldnames=ALERT_LOG_FIELDS)
                if new_file:
                    writer.writeheader()
                writer.writerow(row)
    except Exception as ex:
        print("Alert Log Error:", ex)

#rules ---->        instruction  protocol  sourceIP  sourcePort  direction  destinationIP  destinationPort  message


# ---------------- Alert sound ----------------
# winsound.Beep blocks and sounds choppy on modern Windows, so we build a
# short, soft alert tone once (a .wav file) and play it in the background.
ALERT_SOUND_PATH = os.path.join("temp", "snds_alert.wav")
ALERT_SOUND_GAP = 1.5          # seconds; don't restart the sound faster than this
Alert_Lock = threading.Lock()
last_sound_time = 0


def make_alert_sound(path):
    import wave
    rate = 44100

    def tone(freq, seconds, volume):
        t = numpy.arange(int(rate * seconds)) / rate
        wave_data = (numpy.sin(2 * numpy.pi * freq * t)
                     + 0.35 * numpy.sin(2 * numpy.pi * freq * 2 * t)
                     + 0.12 * numpy.sin(2 * numpy.pi * freq * 3 * t))
        attack = numpy.minimum(1.0, t / 0.012)          # soft start (no click)
        decay = numpy.exp(-t * 7.0)                      # fades out like a chime
        return wave_data * attack * decay * volume

    silence = lambda seconds: numpy.zeros(int(rate * seconds))
    # "ding-dong, ding-dong": two notes, played twice
    high, low = 987.77, 783.99                           # B5 and G5
    sound = numpy.concatenate([
        tone(high, 0.22, 0.55), tone(low, 0.34, 0.55), silence(0.10),
        tone(high, 0.22, 0.45), tone(low, 0.40, 0.45),
    ])
    sound = sound / max(1e-9, numpy.max(numpy.abs(sound))) * 0.6
    samples = (sound * 32767).astype(numpy.int16)
    with wave.open(path, "wb") as wav:
        wav.setnchannels(1)
        wav.setsampwidth(2)
        wav.setframerate(rate)
        wav.writeframes(samples.tobytes())


try:
    make_alert_sound(ALERT_SOUND_PATH)
except Exception as ex:
    print("Alert Sound Error:", ex)


def play_alarm():
    """Play the alert tone in the background (returns immediately)."""
    global last_sound_time
    with Alert_Lock:
        now = time.time()
        if now - last_sound_time < ALERT_SOUND_GAP:
            return
        last_sound_time = now
    try:
        winsound.PlaySound(
            ALERT_SOUND_PATH,
            winsound.SND_FILENAME | winsound.SND_ASYNC | winsound.SND_NODEFAULT
        )
    except Exception:
        try:
            winsound.MessageBeep(winsound.MB_ICONEXCLAMATION)
        except Exception:
            pass


ALERT_COOLDOWN = 5
last_alert_times = {}

def alert_user(message):
    current_time = time.time()

    if message in last_alert_times:
        if current_time - last_alert_times[message] < ALERT_COOLDOWN:
            return

    last_alert_times[message] = current_time

    play_alarm()
    window.write_event_value("-SECURITY-ALERT-", str(message))

def readrules():
    rulefile = "rules.txt"
    with open(rulefile, "r", encoding="utf-8", errors="replace") as rf:
        ruleslist = rf.readlines()
    rules_list = []
    for line in ruleslist:
        if line.strip().lower().startswith("alert"):
            rules_list.append(line.strip())
    return rules_list

alertprotocols = []
alertdestips = []
alertsrcips = []
alertsrcports = []
alertdestports = []
alertmsgs = []

def valid_rule_ip(value):
    if value == "any":
        return True
    try:
        ipaddress.IPv4Network(value, strict=False)
        return True
    except ValueError:
        return False


def valid_rule_port(value):
    return value == "any" or (value.isdigit() and 0 <= int(value) <= 65535)


def process_rules(rulelist):
    """Read the rules, skip broken lines, then switch to the new rules in one
    step (so REFRESH RULES is safe while capturing). Returns (loaded, bad_lines)."""
    global alertprotocols, alertdestips, alertsrcips, alertsrcports, alertdestports, alertmsgs

    protocols, srcips, srcports, destips, destports, msgs = [], [], [], [], [], []
    bad_lines = []

    for rule in rulelist:
        rulewords = rule.split()
        if len(rulewords) < 8:
            bad_lines.append(rule)
            continue
        protocol, srcip, srcport = rulewords[1].lower(), rulewords[2].lower(), rulewords[3].lower()
        destip, destport = rulewords[5].lower(), rulewords[6].lower()
        if (protocol not in ("tcp", "udp", "icmp", "any") or rulewords[4] != "->"
                or not valid_rule_ip(srcip) or not valid_rule_ip(destip)
                or not valid_rule_port(srcport) or not valid_rule_port(destport)):
            bad_lines.append(rule)
            continue
        protocols.append(protocol)
        srcips.append(srcip)
        srcports.append(srcport)
        destips.append(destip)
        destports.append(destport)
        msgs.append(" ".join(rulewords[7:]))

    (alertprotocols, alertsrcips, alertsrcports,
     alertdestips, alertdestports, alertmsgs) = protocols, srcips, srcports, destips, destports, msgs
    return len(protocols), bad_lines


splash_step("Loading rules...", 65)
try:
    loaded_rules, bad_rules = process_rules(readrules())
except FileNotFoundError:
    fatal_error("rules.txt was not found.\n\nPut rules.txt in the same folder as SNDS.")
if bad_rules:
    print("Skipped bad rules:", bad_rules)


# ---------------- Limits that keep the GUI fast ----------------
MAX_STORED_PACKETS = 20000   # packets kept in memory (oldest are dropped)
MAX_STORED_ALERTS = 3000     # alerts kept in the SECURITY ALERTS list
MAX_DISPLAY_ROWS = 300       # rows shown in each list (the newest ones)
GUI_REFRESH_SECONDS = 0.5    # how often the lists are redrawn

data_lock = threading.Lock()     # capture thread and GUI share the lists below
stats = {"total": 0, "alerts": 0, "ml_normal": 0, "ml_other": 0, "version": 0}
reported_alerts = {}             # (message, src, dst) -> last time it was shown


def snapshot_packets():
    """Copy of the captured packets that is safe to use while capturing."""
    with data_lock:
        return list(pkt_list)


def trim_list(*lists, limit):
    """Drop the oldest items (in chunks, so it isn't done on every packet)."""
    if len(lists[0]) > limit + 500:
        extra = len(lists[0]) - limit
        for lst in lists:
            del lst[:extra]


def is_new_alert(message, pkt):
    """True if this alert between these two IPs wasn't shown in the last ALERT_COOLDOWN seconds."""
    key = (message, pkt[IP].src, pkt[IP].dst) if pkt.haslayer(IP) else (message,)
    now = time.time()
    if now - reported_alerts.get(key, 0) < ALERT_COOLDOWN:
        return False
    reported_alerts[key] = now
    if len(reported_alerts) > 5000:
        reported_alerts.clear()
    return True


MLresult = []
mlpacketactual = []      # the packet behind each line in MLresult
pktsummarylist = []
suspiciouspackets = []
suspacketactual = []
lastpacket = ""
sus_readablepayloads = []
tcpstreams = []
SSLLOGFILEPATH = os.path.join(os.getcwd(), "ssl1.log")
http2streams=[]
logdecodedtls = True
httpobjectindexes = []
httpobjectactuals = []
httpobjecttypes = []
updatepktlist = False


#--------------------------------------------------GUI-------------------------------------


header = [
    sg.Image(filename=LOGO_SMALL) if os.path.exists(LOGO_SMALL)
    else sg.Text("◈", font=("Segoe UI", 25, "bold"), text_color="#2DD4BF"),
    sg.Text("SNDS", font=("Segoe UI", 24, "bold"), text_color="#FFFFFF"),
    sg.Text("SMART NETWORK DEFENSE SYSTEM",
            font=("Segoe UI", 10, "bold"), text_color="#94A3B8"),
    sg.Push(),
    sg.Text(f"{PROJECT_TYPE}  •  {STUDENT_NAME}  •  {UNIVERSITY}",
            font=("Segoe UI", 9), text_color="#64748B")
]

toolbar = [
    sg.Button("START CAPTURE", key="-startcap-",
              button_color=("white", "#087E8B")),
    sg.Button("STOP CAPTURE", key="-stopcap-"),
    sg.Button("SAVE ALERT", key="-savepcap-"),
    sg.Button("REFRESH RULES", key="-refreshrules-"),
    sg.Button("TCP / HTTP2 STREAMS", key="-showtcpstreamsbtn-"),
sg.Button("HTTP STREAMS", key="-showhttpstreamsbtn-"),
sg.Button("ALERT LOG", key="-openlog-"),
sg.Text("MONITORING MODE:"),
sg.Combo(
    ["Lab Monitoring", "Host Monitoring"],
    default_value="Lab Monitoring",
    key="-monitor-mode-",
    readonly=True,
    size=(20, 1)
),
sg.Text("■  STOPPED", key="-capture-status-", font=("Segoe UI", 10, "bold"), text_color="#94A3B8"),
sg.Push(),
sg.Button("EXIT", key="Exit", button_color=("white", "#7F1D1D"))
]


layout = [
    [sg.Column([header], expand_x=True)],
    [sg.Text("", key="-alert-banner-", font=("Segoe UI", 12, "bold"),
             text_color="#F87171", expand_x=True)],
    [sg.HorizontalSeparator()],

    # LIVE DASHBOARD COUNTERS
    [
        sg.Frame("TOTAL PACKETS", [[
            sg.Text(
                "0",
                key="-total-count-",
                font=("Segoe UI", 24, "bold"),
                text_color="#38BDF8"
            )
        ]], expand_x=True, title_color="#38BDF8"),

        sg.Frame("SECURITY ALERTS", [[
            sg.Text(
                "0",
                key="-alerts-count-",
                font=("Segoe UI", 24, "bold"),
                text_color="#FBBF24"
            )
        ]], expand_x=True, title_color="#FBBF24"),

        sg.Frame("NORMAL TRAFFIC", [[
            sg.Text(
                "0",
                key="-normal-count-",
                font=("Segoe UI", 24, "bold"),
                text_color="#2DD4BF"
            )
        ]], expand_x=True, title_color="#2DD4BF"),

        sg.Frame("AI NON-NORMAL", [[
            sg.Text(
                "0",
                key="-ai-flagged-count-",
                font=("Segoe UI", 24, "bold"),
                text_color="#F87171"
            )
        ]], expand_x=True, title_color="#F87171")
    ],

    [sg.Column([toolbar], expand_x=True)],

    [
        sg.Frame("SECURITY ALERTS", [
            [sg.Listbox(
                key="-pkts-", size=(65, 13),
                values=suspiciouspackets,
                enable_events=True,
                background_color="#101B2B",
                text_color="#FBBF24",
                expand_x=True, expand_y=True
            )]
        ], expand_x=True, expand_y=True, title_color="#FBBF24"),

        sg.Frame("ALL NETWORK PACKETS", [
            [sg.Listbox(
                key="-pktsall-", size=(65, 13),
                values=pktsummarylist,
                enable_events=True,
                background_color="#101B2B",
                text_color="#D7E2F0",
                expand_x=True, expand_y=True
            )]
        ], expand_x=True, expand_y=True, title_color="#2DD4BF")
    ],

    [
        sg.Frame("PACKET DETAILS", [
            [sg.Multiline(
                size=(65, 11),
                key="-payloaddecoded-",
                background_color="#101B2B",
                text_color="#D7E2F0",
                expand_x=True, expand_y=True
            )]
        ], expand_x=True, expand_y=True),

        sg.Frame("HTTP2 STREAMS", [
            [sg.Listbox(
                key="-http2streams-", size=(18, 11),
                values=http2streams, enable_events=True,
                background_color="#101B2B",
                text_color="#D7E2F0"
            )]
        ]),

        sg.Frame("TCP STREAMS", [
            [sg.Listbox(
                key="-tcpstreams-", size=(18, 11),
                values=tcpstreams, enable_events=True,
                background_color="#101B2B",
                text_color="#D7E2F0"
            )]
        ]),

        sg.Frame("HTTP OBJECTS", [
            [sg.Listbox(
                key="-httpobjects-", size=(18, 11),
                values=httpobjectindexes, enable_events=True,
                background_color="#101B2B",
                text_color="#D7E2F0"
            )]
        ]),

        sg.Frame("AI THREAT CLASSIFICATION", [
            [sg.Listbox(
                key="-ML-", size=(22, 11),
                values=MLresult, enable_events=True,
                background_color="#101B2B",
                text_color="#2DD4BF"
            )]
        ], title_color="#2DD4BF")
    ]
]


splash_step("Building dashboard...", 85)
window = sg.Window(
    "SNDS | Smart Network Defense System",
    layout,
    size=(1600, 850),
    resizable=True,
    finalize=True
)
window.hide()   # shown after the start screen closes


pkt_list = []


def get_http_headers(http_payload):           #This function obtains the http headers from http payload
    try:
        headers_raw = http_payload[:http_payload.index(b"\r\n\r\n") + 2]    #fetches the raw headers to parse
        # HTTP header names are case-insensitive (e.g. "Content-Type" vs
        # "Content-type"), so normalise every name to lower case.
        headers = {name.lower(): value for name, value in
                   re.findall(b"(?P<name>.*?): (?P<value>.*?)\\r\\n", headers_raw)}

    except ValueError as err:
        logging.error('Could not find \\r\\n\\r\\n - %s' % err)
        return None
    except Exception as err:
        logging.error('Exception found trying to parse raw headers - %s' % err)
        logging.debug(str(http_payload))
        return None

    if b"content-type" not in headers:
        logging.debug('Content Type not present in headers')
        logging.debug(headers.keys())
        return None
    return headers

def extract_object(headers, http_payload): # This function extracts the http objects given pyloads and the headers
    object_extracted = None
    object_type = None

    content_type_filters = [b'application/x-msdownload', b'application/octet-stream']

    try:
        if b'content-type' in headers.keys():
            #if headers[b'content-type'] in content_type_filters:
            object_extracted = http_payload[http_payload.index(b"\r\n\r\n") +4:]
            object_type = object_extracted[:2]
            logging.info("Object Type: %s" % object_type)
        else:
            logging.info('No Content Type in Package')
            logging.debug(headers.keys())

        if b'content-length' in headers.keys():
            logging.info( "%s: %s" % (b'Content-Length', headers[b'content-length']))
    except Exception as err:
        logging.error('Exception found trying to parse headers - %s' % err)
        return None, None
    return object_extracted, object_type

def read_http():   #This function creats a temporary pcap file containing captured data in the temp folder then reads it and parses it to read http payloads
    objectlist = []
    objectsactual = []
    objectsactualtypes = []
    objectcount = 0
    global pkt_list
    try:
        os.remove(f".\\temp\\httpstreamread.pcap")
    except:
        pass
    httppcapfile = f".\\temp\\httpstreamread.pcap"
    packets_now = snapshot_packets()
    if not packets_now:
        return [], [], []
    scp.wrpcap(httppcapfile, packets_now)
    print("HTTP PCAP file created:", os.path.exists(httppcapfile))
    pcap_flow = scp.rdpcap(httppcapfile)
    sessions_all = pcap_flow.sessions()

    for session in sessions_all:
        http_payload = bytes()
        for pkt in sessions_all[session]:
            if pkt.haslayer("TCP"):
                if pkt["TCP"].dport == 80 or pkt["TCP"].sport == 80 or pkt["TCP"].dport == 8080 or pkt["TCP"].sport == 8080:
                    if pkt["TCP"].payload:
                        payload = pkt["TCP"].payload
                        http_payload += scp.raw(payload)
        if len(http_payload):
            http_headers = get_http_headers(http_payload)

            if http_headers is None:
                continue

            object_found, object_type = extract_object(http_headers, http_payload)

            if object_found is not None and object_type is not None:
                objectcount += 1
                objectlist.append(objectcount-1)
                objectsactual.append(object_found)
                objectsactualtypes.append(object_type)

    return objectlist, objectsactual, objectsactualtypes


PROTOCOL_NAMES = {num: name[8:] for name, num in vars(socket).items()
                  if name.startswith("IPPROTO") and isinstance(num, int)}
PROTOCOL_NAMES.update({1: "ICMP", 6: "TCP", 17: "UDP"})


def proto_name_by_num(proto_num):
    return PROTOCOL_NAMES.get(proto_num, "Protocol not found")
_rule_networks = {}


def rule_network(text):
    if text not in _rule_networks:
        _rule_networks[text] = ipaddress.IPv4Network(text, strict=False)
    return _rule_networks[text]


def check_rules_warning(pkt):
    global alertprotocols
    global alertdestips
    global alertsrcips
    global alertsrcports
    global alertdestports
    global alertmsgs
    global sus_readablepayloads
    global proto

    if 'IP' not in pkt:
        return False, ""

    try:
        src = pkt['IP'].src
        dest = pkt['IP'].dst
        proto = proto_name_by_num(pkt['IP'].proto).lower()

        sport = pkt[TCP].sport if pkt.haslayer(TCP) else (
            pkt[UDP].sport if pkt.haslayer(UDP) else "any"
        )

        dport = pkt[TCP].dport if pkt.haslayer(TCP) else (
            pkt[UDP].dport if pkt.haslayer(UDP) else "any"
        )

        def ip_matches(packet_ip, rule_ip):
            if rule_ip == "any":
                return True
            if "/" in rule_ip:
                return ipaddress.IPv4Address(packet_ip) in rule_network(rule_ip)
            return packet_ip == rule_ip

        rules_now = list(zip(alertprotocols, alertsrcips, alertsrcports,
                             alertdestips, alertdestports, alertmsgs))
        for i, (r_proto, r_srcip, r_srcport, r_dstip, r_dstport, r_msg) in enumerate(rules_now):

            protocol_match = r_proto == "any" or proto == r_proto
            srcip_match = ip_matches(src, r_srcip)
            destip_match = ip_matches(dest, r_dstip)
            srcport_match = r_srcport == "any" or str(sport) == r_srcport
            destport_match = r_dstport == "any" or str(dport) == r_dstport

            if (
                protocol_match
                and srcip_match
                and destip_match
                and srcport_match
                and destport_match
            ):

                alert_type = str(r_msg)

                if proto == "tcp":
                    readable_payload = bytes(
                        pkt[TCP].payload
                    ).decode("utf-8", errors="replace")

                elif proto == "udp":
                    readable_payload = bytes(
                        pkt[UDP].payload
                    ).decode("utf-8", errors="replace")

                else:
                    readable_payload = "NOT TCP/UDP PACKET!!"

                sus_readablepayloads.append(readable_payload)
                trim_list(sus_readablepayloads, limit=MAX_STORED_ALERTS)

                return True, alert_type

    except Exception as ex:
        print("Rule Detection Error:", ex)

    return False, ""


# Track connection and error statistics
connections = defaultdict(list)  # Store connection data per IP
error_stats = defaultdict(lambda: {'syn_errors': 0, 'rej_errors': 0})  # Track errors
same_service_stats = defaultdict(lambda: {'same_service': 0, 'diff_service': 0})  # Track same/diff service connections
time_window = 2  # Time window in seconds for rate calculations

# Initialize global variables for capturing features
start_time = None
#protocol_type = ""
service = ""
src_bytes = 0
dst_bytes = 0
flag = ""
land = 0
wrong_fragment = 0
urgent = 0
num_outbound_cmds = 0
count = 0
srv_count = 0
serror_rate = 0
rerror_rate = 0
same_srv_rate = 0
diff_srv_rate = 0
srv_diff_host_rate = 0
duration = 0

splash_step("Loading AI model...", 75)
try:
    with open('model.pkl', 'rb') as file:
        model = pickle.load(file)
    with open('fmap.pkl', 'rb') as file:
        fmap = pickle.load(file)
    with open('pmap.pkl', 'rb') as file:
        pmap = pickle.load(file)
    with open('scaler.pkl', 'rb') as file:
        scaler = pickle.load(file)
except FileNotFoundError as missing:
    fatal_error(f"AI model file not found: {missing.filename}\n\n"
                "model.pkl, scaler.pkl, fmap.pkl and pmap.pkl must be in the same folder as SNDS.")
except Exception as load_error:
    fatal_error(f"Could not load the AI model:\n{load_error}")

PORT_SCAN_WINDOW = 10
PORT_SCAN_THRESHOLD = 5

port_scan_tracker = defaultdict(list)
port_scan_last_alert = {}

def detect_port_scan(pkt):
    if IP not in pkt or TCP not in pkt:
        return None

    tcp = pkt[TCP]
    flags = int(tcp.flags)

    # Detect SYN packets without ACK
    if not (flags & 0x02) or (flags & 0x10):
        return None

    src = pkt[IP].src
    dst = pkt[IP].dst
    now = time.time()
    key = (src, dst)

    recent = [
        (timestamp, port)
        for timestamp, port in port_scan_tracker[key]
        if now - timestamp <= PORT_SCAN_WINDOW
    ]

    recent.append((now, int(tcp.dport)))
    port_scan_tracker[key] = recent

    unique_ports = {port for timestamp, port in recent}

    if len(unique_ports) >= PORT_SCAN_THRESHOLD:
        last_alert = port_scan_last_alert.get(key, 0)

        if now - last_alert >= ALERT_COOLDOWN:
            port_scan_last_alert[key] = now
            return f"PORT SCAN DETECTED: {src} -> {dst}"

    return None


# ---------------- Connection tracking for the AI model ----------------
# The model was trained on KDD-99, where every row is one CONNECTION, not one
# packet. So we group packets into connections and build the features the
# same way KDD does.
flows = {}
recent_connections = []     # connections that started in the last `time_window` seconds
FLOW_TIMEOUT = 120
MAX_FLOWS = 20000


def get_service(pkt):
    if pkt.haslayer(TCP) or pkt.haslayer(UDP):
        transport = pkt[TCP] if pkt.haslayer(TCP) else pkt[UDP]
        ports = (transport.sport, transport.dport)
        for port, name in ((80, "http"), (443, "https"), (53, "dns"),
                           (22, "ssh"), (23, "telnet"), (21, "ftp")):
            if port in ports:
                return name
        return "other"
    if pkt.haslayer(ICMP):
        return "icmp"
    return "other"


def update_flow(pkt, payload_len):
    """Find (or create) the connection this packet belongs to and update it."""
    now = float(pkt.time)

    if pkt.haslayer(TCP) or pkt.haslayer(UDP):
        transport = pkt[TCP] if pkt.haslayer(TCP) else pkt[UDP]
        a = (pkt[IP].src, int(transport.sport))
        b = (pkt[IP].dst, int(transport.dport))
        key = (pkt[IP].proto,) + tuple(sorted([a, b]))
        flow = flows.get(key)
    else:
        # ICMP etc.: every packet is its own connection (same as KDD)
        a = (pkt[IP].src, 0)
        key = None
        flow = None

    if flow is None or now - flow["time"] > FLOW_TIMEOUT:
        if len(flows) >= MAX_FLOWS:
            flows.clear()
        flow = {
            "orig": a,
            "resp_ip": pkt[IP].dst,
            "service": get_service(pkt),
            "state": "SF",
            "src": 0,
            "dst": 0,
            "start": now,
            "time": now,
        }
        if pkt.haslayer(TCP):
            tcp_flags = pkt.sprintf('%TCP.flags%')
            if "S" in tcp_flags and "A" not in tcp_flags:
                flow["state"] = "S0"      # SYN sent, no answer yet
        if key is not None:
            flows[key] = flow
        recent_connections.append(flow)

    from_originator = (a == flow["orig"])
    if from_originator:
        flow["src"] += payload_len
    else:
        flow["dst"] += payload_len
    flow["time"] = now

    # KDD connection state (see fmap.pkl):
    #   S0  = SYN with no answer (scan / SYN flood)
    #   REJ = connection rejected with RST
    #   S1  = answered but not finished yet,  SF = normal connection
    if pkt.haslayer(TCP):
        tcp_flags = pkt.sprintf('%TCP.flags%')
        if "R" in tcp_flags and flow["state"] in ("S0", "S1"):
            flow["state"] = "REJ"
        elif not from_originator and flow["state"] == "S0":
            flow["state"] = "S1"
        elif flow["state"] == "S1" and from_originator and "A" in tcp_flags:
            flow["state"] = "SF"

    return flow


def pkt_process(pkt):
    global window
    global updatepktlist
    global suspiciouspackets
    global pktsummarylist
    global pkt_list
    global MLresult

    if not updatepktlist:
        return

    try:
        process_one_packet(pkt)
    except Exception as ex:
        # never let one bad packet stop the capture thread
        print("Packet Processing Error:", ex)


def add_security_alert(pkt, pkt_summary, packet_number, source, message):
    """Add an alert to the SECURITY ALERTS list, the log and the popup -
    but only once per ALERT_COOLDOWN seconds for the same alert and IPs."""
    if not is_new_alert(message, pkt):
        return
    with data_lock:
        stats["alerts"] += 1
        suspiciouspackets.append(f"{stats['alerts'] - 1} {packet_number} " + pkt_summary + f" MSG: {message}")
        suspacketactual.append(pkt)
        trim_list(suspiciouspackets, suspacketactual, limit=MAX_STORED_ALERTS)
    log_alert(source, pkt, message)
    src = pkt[IP].src if pkt.haslayer(IP) else "?"
    dst = pkt[IP].dst if pkt.haslayer(IP) else "?"
    alert_user(f"{message}\n{src}  ->  {dst}\n{pkt_summary}")


def process_one_packet(pkt):
    global MLresult

    pkt_summary = pkt.summary()
    with data_lock:
        packet_number = stats["total"]
        stats["total"] += 1
        stats["version"] += 1
        pktsummarylist.append(f"{packet_number} " + pkt_summary)
        pkt_list.append(pkt)
        trim_list(pktsummarylist, pkt_list, limit=MAX_STORED_PACKETS)

    sus_pkt, sus_msg = check_rules_warning(pkt)
    if sus_pkt:
        add_security_alert(pkt, pkt_summary, packet_number, "RULE", sus_msg)

    # Detect TCP Port Scan
    port_scan_msg = detect_port_scan(pkt)
    if port_scan_msg:
        add_security_alert(pkt, pkt_summary, packet_number, "PORT SCAN", port_scan_msg)

    global duration, service, start_time, src_bytes, dst_bytes, flag, land, urgent, wrong_fragment, num_outbound_cmds, count, srv_count, serror_rate, rerror_rate, same_srv_rate, diff_srv_rate, srv_diff_host_rate
    #global protocol_type
    # Calculate duration (in seconds)
    if start_time is None:
        start_time = time.time()
    duration = 0

    if IP not in pkt:
        return

    flow = update_flow(pkt, len(pkt[Raw].load) if pkt.haslayer(Raw) else 0)
    now = float(pkt.time)

    # Only keep connections that started in the last `time_window` seconds
    recent_connections[:] = [c for c in recent_connections if now - c["start"] <= time_window]

    service = flow["service"]
    flag = flow["state"]
    # Bytes of THIS packet, put on the side that sent it. (Adding up the whole
    # connection like KDD made every big upload/download look like the KDD
    # "back" DoS attack, because the 1999 data has no modern large transfers.)
    payload_len = len(pkt[Raw].load) if pkt.haslayer(Raw) else 0
    sent_by_originator = (pkt[IP].src == flow["orig"][0])
    src_bytes = payload_len if sent_by_originator else 0
    dst_bytes = 0 if sent_by_originator else payload_len
    land = 1 if pkt[IP].src == pkt[IP].dst else 0
    urgent = 1 if pkt.haslayer(TCP) and "U" in pkt.sprintf('%TCP.flags%') else 0
    wrong_fragment = 1 if pkt[IP].frag > 0 else 0
    num_outbound_cmds = 0  # always 0 in the KDD dataset the model was trained on

    # "same host" features: connections to the same destination in the last 2 s
    same_host = [c for c in recent_connections if c["resp_ip"] == flow["resp_ip"]] or [flow]
    count = len(same_host)
    serror_rate = sum(c["state"] == "S0" for c in same_host) / count
    rerror_rate = sum(c["state"] == "REJ" for c in same_host) / count
    same_srv_rate = sum(c["service"] == service for c in same_host) / count
    diff_srv_rate = 1 - same_srv_rate

    # "same service" features: connections to the same service in the last 2 s
    same_service = [c for c in recent_connections if c["service"] == service] or [flow]
    srv_count = len(same_service)
    srv_diff_host_rate = sum(c["resp_ip"] != flow["resp_ip"] for c in same_service) / srv_count

    #print(proto)
    if IP not in pkt:
        return

    proto = proto_name_by_num(pkt[IP].proto).lower()

    if proto not in pmap:
        return
    Pkt_Info_List = numpy.array([[duration, proto, flag, src_bytes, dst_bytes, land, wrong_fragment, urgent,
                                  num_outbound_cmds, count, srv_count, serror_rate, rerror_rate, same_srv_rate,
                                  diff_srv_rate, round(srv_diff_host_rate,2)]])
    #print(Pkt_Info_List)
    if flag not in fmap.keys():
        Pkt_Info_List[0][2] = 0
    else:
        Pkt_Info_List[0][2] = fmap[Pkt_Info_List[0][2]]

    Pkt_Info_List[0][1] = pmap[Pkt_Info_List[0][1]]

    Pkt_Info_Scaled = scaler.transform(Pkt_Info_List)
    model_predict = model.predict(Pkt_Info_Scaled.astype(float))
    clean_prediction = str(model_predict).strip("[]'\"")          #to remove special characters from the output
    with data_lock:
        MLresult.append(f"{packet_number} " + f"[{clean_prediction}]")        # add the packet number
        mlpacketactual.append(pkt)
        trim_list(MLresult, mlpacketactual, limit=MAX_STORED_PACKETS)
        if clean_prediction.lower() == "normal":
            stats["ml_normal"] += 1
        else:
            stats["ml_other"] += 1

    # Log AI detections that are not "normal"
    if clean_prediction.lower() != "normal":
        log_alert("AI", pkt, f"AI classified traffic as: {clean_prediction}")

    #MLresult.append(model_predict)

    return


def get_hostonly_interface():
    """VirtualBox Host-only adapter. If there are several, prefer the one with a
    real IP address (169.254.x.x means the adapter is not configured)."""
    candidates = []
    for interface in scp.conf.ifaces.values():
        description = (interface.description or "").lower()
        if "virtualbox" in description and "host-only" in description:
            ip = interface.ip or ""
            candidates.append((ip.startswith("169.254.") or ip == "", interface.network_name))
    if not candidates:
        raise RuntimeError("VirtualBox Host-only adapter was not found.")
    candidates.sort()
    return candidates[0][1]

def get_default_interface():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    try:
        sock.connect(("8.8.8.8", 80))
        local_ip = sock.getsockname()[0]
    finally:
        sock.close()

    for interface in scpwinarch.get_windows_if_list():
        if local_ip in interface.get("ips", []):
            guid = interface.get("guid")

            if guid:
                guid = guid.strip("{}")
                return rf"\Device\NPF_{{{guid}}}"

    raise RuntimeError(
        f"Could not find adapter for IP {local_ip}"
    )



sniffthread = None          # the AsyncSniffer
capture_running = False
capture_errors = {}


def _remember_thread_errors(args):
    # keep the error text of a crashed capture thread so we can show it
    capture_errors[args.thread.name if args.thread else "?"] = str(args.exc_value)
    _default_excepthook(args)


_default_excepthook = threading.excepthook
threading.excepthook = _remember_thread_errors



def start_capture():
    global sniffthread, capture_running, updatepktlist

    if capture_running:
        return

    try:
        mode = window["-monitor-mode-"].get()

        if mode == "Lab Monitoring":
            selected_interface = get_hostonly_interface()

        elif mode == "Host Monitoring":
            selected_interface = get_default_interface()

        else:
            raise RuntimeError("Invalid monitoring mode")

        print("Monitoring Mode:", mode)
        print("Selected Interface:", selected_interface)

    except Exception as error:
        print("Interface Detection Error:", error)
        sg.popup_error(
            f"Could not start capture:\n{error}\n\n"
            "Lab Monitoring needs the VirtualBox Host-only adapter.\n"
            "Try 'Host Monitoring', and run the program as Administrator."
        )
        return

    capture_errors.clear()
    updatepktlist = True
    capture_running = True
    try:
        sniffthread = AsyncSniffer(prn=pkt_process, iface=selected_interface, store=False)
        sniffthread.start()
    except Exception as error:
        capture_running = False
        updatepktlist = False
        sg.popup_error(f"Could not start capture:\n{error}", title="SNDS")
        return
    window["-capture-status-"].update(value=f"●  CAPTURING  ({mode})", text_color="#2DD4BF")


def stop_capture():
    global capture_running, updatepktlist
    capture_running = False
    updatepktlist = False
    if sniffthread is not None:
        try:
            if sniffthread.thread is not None and sniffthread.thread.is_alive():
                sniffthread.stop(join=True)
        except Exception as error:
            print("Stop Capture Error:", error)
    try:
        window["-capture-status-"].update(value="■  STOPPED", text_color="#94A3B8")
    except Exception:
        pass


def capture_thread_died():
    """True if capture is on but the capture thread crashed (e.g. no Npcap)."""
    return (capture_running and sniffthread is not None and sniffthread.thread is not None
            and not sniffthread.thread.is_alive())

def show_tcp_stream_openwin(tcpstreamtext):     #this function shows it's information in a separate window
    layout = [[sg.Multiline(tcpstreamtext, size=(100,50), key="tcpnewwintext")]]
    window = sg.Window("TCPSTREAM", layout, modal=True, size=(1200, 600), resizable=True)
    choice = None
    while True:
        event, values = window.read()
        if event == "Exit" or event == sg.WIN_CLOSED:
            break
    window.close()

def show_http2_stream_openwin(tcpstreamtext):     #this function shows http2 informatiom in a seprate window
    layout = [[sg.Multiline(tcpstreamtext, size=(100,50), key="tcpnewwintext")]]
    window = sg.Window("HTTP2 STREAM", layout, modal=True, size=(1200, 600), resizable=True)
    choice = None
    while True:
        event, values = window.read()
        if event == "Exit" or event == sg.WIN_CLOSED:
            break
    window.close()

def load_tcp_streams(window):     #the fuction reads the latest packet capture after saving it in the temp folder
    global http2streams, http2_stream_id
    global logdecodedtls
    try:
        os.remove(f".\\temp\\tcpstreamread.pcap")
    except:
        pass
    packets_now = snapshot_packets()
    if not packets_now:
        sg.popup("No packets captured yet.\nStart a capture first.", title="SNDS")
        return
    scp.wrpcap(f".\\temp\\tcpstreamread.pcap", packets_now)
    global tcpstreams
    tcpstreams = []
    tcpstreamfilename = ".\\temp\\tcpstreamread.pcap"
    cap1 = pyshark.FileCapture(
        tcpstreamfilename,
        display_filter="tcp.seq==1 && tcp.ack==1 && tcp.len==0",
        keep_packets=True)
    # Only list TCP streams whose 3-way handshake actually completed (the
    # display filter above matches the final ACK). This keeps bare SYN scan
    # and flood packets out of the list, so only real conversations show.
    completed = set()
    for pkt in cap1:
        if pkt.highest_layer.lower() == "tcp" or pkt.highest_layer.lower() == "tls":
            #print(pkt.tcp.stream)
            completed.add(int(pkt.tcp.stream))
    cap1.close()
    tcpstreams = sorted(completed)
    number_of_streams = len(tcpstreams)
    window["-tcpstreams-"].update(values=[])
    window["-tcpstreams-"].update(values=tcpstreams)

    if logdecodedtls == True:
        http2streams = []
        cap2 = pyshark.FileCapture(tcpstreamfilename, display_filter="http2.streamid",keep_packets=True)
        for pkt in cap2:
            http2_stream_id = str(pkt.http2._all_fields.get('http2.streamid', "")).strip()
            if http2_stream_id.isdigit() and http2_stream_id not in http2streams:
                http2streams.append(http2_stream_id)
        cap2.close()
        window['-http2streams-'].update(values=http2streams)
    sg.popup_quick_message(f"{number_of_streams} TCP streams, {len(http2streams)} HTTP2 streams",
                           background_color="#087E8B", text_color="white", auto_close_duration=2)

def show_http2_stream(window, streamno):         #Show the selected hhp2 stream in a new window
    global SSLLOGFILEPATH
    tcpstreamfilename = ".\\temp\\tcpstreamread.pcap"
    cap3 = pyshark.FileCapture(tcpstreamfilename, display_filter = f'http2.streamid eq {int(streamno)}', override_prefs={'ssl.keylog_file': SSLLOGFILEPATH})
    dat = ""
    decode_hex = codecs.getdecoder("hex_codec")
    http_payload = bytes()
    for pkt in cap3:
        try:
            payload = pkt.tcp.payload
            http_payload += codecs.decode(payload.replace(":", ""), "hex")
        except Exception:
            pass

        if ("DATA" not in str(pkt.http2.stream)):
            http2headerdat = ''
            rawvallengthpassed = False
            for field, val in pkt.http2._all_fields.items():
                if rawvallengthpassed == False:
                    if field == 'http2.header.name.length':
                        rawvallengthpassed = True
                else:
                    http2headerdat += str(field.split(".")[-1]) + " : " + str(val) + " \n"
            dat += "\n" + http2headerdat

    if len(http_payload):
        http_headers = get_http_headers(http_payload)

        if http_headers is not None:
            object_found, object_type = extract_object(http_headers, http_payload)

            if object_found is not None and object_type is not None:
                dat += (object_type + b"\n" + object_found).decode("utf-8", errors="replace") + "\n"

    cap3.close()
    if dat.strip() == "":
        sg.PopupAutoClose("No data")
    else:
        show_http2_stream_openwin(dat)
    pass

def show_tcpstream(window, streamno):  #pyshark filter tcp steams and check if it's decodable by cross checking with ssl log file
    global SSLLOGFILEPATH
    tcpstreamfilename = ".\\temp\\tcpstreamread.pcap"
    streamnumber = streamno
    cap = pyshark.FileCapture(
        tcpstreamfilename,
        display_filter = 'tcp.stream eq %d' % streamnumber,
        override_prefs={'ssl.keylog_file': SSLLOGFILEPATH}
    )

    dat = b""
    decode_hex = codecs.getdecoder("hex_codec")
    for pkt in cap:
        try:
            payload = pkt.tcp.payload
            encryptedapplicationdata_hex = "".join(payload.split(":")[0:len(payload.split(":"))])
            encryptedapplicationdata_hex_decoded = decode_hex(encryptedapplicationdata_hex)[0]
            dat += encryptedapplicationdata_hex_decoded
        except Exception as ex:
            print(ex)

    formatteddat = str(dat, "ascii", "replace")

    cap.close()
    if formatteddat.strip() == "":
        sg.PopupAutoClose("No data")
    else:
        show_tcp_stream_openwin(formatteddat)


# ---------------- In-app security alert popup ----------------
# A small SNDS window (not a Windows notification) that stays on top, does not
# freeze the main window, and updates itself if more alerts come in.
ALERT_POPUP_SECONDS = 8
alert_popup = None
alert_popup_shown_at = 0
alert_popup_count = 0


def show_alert_popup(message):
    global alert_popup, alert_popup_shown_at, alert_popup_count
    lines = str(message).splitlines() or [""]
    title_line = lines[0]
    details = "\n".join(lines[1:])
    alert_popup_shown_at = time.time()

    if alert_popup is not None:
        alert_popup_count += 1
        alert_popup["-popup-title-"].update(value=title_line)
        alert_popup["-popup-msg-"].update(value=details)
        alert_popup["-popup-count-"].update(
            value=f"{time.strftime('%H:%M:%S')}   ({alert_popup_count} alerts - see SECURITY ALERTS list)"
        )
        return

    alert_popup_count = 1
    popup_layout = [
        [sg.Text("⚠  SUSPICIOUS PACKET DETECTED", font=("Segoe UI", 14, "bold"),
                 text_color="#F87171", background_color="#1F0A0A")],
        [sg.Text(title_line, key="-popup-title-", font=("Segoe UI", 11, "bold"),
                 text_color="#FBBF24", background_color="#1F0A0A", size=(60, 1))],
        [sg.Text(details, key="-popup-msg-", font=("Consolas", 9),
                 text_color="#E5E7EB", background_color="#1F0A0A", size=(70, 3))],
        [sg.Text(time.strftime("%H:%M:%S"), key="-popup-count-",
                 text_color="#94A3B8", background_color="#1F0A0A", size=(60, 1))],
        [sg.Button("VIEW ALERTS", key="-popup-view-", button_color=("white", "#087E8B")),
         sg.Button("DISMISS", key="-popup-close-", button_color=("white", "#7F1D1D"))],
    ]
    alert_popup = sg.Window(
        "SNDS - SECURITY ALERT", popup_layout,
        keep_on_top=True, finalize=True, background_color="#1F0A0A",
        alpha_channel=0
    )
    # bottom-right corner of the main window, but always fully on the screen
    try:
        alert_popup.TKroot.update_idletasks()
        popup_w, popup_h = alert_popup.current_size_accurate()
        screen_w, screen_h = sg.Window.get_screen_size()
        main_x, main_y = window.current_location()
        main_w, main_h = window.current_size_accurate()
        x = min(main_x + main_w, screen_w) - popup_w - 30
        y = min(main_y + main_h, screen_h) - popup_h - 90
        alert_popup.move(max(0, x), max(0, y))
    except Exception:
        pass
    alert_popup.set_alpha(1)


def close_alert_popup():
    global alert_popup
    if alert_popup is not None:
        alert_popup.close()
        alert_popup = None


def show_newest(listbox_key, rows, packets):
    """Show only the newest MAX_DISPLAY_ROWS rows; follow new rows if the
    user is at the bottom, otherwise keep the user's scroll position."""
    signature = (len(rows), rows[-1] if rows else None, rows[0] if rows else None)
    if displayed_signature.get(listbox_key) == signature:
        return                      # nothing new in this list
    displayed_signature[listbox_key] = signature

    element = window[listbox_key]
    widget = element.Widget
    first, last = widget.yview()
    at_bottom = last >= 0.999
    selected = widget.curselection()
    # one Tk call for all rows (much faster than adding them one by one)
    widget.delete(0, "end")
    if rows:
        widget.insert("end", *rows)
    element.Values = rows
    if at_bottom:
        widget.yview_moveto(1.0)
    else:
        widget.yview_moveto(first)
        for index in selected:      # keep the user's selection while reading
            widget.selection_set(index)
    displayed_packets[listbox_key] = packets


displayed_packets = {"-pkts-": [], "-pktsall-": [], "-ML-": []}
displayed_signature = {}
last_refresh = 0
last_drawn_version = -1


def refresh_dashboard(force=False):
    global last_refresh, last_drawn_version
    now = time.time()
    if not force and (now - last_refresh < GUI_REFRESH_SECONDS or stats["version"] == last_drawn_version):
        return
    last_refresh = now
    last_drawn_version = stats["version"]

    with data_lock:
        n = MAX_DISPLAY_ROWS
        alert_rows, alert_pkts = suspiciouspackets[-n:], suspacketactual[-n:]
        all_rows, all_pkts = pktsummarylist[-n:], pkt_list[-n:]
        ml_rows, ml_pkts = MLresult[-n:], mlpacketactual[-n:]
        counts = dict(stats)

    show_newest("-pkts-", alert_rows, alert_pkts)
    show_newest("-pktsall-", all_rows, all_pkts)
    show_newest("-ML-", ml_rows, ml_pkts)

    for key, value in (("-total-count-", counts["total"]),
                       ("-alerts-count-", counts["alerts"]),
                       ("-normal-count-", counts["ml_normal"]),
                       ("-ai-flagged-count-", counts["ml_other"])):
        if displayed_signature.get(key) != value:
            displayed_signature[key] = value
            window[key].update(value=str(value))


# ---------------- Start: close the start screen, show the dashboard ----------------
splash_step("Ready", 100)
close_splash()
window.un_hide()
try:
    window.maximize()
except Exception:
    pass
window.bring_to_front()

while True:
    event, values = window.read(timeout=100)

    # capture thread crashed (no Npcap, adapter gone, no permission...)
    if capture_thread_died():
        error_text = next(iter(capture_errors.values()), "The capture stopped unexpectedly.")
        stop_capture()
        sg.popup_error(
            f"Capture stopped:\n{error_text}\n\n"
            "Check that Npcap is installed and run SNDS as Administrator.",
            title="SNDS - Capture Error"
        )

    # handle the alert popup (if it is open)
    if alert_popup is not None:
        popup_event, _ = alert_popup.read(timeout=0)
        if popup_event in (sg.WIN_CLOSED, "-popup-close-"):
            close_alert_popup()
        elif popup_event == "-popup-view-":
            close_alert_popup()
            window.bring_to_front()
            window["-pkts-"].Widget.yview_moveto(1.0)
        elif time.time() - alert_popup_shown_at > ALERT_POPUP_SECONDS:
            close_alert_popup()

    # redraw the lists and counters (only twice a second, only if something changed)
    if event not in (None, "Exit"):
        refresh_dashboard()

    if event in (None, "Exit"):
        close_alert_popup()
        stop_capture()
        break

    if event == "-startcap-":
        if not capture_running:
            with data_lock:
                MLresult.clear()
                suspiciouspackets.clear()
                suspacketactual.clear()
                pktsummarylist.clear()
                sus_readablepayloads.clear()
                pkt_list.clear()
                mlpacketactual.clear()
                reported_alerts.clear()
                for key in stats:
                    stats[key] = 0
            window["-alert-banner-"].update(value="")
            window["-payloaddecoded-"].update(value="")
            displayed_signature.clear()
            refresh_dashboard(force=True)

            start_capture()

    elif event == "-stopcap-":
        stop_capture()

        refresh_dashboard(force=True)

    elif event == "-refreshrules-":
        try:
            loaded_rules, bad_rules = process_rules(readrules())
            message = f"Rules refreshed: {loaded_rules} active rules."
            if bad_rules:
                message += "\n\nThese lines have a mistake and were skipped:\n" + "\n".join(bad_rules[:10])
            sg.popup(message, title="SNDS")
        except Exception as exc:
            sg.popup_error(f"Could not refresh rules: {exc}")
    elif event == "-SECURITY-ALERT-":
        alert_message = str(values["-SECURITY-ALERT-"])
        alert_text = " | ".join(alert_message.splitlines()[:2])
        window["-alert-banner-"].update(
            value=f"⚠ {time.strftime('%H:%M:%S')}  {alert_text}"
        )
        show_alert_popup(alert_message)
    elif event in ("-pkts-", "-ML-", "-pktsall-"):
        selected = window[event].get_indexes()

        if selected:
            idx = selected[0]
            source_packets = displayed_packets[event]   # exactly the rows on screen

            if idx < len(source_packets):
                packet = source_packets[idx]

                payload = (
                    packet[Raw].load.decode("utf-8", errors="replace")
                    if packet.haslayer(Raw) else ""
                )

                window["-payloaddecoded-"].update(
                    value=f"{packet.show(dump=True)}\n\nPayload:\n{payload}"
                )

    elif event == "-openlog-":
        if os.path.exists(ALERT_LOG_PATH):
            os.startfile(os.path.abspath(ALERT_LOG_PATH))
        else:
            sg.popup("No alerts have been logged yet.")

    elif event == "-savepcap-":
        try:
            os.makedirs("savedpcap", exist_ok=True)

            packets_to_save = snapshot_packets()
            with data_lock:
                alert_packets = list(suspacketactual)
            if packets_to_save:
                stamp = time.strftime("%Y%m%d_%H%M%S")
                alerts_file = os.path.join("savedpcap", f"alerts_{stamp}.pcap")
                all_file = os.path.join("savedpcap", f"capture_{stamp}.pcap")
                scp.wrpcap(all_file, packets_to_save)
                message = f"Saved {len(packets_to_save)} packets to:\n{all_file}"
                if alert_packets:
                    scp.wrpcap(alerts_file, alert_packets)
                    message += f"\n\nSaved {len(alert_packets)} alert packets to:\n{alerts_file}"
                sg.popup(message, title="SNDS")
            else:
                sg.popup("No packets to save yet.", title="SNDS")

        except Exception as exc:
            sg.popup_error(f"Could not save capture: {exc}")

    elif event == "-showtcpstreamsbtn-":
        try:
            load_tcp_streams(window)
        except Exception as exc:
            sg.popup_error(f"Could not load TCP streams: {exc}")

    elif event == "-tcpstreams-" and values.get("-tcpstreams-"):
        try:
            show_tcpstream(window, int(values["-tcpstreams-"][0]))
        except Exception as exc:
            sg.popup_error(f"Could not open TCP stream: {exc}")

    elif event == "-http2streams-" and values.get("-http2streams-"):
        try:
            show_http2_stream(window, int(values["-http2streams-"][0]))
        except Exception as exc:
            sg.popup_error(f"Could not open HTTP/2 stream: {exc}")

    elif event == "-showhttpstreamsbtn-":
        try:
            httpobjectindexes, httpobjectactuals, httpobjecttypes = read_http()
            window["-httpobjects-"].update(values=httpobjectindexes)
            if not httpobjectindexes:
                sg.popup_quick_message("No HTTP objects found (only plain HTTP on port 80/8080 can be read)",
                                       background_color="#087E8B", text_color="white", auto_close_duration=3)
        except Exception as exc:
            sg.popup_error(f"Could not load HTTP objects: {exc}")

    elif event == "-httpobjects-" and values.get("-httpobjects-"):
        idx = window["-httpobjects-"].get_indexes()

        if idx and idx[0] < len(httpobjectactuals):
            i = idx[0]
            data = httpobjecttypes[i] + b"\n" + httpobjectactuals[i][:900]

            show_http2_stream_openwin(
                data.decode("utf-8", errors="replace")
            )

window.close()

