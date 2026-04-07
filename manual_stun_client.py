import socket
import struct
import os
import threading
import time
from datetime import datetime
import tkinter as tk
from tkinter import simpledialog

# ==========================================
# GLOBAL CONFIGURATION & VARIABLES
# ==========================================
# Soroush+ STUN servers (working in Iran) with custom port 1400
STUN_SERVERS = ["185.60.137.146", "185.60.137.147", "185.60.137.148"] # List of STUN servers to bypass NAT
STUN_PORT = 1400 # The specific port used by the custom STUN servers above

LOCAL_PORT = 54321 # The local port your machine will use to bind the socket. You can change this if port 54321 is already in use by another application.

# --- Internal System Variables (DO NOT CHANGE) ---
TARGET_ADDR = None               # Stores the peer's IP and Port after user input
RUNNING = True                   # Flag to keep background threads running
CONNECTION_ESTABLISHED = False   # Tracks if P2P connection is successful
TRACEROUTE_DONE = False          # Ensures ICMP traceroute only runs once
RECEIVED_PACKETS = 0             # Counter for received P2P packets

LAST_RESPONSE_TIME = time.time() # Tracks the last successful STUN keep-alive response
MAGIC_COOKIE = 0x2112A442        # Standard STUN protocol Magic Cookie (RFC 5389)

INITIAL_EXT_IP = None            # Stores your original public IP for NAT change detection
INITIAL_EXT_PORT = None          # Stores your original public Port for NAT change detection

# ==========================================
# TIMESTAMP HELPER
# ==========================================
def get_timestamp():
    """Returns formatted timestamp: [YYYY-MM-DD HH:MM:SS.ms]"""
    now = datetime.now()
    return now.strftime('[%Y-%m-%d %H:%M:%S') + f'.{now.microsecond // 1000:03d}]'

# ==========================================
# CORE STUN PACKET GENERATOR
# ==========================================
def generate_stun_request():
    tran_id = os.urandom(12)
    packet = struct.pack('!HHI', 0x0001, 0x0000, MAGIC_COOKIE) + tran_id
    return packet

# ==========================================
# EXTRACT EXTERNAL IP/PORT (RUNS ONLY ONCE)
# ==========================================
def get_my_info_custom(sock):
    print(f"{get_timestamp()} [*] Contacting Soroush+ STUN servers to get External IP & Port...")
    
    for host in STUN_SERVERS:
        packet = generate_stun_request()
        try:
            sock.sendto(packet, (host, STUN_PORT))
            sock.settimeout(3.0) 
            data, _ = sock.recvfrom(2048)
            sock.settimeout(None) 
            
            if data[0:2] == b'\x01\x01':
                msg_len = struct.unpack('!H', data[2:4])[0]
                pos = 20
                while pos < 20 + msg_len:
                    attr_type, attr_len = struct.unpack('!HH', data[pos:pos+4])
                    if attr_type == 0x0020:
                        attr_data = data[pos+4 : pos+4+attr_len]
                        x_port = struct.unpack('!H', attr_data[2:4])[0] ^ (MAGIC_COOKIE >> 16)
                        x_ip = socket.inet_ntoa(struct.pack('!I', struct.unpack('!I', attr_data[4:8])[0] ^ MAGIC_COOKIE))
                        
                        print("\n==============================================")
                        print(f" [!] YOUR EXTERNAL INFO (SHARE WITH FRIEND):")
                        print(f"      IP   : {x_ip}")
                        print(f"      PORT : {x_port}")
                        print("==============================================\n")
                        return x_ip, x_port
                    pos += 4 + attr_len
        except Exception as e:
            print(f"{get_timestamp()} [-] Failed to get info from {host}: {e}")
            continue
            
    print(f"\n{get_timestamp()} [!] FATAL ERROR: Could not extract External IP/Port from any STUN server.")
    return None, None

# ==========================================
# VERIFY EXTERNAL IP ON WARNING
# ==========================================
def verify_external_ip(sock):
    global INITIAL_EXT_IP, INITIAL_EXT_PORT, RUNNING
    
    for host in STUN_SERVERS:
        packet = generate_stun_request()
        try:
            sock.sendto(packet, (host, STUN_PORT))
            sock.settimeout(2.0)
            data, _ = sock.recvfrom(2048)
            sock.settimeout(None)
            
            if data[0:2] == b'\x01\x01':
                msg_len = struct.unpack('!H', data[2:4])[0]
                pos = 20
                while pos < 20 + msg_len:
                    attr_type, attr_len = struct.unpack('!HH', data[pos:pos+4])
                    if attr_type == 0x0020:
                        attr_data = data[pos+4 : pos+4+attr_len]
                        x_port = struct.unpack('!H', attr_data[2:4])[0] ^ (MAGIC_COOKIE >> 16)
                        x_ip = socket.inet_ntoa(struct.pack('!I', struct.unpack('!I', attr_data[4:8])[0] ^ MAGIC_COOKIE))
                        
                        if x_ip == INITIAL_EXT_IP and x_port == INITIAL_EXT_PORT:
                            print(f"{get_timestamp()} [LIVE] [VERIFIED] IP/Port check passed! Still unchanged ({x_ip}:{x_port}).")
                        else:
                            print(f"\n{get_timestamp()} [!] CRITICAL ERROR: External IP/Port changed! Expected {INITIAL_EXT_IP}:{INITIAL_EXT_PORT}, got {x_ip}:{x_port}.")
                            print(f"{get_timestamp()} [!] Stopping application to prevent connection issues.\n")
                            RUNNING = False
                            os._exit(1)
                        return
                    pos += 4 + attr_len
        except Exception:
            sock.settimeout(None)
            continue
            
    print(f"{get_timestamp()} [!] WARNING: Could not verify IP with any STUN server during re-check.")

# ==========================================
# ICMP CHECKSUM HELPER
# ==========================================
def calculate_icmp_checksum(source_string):
    """Calculates standard Internet Checksum required for ICMP packets"""
    sum = 0
    count_to = (len(source_string) // 2) * 2
    count = 0
    while count < count_to:
        this_val = source_string[count + 1] * 256 + source_string[count]
        sum = sum + this_val
        sum = sum & 0xffffffff
        count = count + 2
    if count_to < len(source_string):
        sum = sum + source_string[len(source_string) - 1]
        sum = sum & 0xffffffff
    sum = (sum >> 16) + (sum & 0xffff)
    sum = sum + (sum >> 16)
    answer = ~sum
    answer = answer & 0xffff
    answer = answer >> 8 | (answer << 8 & 0xff00)
    return answer

# ==========================================
# THREAD 3: ICMP TRACEROUTE (WINDOWS MODE)
# ==========================================
def icmp_traceroute(target_ip):
    """Third thread: Runs ICMP Traceroute (similar to Windows tracert) to bypass UDP NAT dropping"""
    print(f"\n{get_timestamp()} [>] Starting ICMP Traceroute to {target_ip} (Windows Mode)...\n")
    
    try:
        icmp_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        icmp_sock.settimeout(2.0)
    except PermissionError:
        print(f"\n{get_timestamp()} [!] ERROR: Traceroute requires Administrator/Root privileges.")
        print(f"{get_timestamp()} [!] Please run the script as Administrator to see the nodes.\n")
        return

    my_id = os.getpid() & 0xFFFF
    max_hops = 30
    
    for ttl in range(1, max_hops + 1):
        icmp_sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
        
        # Build ICMP Echo Request Header (Type=8, Code=0, Checksum=0)
        header = struct.pack("bbHHh", 8, 0, 0, my_id, ttl)
        data = b"TRACE_PROBE"
        
        # Calculate Checksum and repack the header
        chk = calculate_icmp_checksum(header + data)
        header = struct.pack("bbHHh", 8, 0, socket.htons(chk), my_id, ttl)
        packet = header + data
        
        try:
            icmp_sock.sendto(packet, (target_ip, 0))
            recv_data, addr = icmp_sock.recvfrom(1024)
            router_ip = addr[0]
            
            print(f"{get_timestamp()} Hop {ttl:02d}: {router_ip}")
            
            if router_ip == target_ip:
                print(f"\n{get_timestamp()} [>] Traceroute Complete! Target Reached.\n")
                break
        except socket.timeout:
            print(f"{get_timestamp()} Hop {ttl:02d}: * * * (Request timed out)")
        except Exception as e:
            print(f"{get_timestamp()} Hop {ttl:02d}: Error ({e})")

    icmp_sock.close()

# ==========================================
# THREAD 2: AUTO SENDER (Keep-Alive & P2P)
# ==========================================
def auto_sender(sock):
    global TARGET_ADDR, RUNNING, LAST_RESPONSE_TIME
    keep_alive_addr = (STUN_SERVERS[0], STUN_PORT)

    while RUNNING:
        if TARGET_ADDR:
            try:
                msg = f"PING_IRAN_{datetime.now().strftime('%H:%M:%S')}"
                sock.sendto(msg.encode(), TARGET_ADDR)
            except: 
                pass
            time.sleep(1) 
            
        else:
            try:
                stun_packet = generate_stun_request()
                sock.sendto(stun_packet, keep_alive_addr)
                print(f"{get_timestamp()} [LIVE] [Keep-Alive] Sent STUN Request to {keep_alive_addr[0]}")
                
                if time.time() - LAST_RESPONSE_TIME > 3.0:
                    print(f"{get_timestamp()} [!] WARNING: Missing STUN response! NAT mapped port might close. Verifying IP...")
                    verify_external_ip(sock)
                    LAST_RESPONSE_TIME = time.time() 
                    
            except Exception as e: 
                print(f"{get_timestamp()} [!] Keep-alive send error: {e}")
                
            time.sleep(1) 

# ==========================================
# THREAD 1: RECEIVER (Handles Responses & P2P Data)
# ==========================================
def receiver_loop(sock):
    global RUNNING, RECEIVED_PACKETS, TRACEROUTE_DONE, TARGET_ADDR, LAST_RESPONSE_TIME
    
    while RUNNING:
        try:
            data, addr = sock.recvfrom(2048)
            
            if addr[0] in STUN_SERVERS:
                LAST_RESPONSE_TIME = time.time()
                print(f"{get_timestamp()} [LIVE] [Keep-Alive] Success! STUN Response received from {addr[0]}. NAT port is open & active.")
                continue
                
            msg = data.decode(errors='ignore')
            if msg == "TRACE_PROBE" or msg == "KEEP_ALIVE_DUMMY":
                continue
                
            print(f"\n{get_timestamp()} [+] [P2P MSG] Received from {addr}: {msg}\n")
            
            if TARGET_ADDR and addr[0] == TARGET_ADDR[0]:
                RECEIVED_PACKETS += 1
                
                # Trigger ICMP Traceroute after receiving 3 successful P2P packets
                if RECEIVED_PACKETS == 3 and not TRACEROUTE_DONE:
                    TRACEROUTE_DONE = True
                    # Notice we only send TARGET_ADDR[0] (IP) since ICMP doesn't use ports
                    threading.Thread(target=icmp_traceroute, args=(TARGET_ADDR[0],), daemon=True).start()

        except ConnectionResetError:
            pass 
        except Exception as e:
            if RUNNING:
                print(f"{get_timestamp()} [!] Receiver warning (Network drop?): {e}")
                time.sleep(1) 
            else:
                break

# ==========================================
# MAIN ROUTINE (Setup & GUI Input)
# ==========================================
def main():
    global TARGET_ADDR, RUNNING, INITIAL_EXT_IP, INITIAL_EXT_PORT, LAST_RESPONSE_TIME
    
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 64)
    
    try: 
        sock.bind(('0.0.0.0', LOCAL_PORT))
        print(f"{get_timestamp()} [*] Successfully bound local port {LOCAL_PORT}")
    except: 
        sock.bind(('0.0.0.0', 0))
        print(f"{get_timestamp()} [!] Local port in use, bound to random port.")
    
    ext_ip, ext_port = get_my_info_custom(sock)
    if not ext_ip:
        return 
        
    INITIAL_EXT_IP = ext_ip
    INITIAL_EXT_PORT = ext_port
    LAST_RESPONSE_TIME = time.time()
    
    threading.Thread(target=receiver_loop, args=(sock,), daemon=True).start()
    threading.Thread(target=auto_sender, args=(sock,), daemon=True).start()

    root = tk.Tk()
    root.withdraw()
    
    time.sleep(1.0) 
    
    print(f"{get_timestamp()} [*] Waiting for user to input Friend's IP & Port in GUI popup...")
    
    f_ip = simpledialog.askstring("Peer Information", "Enter Friend's Public IP Address:")
    if not f_ip:
        print(f"\n{get_timestamp()} [!] IP input cancelled. Closing application.")
        RUNNING = False
        return
        
    f_port_str = simpledialog.askstring("Peer Information", f"Enter Friend's Port for {f_ip}:")
    if not f_port_str or not f_port_str.isdigit():
        print(f"\n{get_timestamp()} [!] Invalid port input. Closing application.")
        RUNNING = False
        return

    TARGET_ADDR = (f_ip.strip(), int(f_port_str.strip()))
    print("\n==============================================")
    print(f"{get_timestamp()} [>] TARGET ACQUIRED: {TARGET_ADDR[0]}:{TARGET_ADDR[1]}")
    print(f"{get_timestamp()} [>] Switching from Keep-Alive to HOLE-PUNCHING...")
    print("==============================================\n")
    
    try:
        while RUNNING: 
            time.sleep(1)
    except KeyboardInterrupt:
        print(f"\n{get_timestamp()} [!] Program terminated by user.")
        RUNNING = False
        sock.close()

if __name__ == "__main__":
    main()
