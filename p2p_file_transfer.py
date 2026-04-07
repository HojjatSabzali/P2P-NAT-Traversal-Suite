import socket
import stun
import time
import threading
import os
from datetime import datetime
import sys

# ================= USER CONFIGURATION =================
# Set your role: Change to 'SEND' if you are sending a file, or 'RECEIVE' if waiting for a file.
APP_MODE = 'RECEIVE' 

# Absolute path of the file you want to send. (This is ignored if APP_MODE is 'RECEIVE')
FILE_TO_SEND = r"C:\path\to\your\file.ext"  # <--- REPLACE THIS WITH YOUR ACTUAL FILE PATH

# How you want the transfer speed to be displayed in the console ('MB/s' for Megabytes, 'Mbps' for Megabits)
SPEED_UNIT = 'MB/s' 
# ======================================================

# ================= ADVANCED SETTINGS ==================
# Public STUN servers used to discover your External IP and Port.
STUN_SERVERS = [("stun.l.google.com", 19302), ("stun1.l.google.com", 19302), ("stun.stunprotocol.org", 3478)]

# Size of each UDP packet in bytes. 1400 is optimal to prevent network fragmentation and packet loss.
CHUNK_SIZE = 1400

# Number of chunks sent continuously before waiting for an ACK (Acknowledgment) from the receiver. 
# Higher = Faster but needs stable network. Lower = Slower but more reliable.
WINDOW_SIZE = 128

# --- Internal System Variables (DO NOT CHANGE) ---
RUNNING = True                       # Main loop controller
TARGET_ADDR = None                   # Stores the peer's target IP and Port
CONNECTED_EVENT = threading.Event()  # Thread-safe flag to confirm two-way connection

def get_stun_info():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", 0))
    s.settimeout(3)
    _, local_port = s.getsockname()
    try: s.sendto(b"\x00", ("8.8.8.8", 53))
    except: pass
    time.sleep(0.2)
    for host, port in STUN_SERVERS:
        try:
            nat_type, nat_info = stun.get_nat_type(s, "0.0.0.0", local_port, stun_host=host, stun_port=port)
            if nat_info.get("ExternalIP"):
                print(f"\n[!] YOUR PUBLIC INFO:\n    IP: {nat_info.get('ExternalIP')}\n    Port: {nat_info.get('ExternalPort')}\n    NAT: {nat_type}\n")
                s.settimeout(None) 
                return s
        except: pass
    return None

def calculate_speed(bytes_sent, duration):
    if duration <= 0: return 0
    size_mb = bytes_sent / (1024 * 1024)
    return size_mb / duration if SPEED_UNIT == 'MB/s' else (size_mb * 8) / duration

def get_unique_filename(filename):
    """ Generates a unique filename like photo (1).png if file exists """
    base_dir = "Received Files"
    if not os.path.exists(base_dir):
        os.makedirs(base_dir)
    
    full_path = os.path.join(base_dir, filename)
    if not os.path.exists(full_path):
        return full_path
    
    name, extension = os.path.splitext(filename)
    counter = 1
    while os.path.exists(os.path.join(base_dir, f"{name} ({counter}){extension}")):
        counter += 1
    return os.path.join(base_dir, f"{name} ({counter}){extension}")

def hole_punch_thread(sock):
    global TARGET_ADDR, RUNNING
    while RUNNING:
        addr = TARGET_ADDR if TARGET_ADDR else ("8.8.8.8", 53)
        try: sock.sendto(b"CONN_PING", addr)
        except: pass
        time.sleep(2)

def send_file_logic(sock):
    print("[*] Waiting for 'Successfully Connected' message... (Press Ctrl+C to abort)")
    while not CONNECTED_EVENT.is_set():
        if not RUNNING: return
        time.sleep(0.5)

    if not os.path.exists(FILE_TO_SEND):
        print(f"[-] File Error: {FILE_TO_SEND} not found.")
        return

    f_name = os.path.basename(FILE_TO_SEND)
    f_size = os.path.getsize(FILE_TO_SEND)
    total_chunks = (f_size // CHUNK_SIZE) + 1

    # Handshake
    header = f"FILE_START|{f_name}|{f_size}|{total_chunks}"
    sock.sendto(header.encode(), TARGET_ADDR)
    
    start_time = time.time()
    with open(FILE_TO_SEND, "rb") as f:
        current_chunk = 0
        while current_chunk < total_chunks and RUNNING:
            for i in range(WINDOW_SIZE):
                idx = current_chunk + i
                if idx >= total_chunks: break
                f.seek(idx * CHUNK_SIZE)
                packet = idx.to_bytes(4, byteorder='big') + f.read(CHUNK_SIZE)
                sock.sendto(packet, TARGET_ADDR)

            # Strict ACK checking to reach 100%
            try:
                sock.settimeout(1.5)
                ack, _ = sock.recvfrom(1024)
                msg = ack.decode(errors='ignore')
                if msg.startswith("ACK|"):
                    confirmed_idx = int(msg.split("|")[1])
                    current_chunk = confirmed_idx + 1
                    elapsed = time.time() - start_time
                    speed = calculate_speed(current_chunk * CHUNK_SIZE, elapsed)
                    progress = min((current_chunk / total_chunks) * 100, 100.0)
                    print(f"[*] Sending: {progress:.2f}% | Speed: {speed:.2f} {SPEED_UNIT}", end='\r')
            except socket.timeout:
                pass 
            finally: sock.settimeout(None)

    if RUNNING:
        print(f"\n[+] Success: '{f_name}' fully acknowledged and sent!")

def receiver_thread(sock):
    global RUNNING, TARGET_ADDR
    file_buffer, receiving, target_chunks, start_time, name = {}, False, 0, 0, ""
    pings_received = 0

    while RUNNING:
        try:
            sock.settimeout(1.0)
            data, addr = sock.recvfrom(CHUNK_SIZE + 200)
            
            if data == b"CONN_PING":
                pings_received += 1
                if pings_received >= 2 and not CONNECTED_EVENT.is_set():
                    now = datetime.now().strftime("%Y/%m/%d - %I:%M:%S %p")
                    print(f"\nFriend with IP:{addr[0]} and Port:{addr[1]} at {now} is Successfully Connected!")
                    CONNECTED_EVENT.set()
                continue

            if data.startswith(b"FILE_START|"):
                _, name, size, chunks = data.decode().split("|")
                target_chunks, file_buffer, receiving, start_time = int(chunks), {}, True, time.time()
                print(f"\n[*] Incoming File: {name} ({int(size)/(1024*1024):.2f} MB)")
            
            elif receiving and len(data) > 4:
                idx = int.from_bytes(data[:4], byteorder='big')
                file_buffer[idx] = data[4:]
                
                if idx % WINDOW_SIZE == (WINDOW_SIZE - 1) or idx == target_chunks - 1:
                    highest = -1
                    for k in range(target_chunks):
                        if k in file_buffer: highest = k
                        else: break
                    sock.sendto(f"ACK|{highest}".encode(), addr)
                    
                    elapsed = time.time() - start_time
                    speed = calculate_speed(len(file_buffer) * CHUNK_SIZE, elapsed)
                    print(f"[*] Progress: {(len(file_buffer)/target_chunks)*100:.2f}% | Speed: {speed:.2f} {SPEED_UNIT}", end='\r')

                    if highest == target_chunks - 1:
                        save_path = get_unique_filename(name)
                        with open(save_path, "wb") as f:
                            for k in range(target_chunks): f.write(file_buffer[k])
                        print(f"\n[SUCCESS] File saved as '{os.path.basename(save_path)}' in 'Received Files' folder.")
                        receiving = False
        except socket.timeout: continue
        except: break

def main():
    global TARGET_ADDR, RUNNING
    sock = get_stun_info()
    if not sock: return
    
    threading.Thread(target=receiver_thread, args=(sock,), daemon=True).start()
    threading.Thread(target=hole_punch_thread, args=(sock,), daemon=True).start()

    print("--- STEP 1: Exchange IP/Port with Friend ---")
    try:
        f_ip = input("Enter Friend's External IP: ").strip()
        f_port = int(input("Enter Friend's External Port: ").strip())
        TARGET_ADDR = (f_ip, f_port)
        
        if APP_MODE == 'SEND':
            send_file_logic(sock)
        else:
            print(f"[*] Mode: RECEIVE. Waiting for peer at {TARGET_ADDR}...")

        while RUNNING:
            time.sleep(1)
            
    except KeyboardInterrupt:
        print("\n[!] User interrupted.")
    finally:
        RUNNING = False
        sock.close()
        sys.exit()

if __name__ == "__main__":
    main()