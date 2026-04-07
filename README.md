# P2P-NAT-Traversal-Suite

A collection of advanced, serverless networking tools demonstrating direct Peer-to-Peer (P2P) communication, NAT traversal, and reliable data transfer over UDP. Designed entirely in Python, this project bypasses the need for intermediary servers to connect clients behind different NATs.

> **Note:** This project has been fully tested and verified to work successfully on **Python 3.13.8**. It is highly recommended to use this version for optimal compatibility.

## Introduction
Modern networks heavily rely on Network Address Translation (NAT), which naturally blocks incoming connections, making direct P2P communication challenging. This suite proves that with deep understanding of network layers, raw sockets, and protocol structures, direct and fast communication can be established between two peers without relying on cloud relays. 

This repository serves as a technical showcase of advanced networking concepts implemented from scratch.

## Technical Highlights & Features

Instead of relying on heavy frameworks, this project is built close to the metal. Key achievements include:

- **Implemented manual STUN packet crafting (RFC 5389)** without relying on external networking libraries for the core client.
- **Developed a custom ICMP Traceroute** using Raw Sockets to accurately map network nodes and understand NAT dropping behaviors.
- **Built a custom Reliable UDP (RUDP) mechanism** using a Window-based ACK system to ensure 100% accurate file chunk delivery.
- **Multi-threaded architecture** designed to handle STUN keep-alives, user inputs, and incoming P2P data simultaneously without blocking the main execution thread.

## Repository Contents

- `manual_stun_client.py`: An advanced script that manually generates binary STUN requests, extracts external IP/Port mappings, and establishes a direct UDP hole-punching connection. Includes a built-in raw socket ICMP traceroute.
- `p2p_file_transfer.py`: A practical implementation of the hole-punching concept. It allows two peers to transfer files directly to each other using chunking, custom headers, and speed calculation logic.

## Setup & Execution

### Prerequisites
- **Python 3.13.8** (Recommended)
- Administrator/Root privileges (Required ONLY if you want the Raw Socket ICMP traceroute to function).

### Installation
1. Clone this repository:
~~~bash
git clone https://github.com/HojjatSabzali/P2P-NAT-Traversal-Suite.git
cd P2P-NAT-Traversal-Suite
~~~

2. Install the single required external dependency:
~~~bash
pip install -r requirements.txt
~~~

### Running the Tools
You can run either script directly from your terminal. For example:
~~~bash
python p2p_file_transfer.py
~~~
*Follow the on-screen prompts to exchange your public IP and Port with your peer.*

## Author's Note on Development Methodology
In the spirit of full transparency, please note that parts of the Python codebase were generated and refined with the assistance of **Gemini 3.1 Pro**. My primary role in this academic project was focused on high-level network architecture design, algorithmic logic orchestration (such as the ACK windowing and raw socket implementation), and rigorous packet-level debugging during the execution phases.

## Legal & Security Disclaimer

**1. Educational Purposes Only:**  
This project (`P2P-NAT-Traversal-Suite`) was developed strictly as an educational proof-of-concept to demonstrate network programming, UDP hole punching, NAT traversal techniques, and custom Reliable UDP (RUDP) implementation in Python. 

**2. No Liability:**  
The author(s) provide this software "as is", without warranty of any kind, express or implied. In no event shall the author(s) be held liable for any claim, damages, data loss, or other liability arising from, out of, or in connection with the software or the use or other dealings in the software.

**3. User Responsibility:**  
By using this tool, you agree that you are solely responsible for your own actions. It is the user's responsibility to ensure that their use of this software complies with all applicable local, state, national, and international laws, as well as the terms of service of their Internet Service Provider (ISP) and local network administrators.

**4. Security Warning:**  
While this tool establishes a direct Peer-to-Peer (P2P) connection and bypasses intermediary servers, the current implementation **does not include end-to-end encryption (E2EE)**. Data is transferred via raw UDP packets. Users should not use this tool to transfer highly sensitive or confidential information over public networks without implementing an additional layer of cryptographic security (e.g., AES encryption or TLS over UDP/DTLS).

## License

Copyright © 2026 Hojjat Sabzali

This project is open-source and available under the MIT License.

## Contact

- **Email:** sabzali.hojjat@gmail.com
- **LinkedIn:** https://www.linkedin.com/in/hojjat-sabzali
- **GitHub:** https://github.com/HojjatSabzali/
