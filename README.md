# NetSniffer
Netsniffer is a packet sniffer aimed at easing begginer/intermediate computer science and cybersecurity learners into capturing packets on linux based systems via the command line. It uses the open source libpcap library, and is written in C++. Built to showcase my cybersecurity skills and demonstrate my low level network programming skills. 


# Features
- Live capture of packets
- Session summary at the end (shows total packets captured + total network data in bytes)
- Save packet sniffer output to a `txt` file or `csv` file
- Run with command line arguments (like `./Netsniffer -i eno1 -s savefile.txt`) for more freedom of usage
- Filter packets with `BPF`, ex `tcp port 443`
- Full flags output for tcp packets (like `syn`, `ack`, `ack+push`, etc)
- Many Protocols parsed  (ex `IPv4`, `tcp`, `udp`) as well as ports (ex `ssh`, `https`, `smb`).

# How it works
This project uses libpcap, an open source library that can capture network traffic on network interfaces. The packet sniffer is a cybersecurity based project, based mainly on the `OSI` model, `ethernet type II` model, `TCP`/`UDP` model and `IPv4` model. It uses mainly layers 3 to 4 on it. Starting from `Layer 3` or the `Network Layer`, this layer is responsible for routing and assigning logical addresses (IP), with protocols like `IPv4`, or the less common `IPv6`. The `Transport Layer`, or `Layer 4` has  many protocols that transport packet data accordingly (from the IPv4 standard). For example the UDP protocol is used in video games, to access servers fast by sending a lot of packets sequentially, or TCP, which uses flags and establishes connections.

There are different `headers` that were parsed to gain more information. For example, Bytes 0-13 are the `ethernet frame`, then `Ipv4` Bytes 14-33, then `TCP`/`UDP` both share `source` and `destination port` #, but `Flags` are exclusively used for `TCP`, as `UDP` sends data fast and doesn't need to establish connections (takes too much time). `TCP` is bytes 34-53. This is assuming `IPv4`, and `TCP` have no `options` (which is usually rare for everyday internet traffic.

I mainly leveraged information from `IPv4` which I parsed to display the protocol (includes `TCP` and `UDP`), as well as the `source` and `destination` IP addresses. `TCP` was also used, as with it I parsed and ended up displaying the `source ports` and `destination ports` (used for different purposes, like `port 443` is `HTTPS`), as well as the `flags` such as `syn`, `ack` or `urg` (which tells us the connection states and flow). 

All in all while libpcap helps to capture packets, it's a very low level library doing the minimum. All packet parsing, handling, & additional features was done entirely from scratch from me by knowing the different headers and parsing them all while ensuring no garbage data is displayed (such as knowing there are no flags for UDP data, so filter by protocol 6 or TCP only).				

# DEPENDANCIES
Install libpcap on your target system (where you plan to run this.) Made exclusively for `Linux` based systems.
```bash
 sudo apt install libpcap0.8 libpcap0.8-dev 
```

# Installation
Go to the releases tab, and install the compiled `Netsniffer` file on your target system. Change directory to where the file is located, and run with `./Netsniffer -(any commands)`, all commands are found under the `usage` section. You may need `root` or `admin` access. In that case, you may run it like `sudo ./Netsniffer -(any commands)`. 


# Usage
Once you have the compiled file, use cd to change directory to where you installed the compiled file. You may need root or admin rights on your computer to run this program.

To run:

```bash
 sudo ./Netsniffer
```
You must specify an interface to capture from, using -i [interface]

All commands that you can run with Netsniffer:

* Choose an interface (mandatory): `./Netsniffer -i [interface_name]` Note: MUST BE ETHERNET!
* Set packet # limit: `./Netsniffer -c [count]`
* Save file (.txt or .csv): `./Netsniffer -s [name_of_file.csv]`
* Set filters (via BPF): `./Netsniffer -f [filter]` ex a filter can be `"udp"`, or `"tcp port 443"` in double quotes only.
* List all interfaces: `./Netsniffer -lf` or `-list`

Usage examples:
```bash
sudo ./Netsniffer -i eno1
```
```bash
sudo ./Netsniffer -i eno1 -c 5
```
```bash
sudo ./Netsniffer -i eno1 -s savefile.txt
```
```bash
sudo ./Netsniffer -i eno1 -f "tcp port 22"
```


# Output
```bash
Timestamp       Protocol     Source IP:port -> Destination IP:port         port type            Flags            Packet size
---------------------------------------------------------------------------------------------------------------------------------------
17:33:21.333      TCP        192.168.1.4:22 -> 192.168.1.108:62385             SSH             Ack+Psh             338B
17:33:21.335      UDP        192.168.1.1:8001 -> 234.0.2.7:8001                NA              NA/Unknown          240B
17:38:12.661      TCP        224.174.1.134:8096 -> 192.168.1.108:53535         Jellyfin HTTP   Ack                 1514B
^C

Stopping program...

Total packets captured: 3
Total network data: 2084 B
```

# Resources
If you would like to learn more on cybersecurity, check out the models I discussed. If you would like to learn more about how libpcap operates, what each function does etc check out tcpdump's website: `https://www.tcpdump.org/manpages/`. Netsniffer's main.cpp has detailed code comments explaining what each part does as well!


# Limitations
* Capture: NetSniffer captures all Ipv4 based packets only, due to different header types for other protocols. You also must specify an interface, as it has to be specified.
* Interface: NetSniffer can only capture packets through `Ethernet`, so `Wi-Fi` would not capture packets properly/may have bugs.
* Compatability & Support: This program only supports `Linux` properly (as it has been tested on it), other operating systems like macos and windows would not be able to run my code because of different architectures.
* Other: Netsniffer does not include `options` as part of parsing, interface must be specified manually.



