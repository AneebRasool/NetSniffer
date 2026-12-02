# NetSniffer
Netsniffer is a packet sniffer aimed at easing begginer/intermediate computer science and cybersecurity learners into capturing packets. It uses the open source libpcap library, and is written in c++. Net sniffer can be ran on linux to capture traffic which can help debug potential issues and helps you to understand what network activity goes to and from your linux based machines. I am working on this project to showcase my cybersecurity skills and to demonstrate my low level network programming skills using libpcap.


# Capabilities
- Live capture of packets
- Session summary at the end (shows total packets captured + total network data in bytes)
- Save packet sniffer output to a txt file or csv file
- Run with command line arguments (like `./Netsniffer -i eno1 -s savefile.txt`) for more freedom of usage
- Filter packets with `BPF`, ex `tcp port 443`
- Full flags output for tcp packets (like `syn`, `ack`, `ack+push`, etc)
  
Protocols Parsed:
- `Ethernet II`
- `IPv4`
- `TCP`
- `UDP`
- `ICMP`

Ports parsed:
- `Http`
- `Https`
- `Smb`
- ... and many more of common port types!

# How it works
This project uses libpcap, an open source library that can capture network traffic on network interfaces. The packet sniffer is a cybersecurity based project, based mainly on the OSI model, ethernet type II model, TCP/UDP model and IPv4 model. It uses layers 3 to 4 on it.

<img width="541" height="423" alt="image" src="https://github.com/user-attachments/assets/14294c04-8e1a-48a3-962b-3c1fb457933b" />

`Layer 3: Network Layer`: This layer controls the flow/routing of traffic. There are different protocols that route traffic and forward packets, such as `IPV4`, and `IPV6`. This packet sniffer works with the `IPv4` protocol, as other protocols have different protocol headers. `Ipv4` is the most common type of internet protocol used in most devices today. To ensure traffic is IPv4 and not any other protocol, we can parse ethernet frame (layer 2) (0->13 bytes). If the 12th and 13th byte, which shows the ether type (or what protocol it uses, such as IPv4, Ipv6, ARP etc) is `0x0800`, it is Ipv4. Otherwise the packet sniffer will not take capture packets. We also can see the Ip adresses, as well as the source and destination ports (as seen from the Ipv4 header model)


<img width="800" height="600" alt="image" src="https://github.com/user-attachments/assets/3dd0647e-518d-4194-ad95-6690cc9489cc" />

`Layer 4: Transport Layer`: This layer has many protocols that transport packet data accordingly (from the IPv4 standard). For example the UDP protocol is used in video games, to access servers fast by sending a lot of packets sequentially, or TCP. Layer 4 also allows us to see the port types, from the tcp and udp ports such as SSH (port 22), HTTPS (port 443) etc. This is located after the IPv4 header. Note that after the IPv4 header, the port number is shared for BOTH udp and TCP, they are not sequentially stacked.

<img width="474" height="316" alt="image" src="https://github.com/user-attachments/assets/726517a5-a371-4022-bcda-976995ff9df8" />

While libpcap helps to capture packets, it's a very low level library doing the minimum. All packet parsing, handling, additional features etc was done entirely from scratch by me.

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

Total packets captured: 1213
Total network data: 1515846 B
```

# Resources
If you would like to learn more on cybersecurity, check out the models I discussed. If you would like to learn more about how libpcap operates, what each function does etc check out tcpdump's website: `https://www.tcpdump.org/manpages/`. Netsniffer's main.cpp has detailed code comments explaining what each part does as well!


# Limitations
* Capture: NetSniffer captures all Ipv4 based packets only, due to different header types for other protocols. You also must specify an interface, as it has to be specified.
* Interface: NetSniffer can only capture packets through `Ethernet`, so `Wi-Fi` would not capture packets.
* Compatability & Support: This program only supports `Linux` properly (as it has been tested on it), other operating systems like macos and windows would not be able to run my code because of different architectures.
* Other: Netsniffer does not include `options` as part of parsing. 



