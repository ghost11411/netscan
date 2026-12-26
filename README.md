# Python Network Scanner

Sweeps a network for live hosts and detects each one's operating system.
Needs Python 3.10 or later. No extra packages or administrator rights.

Only scan networks you own or have permission to scan.

## Usage

```
python network_scanner.py                               # the /24 network this computer is on
python network_scanner.py 192.168.1.0/24                # a network
python network_scanner.py 192.168.1.10-50 10.0.0.5      # a range and a single address
python network_scanner.py -o report.html                # also save a web page, .csv or .json
```

| Option | Ports checked on each live host |
|--------|---------------------------------|
| (none) | 30 common ports |
| `--quick` | 6 ports, and devices aren't asked for their names |
| `--full` | 1-1024 as well as the common ones |
| `--ports 22,80,8000-8100` | only the ones you list |

The web page report can be sorted and searched, and works offline.

### What changed since the last scan

Each scan is compared with the last one of the same addresses. It reports new devices,
devices that left or came back, and changes to addresses, ports and operating systems.
The history stays on this computer in the `history` folder. Use `--no-history` to skip it.

A phone with a randomized MAC address can show up as new if it changes that address.
Sleeping devices can show as "Not seen this time".

### Warnings

Ports that are often a security problem, such as Telnet, are listed after the results.

### Manufacturers

Each device's manufacturer comes from its MAC address. Download the list once, and again
whenever you want newer entries. After that, lookups work offline:

```
python network_scanner.py --update-vendors
```

The list is Wireshark's and is saved as `mac_vendors.txt` next to the program. Phones often
use a made-up MAC address for privacy, shown as `Private (randomized MAC)`. Devices outside
your local network show no MAC address or manufacturer.

## How it works

1. **Sweep:** pings every address, asks for its MAC address (ARP), and tries a few
   common TCP ports, so hosts that block ping still show up.
2. **Names:** asks devices to introduce themselves over mDNS and UPnP, which can give a name and model.
3. **OS detection:** checks common ports on each live host and uses the best evidence it finds.

| Confidence | Evidence |
|------------|----------|
| high | Windows version reported over SMB, or an SSH or web server banner that names the OS |
| medium | Ports typical of one system, such as Windows RPC or iPhone sync, or a manufacturer that makes one kind of device |
| low | A manufacturer that makes many kinds of device, or the ping reply's TTL, which only separates broad families |
| none | The host is up but gives nothing to go on |

The result is a best guess. A port forwarded to another machine shows that machine's OS.

## Tests

```
python -m unittest
```
