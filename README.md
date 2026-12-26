# Python Network Scanner

Sweeps a network for live hosts and detects each one's operating system.
Needs Python 3.10 or later. No extra packages or administrator rights.

Only scan networks you own or have permission to scan.

## Usage

```
python network_scanner.py                              # the /24 network this computer is on
python network_scanner.py 192.168.1.0/24               # a network
python network_scanner.py 192.168.1.10-50 10.0.0.5     # a range and a single address
python network_scanner.py 192.168.1.0/24 -o hosts.csv  # also save as .csv or .json
```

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
2. **OS detection:** checks common ports on each live host and uses the best evidence it finds.

| Confidence | Evidence |
|------------|----------|
| high | Windows version reported over SMB, or an SSH or web server banner that names the OS |
| medium | Ports typical of one system, such as Windows RPC, iPhone sync or printing |
| low | Mostly the ping reply's TTL, which only separates broad families |
| none | The host is up but gives nothing to go on |

The result is a best guess. A port forwarded to another machine shows that machine's OS.

## Tests

```
python -m unittest
```
