#!/bin/bash
# Usage: sudo ./run_capture.sh eth0 capture_log.csv
IFACE=$1
OUT=$2
if [ -z "$IFACE" ] || [ -z "$OUT" ]; then
echo "Usage: $0 <interface> <output_csv>"
exit 1
fi


# compile
g++ -std=c++17 sniffer.cpp -lpcap -o sniffer


# run (requires root)
sudo ./sniffer -i "$IFACE" -o "$OUT"
