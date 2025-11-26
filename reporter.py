# reporter.py
# Usage: python3 reporter.py capture_log.csv --out report.html --top 10 --threshold 500


import argparse
import pandas as pd
from collections import Counter
import html


parser = argparse.ArgumentParser()
parser.add_argument('csv', help='capture CSV file')
parser.add_argument('--out', default='report.html', help='output HTML report')
parser.add_argument('--top', type=int, default=10, help='top N talkers')
parser.add_argument('--threshold', type=int, default=500, help='packet count threshold to flag suspicious IPs')
args = parser.parse_args()


# Read CSV
df = pd.read_csv(args.csv, parse_dates=['timestamp'])


report_lines = []
report_lines.append(f"<h1>Network Capture Report</h1>")
report_lines.append(f"<p>Total packets: {len(df):,}</p>")


# Top source IPs
top_src = df['src_ip'].value_counts().head(args.top)
report_lines.append('<h2>Top Source IPs</h2>')
report_lines.append('<ol>')
for ip, cnt in top_src.items():
report_lines.append(f"<li>{html.escape(str(ip))} — {cnt} packets</li>")
report_lines.append('</ol>')


# Protocol breakdown
proto = df['protocol'].value_counts()
report_lines.append('<h2>Protocol Breakdown</h2>')
report_lines.append('<ul>')
for p,c in proto.items():
report_lines.append(f"<li>{html.escape(str(p))}: {c} packets</li>")
report_lines.append('</ul>')


# Packet size stats
report_lines.append('<h2>Packet Size Statistics (bytes)</h2>')
report_lines.append('<ul>')
report_lines.append(f"<li>Min: {df['packet_len'].min()}</li>")
report_lines.append(f"<li>Max: {df['packet_len'].max()}</li>")
report_lines.append(f"<li>Mean: {df['packet_len'].mean():.2f}</li>")
report_lines.append(f"<li>Median: {df['packet_len'].median()}</li>")
report_lines.append('</ul>')


# Flag suspicious source IPs
report_lines.append('<h2>Suspicious Source IPs (by packet count)</h2>')
flags = df['src_ip'].value_counts()[df['src_ip'].value_counts() > args.threshold]
if len(flags) == 0:
report_lines.append('<p>No IPs exceeded the threshold.</p>')
else:
report_lines.append('<ul>')
for ip,cnt in flags.items():
report_lines.append(f"<li>{html.escape(str(ip))}: {cnt} packets</li>")
report_lines.append('</ul>')


# Suspicious ports: uncommon or high-frequency destination ports
report_lines.append('<h2>Top Destination Ports</h2>')
if 'dst_port' in df.columns:
top_ports = df['dst_port'].value_counts().head(20)
report_lines.append('<ol>')
for p,c in top_ports.items():
report_lines.append(f"<li>{p} — {c} packets</li>")
report_lines.append('</ol>')


# Write HTML
with open(args.out, 'w') as f:
f.write('\n'.join(report_lines))


print('Report written to', args.out)
