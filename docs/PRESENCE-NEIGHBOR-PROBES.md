# Count neighbor-discovery frames in lab captures

Use an existing, approved lab capture to estimate the visible ARP and NDP
traffic during a measurement window. The command reads an uncompressed
PCAP or PCAPNG file of up to 64 MiB and requires TShark.
[TShark manual](https://www.wireshark.org/docs/man-pages/tshark.html)

```bash
python3 scripts/neighbor_probe_summary.py observation.pcap > neighbor-probes.json
```

The report contains separate frame counts for ARP requests and replies,
IPv6 Neighbor Solicitations and Neighbor Advertisements, and ambiguous
decoder rows. An ambiguous row is tallied separately when the decoder finds
multiple or conflicting protocol values in one matched frame. Reports
contain no IPs, MACs, names, or payloads. Keep the original capture private.
[IPv6 Neighbor Discovery message formats](https://www.rfc-editor.org/rfc/rfc4861.html#section-4)

Record the capture time range, vantage point, input hash and TShark version
alongside the counts. Captured requests include traffic from other sources,
and an IPv6 solicitation can be part of duplicate address detection. Treat
these as visible frame counts for that vantage point. Use a scanner-side
counter to measure requests sent specifically by Argowei. Keep this report
alongside the [presence study outputs](PRESENCE-LAB.md).
