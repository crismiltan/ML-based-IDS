#!/bin/sh
# Capture what reaches eth0 and look for anomalies in it.
# Only headers are kept, in three files of 100 MB at most that are reused in turn.
tcpdump -i eth0 -n -U -s 128 -C 100 -W 3 -Z root -w /captures/ids.pcap 2>/captures/tcpdump.log &
exec ml-ids watch /ids/model.joblib /captures
