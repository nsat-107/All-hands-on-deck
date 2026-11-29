#!/system/bin/sh
# usage: netpoll.sh <uid> <outfile>   -- logs the UID's sockets every 0.5 s
U=$1; O=$2
while true; do
  echo "T $(date +%s)"
  cat /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6 2>/dev/null | awk -v u="$U" '$8==u'
  sleep 0.5
done > "$O" 2>/dev/null
