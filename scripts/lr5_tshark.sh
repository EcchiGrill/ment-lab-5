#!/usr/bin/env bash
set -euo pipefail
P=${1:-lr5_v15.pcap}
export TZ=UTC
T="tshark -r $P"
NET="10.55.58.0/24"; WEB=10.55.58.10; SCN=10.55.58.164
FLOOD="http.request && ip.dst==$WEB && !(ip.src==$NET)"

echo "### 1. Цілісність і загальні відомості"
sha256sum "$P"; grep "$(basename "$P")" SHA256SUMS 2>/dev/null || true
capinfos -c -u -a -e "$P"

echo "### 2. Ієрархія протоколів, кінцеві вузли, розмови"
$T -q -z io,phs
$T -q -z endpoints,ip
$T -q -z conv,ip | head -30
echo "-- MAC-адреса, через яку йде трафік на зовнішні адреси:"
$T -Y "ip && !(ip.dst==$NET)" -T fields -e eth.dst | sort | uniq -c
echo "-- хто відповідає на DNS і куди пересилає:"
$T -Y "dns" -T fields -e ip.src -e ip.dst -e dns.flags.response | sort | uniq -c | sort -rn | head

echo "### 3. Базова лінія: пакети за 10 с, нові TCP-з'єднання легітимних клієнтів за хвилину"
$T -q -z io,stat,10
$T -q -z io,stat,60,"tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==$WEB && ip.src==$NET && ip.src!=$SCN"

echo "### 4. Розвідка: ARP-запити за відправником, відповіді сканеру, ICMP"
$T -Y "arp.opcode==1" -T fields -e arp.src.proto_ipv4 | sort | uniq -c | sort -rn
$T -Y "arp.opcode==1 && arp.src.proto_ipv4==$SCN" -T fields -e frame.time | sed -n '1p;$p'
$T -Y "arp.opcode==2 && arp.dst.proto_ipv4==$SCN" -T fields -e arp.src.proto_ipv4 | paste -sd' '
$T -Y "icmp" -T fields -e frame.time -e ip.src -e ip.dst -e icmp.type

echo "### 5. Сканування: кількість SYN без ACK за джерелом, відкриті/закриті порти"
$T -Y "tcp.flags.syn==1 && tcp.flags.ack==0" -T fields -e ip.src | sort | uniq -c | sort -rn | head
$T -Y "ip.addr==$SCN && tcp" -T fields -e frame.time | sed -n '1p;$p'
$T -Y "tcp.flags.syn==1 && tcp.flags.ack==1 && ip.src==$WEB && ip.dst==$SCN" -T fields -e tcp.srcport | paste -sd' '
$T -Y "tcp.flags.reset==1 && ip.src==$WEB && ip.dst==$SCN" | wc -l
$T -Y "ip.addr==$SCN && (tcp.port==22 || tcp.port==25 || tcp.port==80)" -T fields \
   -e frame.time -e ip.src -e tcp.srcport -e tcp.dstport -e tcp.flags.str -e tcp.window_size_value

echo "### 6. DoS: інтенсивність HTTP-запитів з-поза мережі за 1 с, межі, джерела"
$T -q -z io,stat,1,"$FLOOD" | awk -F'|' '/<>/ && $3+0>0'
$T -Y "$FLOOD" -T fields -e frame.time | sed -n '1p;$p'
$T -Y "$FLOOD" -T fields -e ip.src | sort | uniq -c | sort -rn
echo "-- SYN vs SYN-ACK для зовнішніх джерел:"
$T -Y "tcp.flags.syn==1 && tcp.flags.ack==0 && !(ip.src==$NET)" | wc -l
$T -Y "tcp.flags.syn==1 && tcp.flags.ack==1 && !(ip.dst==$NET)" | wc -l

echo "### 7. Вплив: коди відповіді й час відповіді легітимним клієнтам"
$T -Y "http.response && ip.src==$WEB && ip.dst==$NET" -T fields -e http.response.code | sort | uniq -c
$T -Y "tcp.analysis.retransmission" | wc -l
$T -q -z io,stat,10,"AVG(http.time)http.time && ip.dst==$NET && ip.src==$WEB"
