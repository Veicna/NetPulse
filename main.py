import socket
import struct
import sys
import time

def mac(b):
    return ':'.join(f'{x:02x}' for x in b)

def ip(b):
    return '.'.join(map(str, b))

try:
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
except PermissionError:
    sys.exit(1)

count = 0

while True:
    try:
        data, _ = s.recvfrom(65535)
        count += 1

        eth = data[:14]
        dst, src, proto = struct.unpack('!6s6sH', eth)
        if socket.htons(proto) != 8:
            continue

        ipd = data[14:]
        ihl = (ipd[0] & 0x0F) * 4
        ttl = ipd[8]
        p = ipd[9]
        sip = ip(ipd[12:16])
        dip = ip(ipd[16:20])

        out = f'[{count}] {sip} -> {dip} TTL={ttl} '

        if p == 6:
            th = ipd[ihl:ihl+20]
            sp, dp, seq, ack, off = struct.unpack('!HHLLH', th[:14])
            flags = off & 0x3F
            fs = []
            if flags & 0x02: fs.append('SYN')
            if flags & 0x10: fs.append('ACK')
            if flags & 0x01: fs.append('FIN')
            if flags & 0x04: fs.append('RST')
            out += f'[TCP] {sp}->{dp} ' + ','.join(fs)

        elif p == 17:
            uh = ipd[ihl:ihl+8]
            sp, dp, ln = struct.unpack('!HHH', uh[:6])
            out += f'[UDP] {sp}->{dp} Len={ln}'

        else:
            out += f'[P{p}]'

        print(out)

    except KeyboardInterrupt:
        break
    except Exception as e:
        print(e)
        time.sleep(0.05)

