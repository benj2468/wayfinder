
import socket,sys
dev,smac,ip,dmac=sys.argv[1:5]
m=bytes.fromhex(smac.replace(':',''));i=socket.inet_aton(ip)
s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW);s.bind((dev,0))
d=bytes.fromhex(dmac.replace(':',''))
for _ in range(3): s.send(d+m+b'\x08\x06'+b'\0\x01\x08\0\x06\x04\0\x02'+m+i+d+socket.inet_aton(sys.argv[5]))

