# throwaway: carry kernel WireGuard's UDP/IPv6 frames without the 48 header bytes.
import socket,struct,sys,select
ET=0x88B6; PORT=51820
def ll(mac): return bytes([0xfe,0x80]+[0]*6+[mac[0]^2,mac[1],mac[2],0xff,0xfe,mac[3],mac[4],mac[5]])
def csum(b):
    if len(b)%2: b+=b'\0'
    s=sum(struct.unpack('!%dH'%(len(b)//2),b))
    while s>>16: s=(s&0xffff)+(s>>16)
    return (~s&0xffff) or 0xffff
def strip(f):
    d,s=f[:6],f[6:12]; ip=f[14:54]; u=f[54:62]
    if f[12:14]!=b'\x86\xdd' or ip[6]!=17 or ip[8:24]!=ll(s) or ip[24:40]!=ll(d) or u[:4]!=struct.pack('!HH',PORT,PORT): return None
    return d+s+struct.pack('!H',ET)+f[62:62+struct.unpack('!H',u[4:6])[0]-8]
def rebuild(f):
    d,s,p=f[:6],f[6:12],f[14:]; n=len(p)+8
    a=ll(s)+ll(d); u=struct.pack('!HHHH',PORT,PORT,n,0)
    c=csum(a+struct.pack('!II',n,17)+u+p)
    return d+s+b'\x86\xdd'+struct.pack('!IHBB',6<<28,n,17,64)+a+struct.pack('!HHHH',PORT,PORT,n,c)+p
def op(i):
    s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(3)); s.bind((i,0)); s.setsockopt(263,1,struct.pack('iHH8s',socket.if_nametoindex(i),1,0,b'')) ; return s
x,y=op(sys.argv[1]),op(sys.argv[2]); print("elide up",flush=True)
while 1:
    for s in select.select([x,y],[],[])[0]:
        f,a=s.recvfrom(4000)
        if a[2]==4: continue
        w=strip(f)
        if w is None: print("other",len(f),f[12:14].hex(),flush=True); continue
        print("full",len(f),"small",len(w),"identical_but_flowlabel",rebuild(w)[18:]==f[18:],flush=True)
        (y if s is x else x).send(rebuild(w))
