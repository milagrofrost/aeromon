import socket, sys
def tlv(t, v):
    n=len(v); l=bytes([n]) if n<128 else (bytes([0x81,n]) if n<256 else bytes([0x82,n>>8,n&255]))
    return bytes([t])+l+v
def enc_oid(s):
    p=[int(x) for x in s.split('.')]; b=bytes([40*p[0]+p[1]])
    for x in p[2:]:
        e=[x&0x7f]; x>>=7
        while x: e.insert(0,(x&0x7f)|0x80); x>>=7
        b+=bytes(e)
    return tlv(6,b)
def rd(d,i):
    t=d[i]; l=d[i+1]; i+=2
    if l&0x80:
        n=l&0x7f; l=int.from_bytes(d[i:i+n],'big'); i+=n
    return t,d[i:i+l],i+l
def dec_oid(b):
    out=[b[0]//40,b[0]%40]; v=0
    for c in b[1:]:
        v=(v<<7)|(c&0x7f)
        if not c&0x80: out.append(v); v=0
    return '.'.join(map(str,out))
def val(t,v):
    if t==4:
        if v and all(32<=c<127 for c in v): return 'STRING: '+v.decode()
        return 'HEX: '+v.hex(':') if v else 'STRING: '
    if t==6: return 'OID: '+dec_oid(v)
    if t==0x40: return 'IP: '+'.'.join(map(str,v))
    if t in (2,): return 'INT: '+str(int.from_bytes(v,'big',signed=True))
    if t in (0x41,0x42,0x43,0x46): return {0x41:'Counter32',0x42:'Gauge32',0x43:'Ticks',0x46:'Counter64'}[t]+': '+str(int.from_bytes(v,'big'))
    return 'T%02x: %s'%(t,v.hex())
def bulk(s,ip,comm,o,rid):
    vb=tlv(0x30, tlv(0x30, enc_oid(o)+b'\x05\x00'))
    pdu=tlv(0xa5, tlv(2,rid.to_bytes(4,'big'))+tlv(2,b'\x00')+tlv(2,b'\x19')+vb)
    s.sendto(tlv(0x30, tlv(2,b'\x01')+tlv(4,comm.encode())+pdu),(ip,161))
    d=s.recv(65535)
    _,msg,_=rd(d,0); i=0
    _,_,i=rd(msg,i); _,_,i=rd(msg,i); _,pdu,_=rd(msg,i)
    i=0
    for _ in range(3): _,_,i=rd(pdu,i)
    _,vbl,_=rd(pdu,i); i=0; res=[]
    while i<len(vbl):
        _,vb,i=rd(vbl,i); _,ob,j=rd(vb,0); t,v,_=rd(vb,j); res.append((dec_oid(ob),t,v))
    return res
ip,comm,root=sys.argv[1],sys.argv[2],sys.argv[3]
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(3)
cur=root; rid=1; n=0
while True:
    for a in range(3):
        try: r=bulk(s,ip,comm,cur,rid); break
        except socket.timeout: r=None
    rid+=1
    if not r: break
    done=False
    for o,t,v in r:
        if not o.startswith(root+'.') or t in (0x80,0x81,0x82): done=True; break
        print(o,'=',val(t,v)); n+=1; cur=o
    if done: break
print('# rows',n,file=sys.stderr)
