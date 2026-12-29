# WLF Courier Intercept

Forensics, 100 points

## Challenge

A field unit near a Seattle roadblock recorded fragments of a WLF courier’s last communication. Several copies of the transmissions survived, including messages from earlier sessions and material that arrived out of sequence. Follow the genuine exchange until the courier’s concealed dispatch can be reconstructed.

**Flag format:** `BYPASS_CTF{...}`

Handout: `WLF_Courier_Intercept.pcap`, a capture of fragmented UDP traffic.

## Analysis

After IP fragments are reassembled, the UDP payloads fall into three groups:

- `NOTE` packets: numbered, CRC-protected pieces of a JSON notebook with 17 sealed pages
- `WLCCTRL`: a control record describing the genuine streams, with a start sequence, epoch, calibration pairs and SHA256 for each
- `WLC4` packets: the courier's stream data, two masked bytes at a time

The capture mixes in packets from other epochs and packets with bad checksums. The control record is what separates the genuine exchange from the replays. Decoding its streams gives a token that opens page 1, and each page's answer opens the next:

```
key=SHA256(UTF-8 previous_answer || salt bytes). HMAC-SHA256(key, uint16be(n) || uint32be(counter)) beginning counter 0, concatenate and XOR base64-decoded body; zlib inflate, check SHA256.
```

## Solution

### 1. Reassemble the capture

The script parses the pcap, groups IP fragments by address, protocol and ID, and sorts the reassembled payloads into `notes.json`, `ctrl.json` and `wlc.json`.

```python
import struct,sys,collections,json,zlib
def pkts(fn):
    d=open(fn,'rb').read()
    e='<' if d[:4] in(b'\xd4\xc3\xb2\xa1',b'\x4d\x3c\xb2\xa1') else '>'
    lt=struct.unpack(e+'I',d[20:24])[0];o=24;i=0
    while o<len(d):
        s,u,c,l=struct.unpack(e+'IIII',d[o:o+16]);p=d[o+16:o+16+c];o+=16+c;i+=1
        yield i,s+u/1e6,lt,p
g=collections.OrderedDict()
def ck(b):
    if len(b)&1:b+=b'\0'
    s=sum(struct.unpack('>%dH'%(len(b)//2),b))
    while s>>16:s=(s&65535)+(s>>16)
    return s
for i,t,lt,p in pkts(sys.argv[1]):
    ip=p[14:] if lt==1 else p
    h=(ip[0]&15)*4;tl,id,fo=struct.unpack('>HHH',ip[2:8])
    k=(ip[12:16],ip[16:20],ip[9],id);g.setdefault(k,[]).append((i,t,(fo&8191)*8,fo>>13,ip[8],ck(ip[:h])==65535,ip[h:tl]))
def asm(fr):
    buf={};conf=0
    for f in fr:
        for j,c in enumerate(f[6]):
            if f[2]+j in buf and buf[f[2]+j]!=c:conf+=1
            buf.setdefault(f[2]+j,c)
    n=max(buf)+1;return bytes(buf.get(j,0) for j in range(n)),n-len(buf),conf
out=[]
for k,fr in g.items():
    b,miss,conf=asm(fr);last=any(not f[3]&1 for f in fr)
    ph=k[0]+k[1]+bytes([0,17])+struct.pack('>H',len(b))
    out.append((k,fr,b,miss,conf,last,ck(ph+b)==65535 or b[6:8]==b'\0\0',b[6:8]==b'\0\0'))
n={};w=[];bad=0
for k,fr,b,*_ in out:
    b=b[8:]
    if b[:4]==b'NOTE': n[struct.unpack('>I',b[4:8])[0]]=b[8:-4]; bad+=zlib.crc32(b[:-4])!=struct.unpack('>I',b[-4:])[0]
    elif b[:7]==b"WLCCTRL": ctl=b[8:]
    else: w.append(('.'.join(map(str,k[0])),fr[0][0],fr[0][1],k[3],b.hex()))
s=b''.join(n[i] for i in sorted(n));open('notes.json','wb').write(s);open('ctrl.json','wb').write(ctl);print('badcrc',bad,len(n))
json.dump(w,open('wlc.json','w'))
```

Run it as `python reassemble.py WLF_Courier_Intercept.pcap`.

### 2. Decode the streams

A packet counts only if its stream ID and epoch match the control record and its CRC32 is valid. Positions are taken modulo 65536 because the sequence numbers wrap.

XORing a calibration pair gives a candidate 4-byte mask. The script tries each mask, and each remaining packet choice, until the stream's SHA-256 matches. The decoded streams joined in hex are the token. The second half opens pages with the token and any answers given as arguments, and writes them as `pageN.txt`.

```python
import json,zlib,hashlib,hmac,base64,struct,sys,itertools
raw=open('notes.json','rb').read();N=json.loads(raw);C=json.load(open('ctrl.json'));W=[bytes.fromhex(x[4]) for x in json.load(open('wlc.json'))]
print(hashlib.sha256(raw).hexdigest()==C['notebook_sha256'])
tok=''
for s in C['streams']:
    ms={(int(a,16)^int(b,16)).to_bytes(4,'big') for a,b in s['calibration']}
    d={}
    for w in W:
        _,i,q,e=struct.unpack('>4sBHB',w[:8])
        if i!=s['id'] or e!=s['epoch'] or zlib.crc32(w[:10])!=struct.unpack('>I',w[10:])[0]:continue
        d.setdefault((q-s['start_sequence'])%65536,set()).add(w[8:10])
    ok=None
    for m in ms:
        for c in itertools.product(*(d[k] for k in sorted(d) if k<s['bytes']//2)):
            b=b''.join(c);p=bytes(x^m[j%4] for j,x in enumerate(b))
            if hashlib.sha256(p).hexdigest()==s['sha256']:ok=p
    print(s['id'],len(ms),sorted(d),ok and ok.hex());tok+=ok.hex() if ok else '?'
print(tok)
prev=[tok]+sys.argv[1:]
for a,p in zip(prev,N['pages']):
    n=p['number'];key=hashlib.sha256(a.encode()+bytes.fromhex(N['salt'])).digest();b=base64.b64decode(p['body'])
    ks=b''.join(hmac.new(key,struct.pack('>HI',n,c),'sha256').digest() for c in range(len(b)//32+1))
    try:t=zlib.decompress(bytes(x^y for x,y in zip(b,ks)))
    except Exception as e:print('FAIL',n,e);break
    print(n,len(t),hashlib.sha256(t).hexdigest()==p['sha256']);open('page%d.txt'%n,'wb').write(t)
```

For example, `python s.py "$(cat ans1.txt)" "$(cat ans2.txt)"` opens pages 1 to 3.

### 3. The pages

| Page | Problem | Method |
|---|---|---|
| 1 | Two polynomials given as unordered pairs, nine bad | Berlekamp-Welch on sums and products, then a polynomial square root |
| 2 | Huffman stream, four lost code lengths, two bit bursts | Try all assignments and burst positions against the CRC32 |
| 3 | Polynomial-coded shards, two bad per group | Drop each pair of shards until the rest are consistent, check chunk CRCs |
| 4 | Burrows-Wheeler, move-to-front and run-length blocks, damaged copies | Combine the damaged copies, see below |
| 5 | Seven clocks with gain, bias and step period | Search gain and period, vote on bias, invert each event time |
| 6 | Convolutional code with unknown masks | Score all masks and polarities on known input, then Viterbi |
| 7 | Cheapest hidden-state path | Dynamic programming from the end |
| 8 | Nine damaged copies of each inscription | Intersect candidates from two copies, check CRC32 and edit distance |
| 9 | Cheapest alignment of two sequences | Dynamic programming, lexicographic tie-break |
| 10 | Circular convolution over F257 | Solve for the kernel from the probes, take the most common, invert |
| 11 | Degree-11 polynomial with nine bad shares | Recover x from the position fields, then Berlekamp-Welch |
| 12 | Single 43-label cycle seen k and k+1 steps ahead | Pair the last two probe columns to get the one-step map |
| 13 | Base32 with a permuted alphabet | Learn the alphabet from examples, keep CRC-valid records |
| 14 | Permuted and inverted bit planes, run-length coded | Best source bit and polarity per plane, then rebuild the bytes |
| 15 | Hash-linked records in a binary image | Find valid records, walk back from the trusted terminal digest |
| 16 | Hash-linked fragmented frames | Try CRC-valid fragment combinations, walk back from the terminal digest |

Solvers for three of them follow. The others are described only by the table.

#### Page 4: compressed blocks in damaged copies

Each block is run-length, move-to-front and Burrows-Wheeler coded, and appears in several damaged copies. Decoding single copies was not enough, and neither was a majority vote. What worked was to group similar blocks, list the byte positions where the copies disagree, and try every combination of the observed values until the CRC32 matches.

```python
import json,base64,struct,zlib,collections,hashlib,itertools
J=json.load(open('page4.txt'))['evidence']
card=J[0]['json'];W=J[1]['json']['witnesses']
tab={w['index']:collections.Counter(w['observations']).most_common(1)[0][0] for w in W};T=[tab[i] for i in range(95)]
def ibwt(L,p=0):
    n=len(L);o=sorted(range(n),key=lambda i:(L[i],i));r=[];i=p
    for _ in range(n):i=o[i];r.append(L[i])
    return bytes(r)
def dec(b):
    crc,sz,par=struct.unpack('>IHB',b[:7]);rs=b[7:]
    if len(rs)%2:return None
    m=T[:];L=[]
    for k in range(0,len(rs),2):
        c,i=rs[k],rs[k+1]
        if c==0 or i>=95:return None
        for _ in range(c):ch=m.pop(i);m.insert(0,ch);L.append(ch)
    if len(L)!=sz:return None
    s=ibwt(L);s2=s+s
    for r in range(sz):
        if s2[r+2:r+3]==b'|' and s2[r:r+2].isdigit():
            t=s2[r:r+sz]
            if zlib.crc32(t)==crc:return t,crc,par
F=[(e['name'][-7:-4],base64.b64decode(e['base64'])) for e in J[2:]]
cl=[]
for n,b in F:
    for c in cl:
        if len(c[0][1])==len(b) and sum(x!=y for x,y in zip(c[0][1],b))<=12:c.append((n,b));break
    else:cl.append([(n,b)])
res={}
for c in cl:
    v=[b for _,b in c];pos=[i for i in range(len(v[0])) if len(set(b[i] for b in v))>1]
    opts=[sorted(set(b[i] for b in v)) for i in pos];out=set()
    for combo in itertools.product(*opts):
        m=bytearray(v[0])
        for i,x in zip(pos,combo):m[i]=x
        r=dec(bytes(m))
        if r:out.add(r)
    res[c[0][0]]=out
```

The decoded blocks are then put in order. Each carries the low byte of its parent's CRC, the last must match the terminal CRC, and the whole must match the archive hash:

```python
P={int(t[:2]):(t,c,p) for v in res.values() for t,c,p in v}
assert sorted(P)==list(range(16))
prev=0
for i in range(16):
    t,c,p=P[i];assert p==prev&255,(i,p,prev);prev=c
print(prev==card['terminal_crc32'])
blob=b''.join(P[i][0] for i in range(16))
for name,cand in [('raw',blob),('nl',b'\n'.join(P[i][0] for i in range(16))),('msg',b''.join(P[i][0][3:] for i in range(16)))]:
    print(name,hashlib.sha256(cand).hexdigest()==card['archive_sha256'])
print(b''.join(P[i][0][3:] for i in range(16)).decode())
```

#### Page 6: convolutional code with unknown masks

All 31 masks and both polarities are scored on known input for each output channel. A Viterbi pass with the winners decodes the capture.

```python
import json,zlib
J=json.load(open('page6.txt'))['evidence']
cap=J[0]['json'];tr=J[1]['json']['training']
print(list(tr[0].keys()),len(tr))
def xs(bits):
    h=0;o=[]
    for b in bits:x=(h<<1)|b;o.append(x);h=x&15
    return o
par=lambda v:bin(v).count('1')&1
M=[];Pl=[]
for ch in range(3):
    best=[]
    for m in range(1,32):
        for pol in (0,1):
            err=0
            for t in tr:
                X=xs([int(c) for c in t['input']]);out=t['output']
                err+=sum((par(x&m)^pol)!=int(out[3*i+ch]) for i,x in enumerate(X))
            best.append((err,m,pol))
    best.sort();print(ch,best[:3]);M.append(best[0][1]);Pl.append(best[0][2])
E=[int(c) for c in cap['encoded']];n=len(E)//3;INF=10**9
cost=[0]+[INF]*15;bp=[]
for i in range(n):
    nc=[INF]*16;b=[None]*16;r=E[3*i:3*i+3]
    for s in range(16):
        if cost[s]>=INF:continue
        for bit in (0,1):
            x=(s<<1)|bit;c=cost[s]+sum((par(x&M[k])^Pl[k])!=r[k] for k in range(3))
            if c<nc[x&15]:nc[x&15]=c;b[x&15]=(s,bit)
    cost=nc;bp.append(b)
s=0;bits=[]
for i in range(n-1,-1,-1):p,bit=bp[i][s];bits.append(bit);s=p
bits=bits[::-1];print('cost',cost[0],len(bits),bits[-4:])
bits=bits[:-4];by=bytes(int(''.join(map(str,bits[k:k+8])),2) for k in range(0,len(bits),8))
print(len(by),zlib.crc32(by[:-4])==int.from_bytes(by[-4:],'big'))
print(by[:-4].decode()+'|'+','.join(map(str,M))+'|'+''.join(map(str,Pl)))
```

#### Page 15: hash-linked records

Records start with the marker `9d5352` and carry a truncated SHA-256, a CRC32 and the digest of their parent. Collect every valid one, then walk back from the trusted terminal digest.

```python
import json,base64,zlib,hashlib,struct
d=json.load(open('page15.txt'))['evidence'][0]['json']
im=base64.b64decode(d['image']);mk=bytes.fromhex('9d5352');R={}
i=im.find(mk)
while i>=0:
    b=im[i+3:]
    if len(b)>23:
        L=b[22];body=b[:23+L];dg=b[23+L:39+L];cr=b[39+L:43+L]
        if len(cr)==4 and hashlib.sha256(body).digest()[:16]==dg and zlib.crc32(body+dg)==struct.unpack('>I',cr)[0]:
            R.setdefault(dg,[]).append((struct.unpack('>H',body[:2])[0],body[6:22],body[23:]))
    i=im.find(mk,i+1)
print(len(R))
cur=bytes.fromhex(d['terminal']);ch=[]
while cur!=bytes(16):
    s,p,pl=R[cur][0];ch.append((s,pl));cur=p
ch=ch[::-1];print([s for s,_ in ch])
ans=b''.join(pl for _,pl in ch);print(ans,hashlib.sha256(ans).hexdigest()==d['answer_sha256'])
```

The answer to page 16 opens page 17, which is the flag.

## Flag

```
BYPASS_CTF{7h3_3mp7y_ch4nn3l_r3m41n5}
```
