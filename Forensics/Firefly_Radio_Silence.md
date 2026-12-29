# Firefly Radio Silence

Forensics, 150 points

## Challenge

A radio recovered from an abandoned Firefly shelter still repeats a series of unfamiliar bursts. At first, the recording sounds like nothing more than interference and static, but someone carefully arranged the transmissions before leaving. Several brief signals recur throughout the recording, suggesting that the damaged audio preserves more of the original message than its appearance would suggest.

**Flag format:** `BYPASS_CTF{...}`

Handout: `Firefly_Radio_Silence.wav`, a stereo 16-bit recording with a JSON description and an encrypted blob after the audio.

## Analysis

The challenge has three layers. The outer WAV carries 16 modulated bursts that spell a token. The token decrypts an archive that is another WAV. That one contains touch-tone packets, plus a second archive hidden in the low four bits of its samples. The hidden archive is a chain of records in which each answer decrypts the next.

## Solution

### 1. Outer recording

The JSON says the two channels are a fixed integer 2x2 mix of the signal and interference, and gives the original values for the first 96 frames. A least-squares fit, rounded to integers, recovers the mixing matrix.

The bursts cycle twice through eight modes: FSK, QAM, WALSH, PPM, MULTI, PWM, PSK and CHIRP. For each one the script builds the 16 ideal symbol shapes and picks the nearest. The first four symbols of a burst are training symbols, which fix an affine relabelling mod 16. The decoded nibbles, as hex, are the token.

```python
import numpy as np,json,hashlib,hmac,struct,zlib,sys
raw=open(sys.argv[1],'rb').read()
x=np.frombuffer(raw[44:44+127360],'<i2').reshape(-1,2).astype(float)
c=json.loads(raw[127412:127412+3911]);ct=raw[131332:131332+4924151]
s=c['signal'];cal=np.array(s['calibration'],float)
M=np.linalg.lstsq(cal,x[:len(cal)],rcond=None)[0];print(M)
M=np.round(M);src=(x@np.linalg.inv(M))[:,0]
def T(m,k,n):
    t=np.arange(n)/n;ch=np.floor(16*t).astype(int);p=np.pi;S=np.sin
    return {'FSK':lambda:S(2*p*(k+2)*t),'QAM':lambda:((2*(k//4)-3)*S(10*p*t)+(2*(k%4)-3)*np.cos(10*p*t))/6,
    'WALSH':lambda:np.array([1-2*(bin(k&int(q)).count('1')&1) for q in ch]),'PPM':lambda:(ch==k)*1.,
    'MULTI':lambda:sum((1 if k>>j&1 else -1)*S(2*p*(j+3)*t) for j in range(4))/4,'PWM':lambda:np.where(ch<=k,1,-1),
    'PSK':lambda:S(12*p*t+2*p*k/16),'CHIRP':lambda:S(2*p*(3*t+(k+1)*t*t/2))}[m]()*1600.
out=b''
for b in s['bursts']:
    n=b['symbol_frames'];y=src[b['frames'][0]:b['frames'][1]].reshape(-1,n)
    B=np.array([T(b['mode'],k,n) for k in range(16)])
    D=((y[:,None]-B)**2).mean(2);o=np.sort(D,1);k=D.argmin(1)
    tr=b['training']
    f=[(a,q) for a in range(1,16,2) for q in range(16) if all((a*int(k[i])+q)%16==tr[i] for i in range(4))]
    print(b['number'],b['mode'],len(y),f,'rms',round(o[:,0].max()**.5),'2nd',round(o[:,1].min()**.5))
    a,q=f[0];v=[(a*int(z)+q)%16 for z in k[4:]]
    out+=bytes(v[i]*16+v[i+1] for i in range(0,len(v)-1,2))
tok=out.hex();print(tok)
key=hashlib.sha256(tok.encode()).digest();no=bytes.fromhex(c['archive']['nonce'])
ks=b''.join(hmac.digest(key,no+struct.pack('>I',i),'sha256') for i in range(len(ct)//32+1))[:len(ct)]
pt=(np.frombuffer(ct,'u1')^np.frombuffer(ks,'u1')).tobytes()
r=zlib.decompress(pt);print(len(r),hashlib.sha256(r).hexdigest()==c['archive']['sha256'],r[:64])
open(sys.argv[2],'wb').write(r)
```

Run it as `python solve.py Firefly_Radio_Silence.wav inner.wav`. It compares the decrypted recording with the published SHA-256.

### 2. Inner recording: the packets

The inner file is 8000 Hz stereo with dual-tone symbols from the 16-key touch-tone grid, all shifted to about 0.976 of the nominal frequency. A steady tone near 711 Hz sits on the sum of the channels, and the useful packets are in the difference (left minus right). The gaps between packets were measured beforehand and are listed as constants.

The first segment is a 16-symbol pilot that maps keys to hex digits. Each later segment is a packet with a length field and interleaved Hamming(7,4) codewords, protected by a CRC32. The good packets are grouped by index, six parts are joined, and the result is checked and inflated into the dispatch string that opens the first record.

```python
import itertools,zlib
import numpy as np
d=open('inner.wav','rb').read()
x=np.frombuffer(d[308:308+1685720],'<i2').reshape(-1,2).astype(float)
K='123A456B789CE0FD'
S=x.sum(1)/2;D=(x[:,0]-x[:,1])/2
gaps=[(0,228), (10087, 363), (64219, 315), (118303, 447), (172393, 266), (226428, 425), (280499, 227), (334373, 454), (366949, 440), (421158, 272)]
segs=[(a[0]+a[1],b[0]) for a,b in zip(gaps,gaps[1:])]
B=np.r_[697,770,852,941,1209,1336,1477,1633.]
k=1/.976
def syms(y,a,b,lens):
    a=a+18;p=a;o=[]
    for L in lens:
        L=L*k;s=int(p+L*.15);e=int(p+L*.85);p+=L
        z=y[s:e];t=np.arange(len(z));best=[]
        for c in range(16):
            M=np.concatenate([[np.cos(2*np.pi*q*t/8000),np.sin(2*np.pi*q*t/8000)] for q in(B[c//4]*.976,B[4+c%4]*.976,711)]).T
            Q=np.linalg.qr(M)[0];best.append(((z-Q@(Q.T@z))**2).sum())
        o.append(K[int(np.argmin(best))])
    return ''.join(o),p-b
P={}
for nm,y in(('D',D),):
    pil,_=syms(y,*segs[0],[600]*16);mp={c:'0123456789ABCDEF'[i] for i,c in enumerate(pil)};print(nm,pil)
    for a,b in segs[1:]:
        N=round((b-a-36)/(540*k))
        L=min(([600,480]*N,[480,600]*N),key=lambda L:abs(sum(L[:N])*k-(b-a-36)))[:N]
        raw,err=syms(y,a,b,L);s=''.join(mp.get(c,'?') for c in raw)
        print(N,round(err),s if nm=='D' else raw)
        if nm!='D':continue
        ln=int(s[6:9],16);bits=''.join(f'{int(c,16):04b}' for c in s[9:]);n=ln*2
        rows=[bits[r:7*n:n] for r in range(n)]
        out=''
        for r in rows:
            v=[int(c) for c in r]
            sy=(v[0]^v[2]^v[4]^v[6])+2*(v[1]^v[2]^v[5]^v[6])+4*(v[3]^v[4]^v[5]^v[6])
            if sy:v[sy-1]^=1
            out+=f'{v[2]*8+v[4]*4+v[5]*2+v[6]:x}'
        pk=bytes.fromhex(out);
        if zlib.crc32(pk[:-4])==int.from_bytes(pk[-4:],'big'):
            P.setdefault(pk[2],[]).append(pk[9:-4]);crc=int.from_bytes(pk[4:8],'big')
for c in itertools.product(*[P[i] for i in range(6)]):
    s=b''.join(c)
    if zlib.crc32(s)==crc: msg=zlib.decompress(s);open('dispatch.bin','wb').write(msg);print(msg)
```

### 3. Inner recording: the hidden archive

The rest of the file looks like 16-bit audio, but only the low four bits matter. Pairs of nibbles form a stream of length-prefixed frames. Frame `i` is decrypted with SHAKE-256 and inflated, using the dispatch string for record 1 and then the previous record's two answers joined by a newline. Save this as `chain.py`; `add(i, answers)` accepts an answer pair only if it opens the next record.

```python
import json,struct,hashlib,zlib,os
import numpy as np
MSG=open('dispatch.bin','rb').read()
d=open('inner.wav','rb').read()
arc=np.frombuffer(d[1686542:1686542+3310784],'<u2')&15
ST_=(arc[::2]*16+arc[1::2]).astype('u1').tobytes()
p=0;FR_=[]
while p+4<=len(ST_):
    n=struct.unpack('<I',ST_[p:p+4])[0];FR_.append(ST_[p+4:p+4+n]);p+=4+n
AF='answers.json'
ANS_=json.load(open(AF)) if os.path.exists(AF) else []
def raw(i,ANS_=ANS_):
    prev=MSG if i==1 else ANS_[i-2].encode()
    k=hashlib.shake_256(b'QB'+struct.pack('>I',i)+prev).digest(len(FR_[i-1]))
    c=bytes(a^b for a,b in zip(FR_[i-1],k))
    return c
def rec(i,ANS_=ANS_):
    r=zlib.decompress(raw(i,ANS_));assert r[:4]==b'NRC4';p=4;o=[]
    while p+4<=len(r):
        n=struct.unpack('<I',r[p:p+4])[0];o.append(json.loads(r[p+4:p+4+n]));p+=4+n
    return o
def add(i,ans):
    if not isinstance(ans,str): ans='\n'.join(ans)
    B=ANS_[:i-1]+[ans]
    try: r=rec(i+1,B) if i<16 else zlib.decompress(raw(17,B)) 
    except Exception as e:
        print('WRONG',repr(ans)[:200],e);return False
    json.dump(B,open(AF,'w'));print('OK',i,ans[:200]);ANS_[:]=B
    if i==16:print(r)
    return True
def ob(q):return {o['name']:o.get('json',o.get('base64',o.get('text'))) for o in q['observations']}
```

### 4. The 16 records

| Record | First puzzle | Second puzzle |
|---|---|---|
| 1 | Prefix-free lexicon learned from three-symbol examples | Masked pixel rows read in alternating directions |
| 2 | 20-bit linear map from traces | Base32 with a substituted alphabet, pieces picked by CRC32 |
| 3 | Eight byte lanes with permutation and masks | Cheapest hidden-state path |
| 4 | 6x6 grid from damaged projections | Block chain rebuilt from tags and CRC32 |
| 5 | Stereo pilot and receiver signal | Nine-tap filter with a rotated capture |
| 6 | Chained cipher mod 251 with a repeating key | Huffman text with erased lengths and bit bursts |
| 7 | Spread-spectrum capture with an uneven chip clock | Minimum-cost sequence alignment |
| 8 | 13x13 parity image | Arithmetic-coded message |
| 9 | Hamming codewords with shuffled bit planes | Triangular quadratic bit map |
| 10 | Stripes with a missing lane and parity | Reed-Solomon style shards over F257 |
| 11 | 17-element system over F257 | Dual-tone audio alphabet |
| 12 | Nibbles in an image with shifted rows | Polynomial shares with false points |
| 13 | Seven-column substitution and permutation | Text restored from nine damaged copies |
| 14 | Run-length coded bit planes | Data grids in the low bits of image pairs |
| 15 | 32-bit permutation with inversion | Chirp symbols |
| 16 | Two polynomials with unordered shares | Compressed blocks linked by CRC tags |

Record 5 joins two signal problems. In the first, a stereo pilot gives the clock stretch, and the start position is searched by summing tone energy per symbol until the sync word appears. In the second, a nine-tap filter is fitted from random subsets of trials, then every rotation of the ring is tried until the text decodes and its CRC32 matches.

```python
from chain import *
import base64,random
from itertools import groupby
a,b=rec(5);o=ob(a);c=o['receiver-card.json']
def wav(s):
    w=base64.b64decode(s);i=w.index(b'data')+8;print(struct.unpack('<HHI',w[20:28]));return np.frombuffer(w[i:i+len(w[i:])//4*4],'<i2').reshape(-1,2).astype(float)
P=wav(o['pilot.wav']);X=wav(o['receiver.wav'])
q=P[:,0]-P[:,1];nz=np.nonzero(np.abs(q)>0)[0];g=np.split(nz,np.nonzero(np.diff(nz)>40)[0]+1)
print([(int(z[0]),int(z[-1]),len(z),z[-1]-z[0]+1) for z in g])
D0,D1=[int(z[-1]-z[0]+1) for z in g][:2];st=(D0/640+D1/800)/2;print(D0,D1,D0/640,D1/800)
y=X[:,0]-X[:,1];al=c['alphabet'];lo=np.array(c['low_nominal_hz'])/st;hi=np.array(c['high_nominal_hz'])/st
print(len(y),61*(D0+D1)/2)
n=np.arange(len(y));cs=[np.r_[0,np.cumsum(y*np.exp(-2j*np.pi*f*n/8000))] for f in np.r_[lo,hi]]
cs=np.array(cs);best=(0,)
for first in(0,1):
    Ls=[(round(640*st),round(800*st))[(i+first)%2] for i in range(61)];of=np.r_[0,np.cumsum(Ls)]
    for s0 in range(c['start_interval'][0],c['start_interval'][1]+1):
        e=s0+of
        if e[-1]>len(y):continue
        E=np.abs(cs[:,e[1:]]-cs[:,e[:-1]])/np.array(Ls)
        r=E[:4].argmax(0);k=E[4:].argmax(0);t=''.join(al[i*8+j] for i,j in zip(r,k));sc=E[:4].max(0).sum()+E[4:].max(0).sum()
        if t.startswith(c['sync']) and sc>best[0]:best=(sc,first,s0,t)
print(best);t=best[3];A1=t[6:54];v=0
for ch in t[54:]:v=v*32+al.index(ch)
print(v==zlib.crc32(A1.encode()))
o=ob(b);I=o['impulse-calibration.json'];R=o['shuffled-ring.json'];T=I['trials'];n=9
M=np.array([t[0]+[1] for t in T],float);r=np.array([t[1] for t in T],float)
random.seed(2)
while 1:
    s=random.sample(range(len(T)),9)
    try:z=np.linalg.solve(M[s][:,1:],r[s]-M[s][:,0])
    except Exception:continue
    zz=np.round(z)
    if abs(z-zz).max()>1e-3:continue
    k=np.r_[1,zz];f=(np.abs(M@k-r)>.1).sum()
    if f<=I['faults']:break
print(k,f);k=[int(v) for v in k];S=R['samples'];N=len(S)
for rot in range(N):
    W=S[rot:]+S[:rot];h=list(R['history_oldest_first'])
    for w in W:
        v=w-k[9]-sum(k[i]*h[-i] for i in range(1,9))
        if not 32<=v<127:break
        h.append(v)
    else:
        m=''.join(map(chr,h[8:]))
        if zlib.crc32(m.encode())==R['message_crc32']:add(5,[A1,m+'|'+','.join(map(str,k))]);break
```

Record 7 starts with a spread-spectrum capture. The pilot shows where the chip clock slips by one sample, so chip edges can be placed exactly. Every start offset and chip code is correlated against the sync word, and the best candidates are despread, Hamming-corrected and CRC-checked. The second puzzle is a sequence alignment by dynamic programming.

```python
from chain import *
import base64
from itertools import groupby
a,b=rec(7);o=ob(a);c=o['receiver.json'];i16=lambda s:np.frombuffer(base64.b64decode(s),'<i2').astype(float)
P=i16(o['pilot.i16']);X=i16(o['capture.i16'])
rl=[len(list(g)) for _,g in groupby(P>0)];base=min(rl);ps=[i+1 for i,v in enumerate(rl[:-1]) if v>base];p=ps[0];print(base,ps[:4],len(X))
sy=[1 if ch=='1' else -1 for ch in c['sync']];nb=len(sy)+c['payload_bytes']*14;nc=nb*31
L=np.array([base+(1 if i%p==0 else 0) for i in range(1,nc+1)]);E=np.r_[0,np.cumsum(L)];CX=np.r_[0,np.cumsum(X)]
cand=[]
for s in range(c['start_interval'][0],c['start_interval'][1]+1):
    e=s+E
    m=min(len(e),np.searchsorted(e,len(X),'right'))
    if m<len(e):
        if m<16*31+1:continue
    ch=np.zeros(nc);ch[:m-1]=CX[e[1:m]]-CX[e[:m-1]]
    q=ch.reshape(-1,31)@np.array(c['chip_candidates']).T
    for k in range(q.shape[1]):cand.append((abs(q[:16,k]@sy),s,k,np.sign(q[:16,k]@sy),q[:,k],m==len(e)))
cand.sort(key=lambda z:-z[0]);A1=None
for sc,s,k,pol,q,full in cand[:40]:
    bits=(q[16:]*pol>0).astype(int);n=c['payload_bytes']*2;out=''
    for r in range(n):
        v=list(bits[r::n]);z=0
        for i in range(7):
            if v[i]:z^=i+1
        if z:v[z-1]^=1
        out+='%x'%(v[2]*8+v[4]*4+v[5]*2+v[6])
    B=bytes.fromhex(out);g=zlib.crc32(B[:-4])==int.from_bytes(B[-4:],'big')
    if g and not A1:A1=B[:-4].decode();print(sc,s,k,pol,full,A1)
print([(round(z[0]),z[1],z[2]) for z in cand[:5]])
o=ob(b)['alignment.json'];F,S=o['first'],o['second'];su,de,ins=o['substitution'],o['deletion'],o['insertion'];n,m=len(F),len(S);I=10**9
D=[[I]*(m+2) for _ in range(n+2)];D[n][m]=0
def opts(i,j):
    r=[]
    if i<n:r.append((de[F[i]]+D[i+1][j],'D',i+1,j))
    if j<m:r.append((ins[S[j]]+D[i][j+1],'I',i,j+1))
    if i<n and j<m:r.append((su[F[i]][S[j]]+D[i+1][j+1],'M',i+1,j+1))
    return r
for i in range(n,-1,-1):
    for j in range(m,-1,-1):
        if (i,j)!=(n,m):D[i][j]=min(opts(i,j))[0]
i=j=0;t=''
while (i,j)!=(n,m):_,x,i,j=min(opts(i,j));t+=x
if A1:add(7,[A1,f'{D[0][0]}|{t}'])
```

The other records are covered only by the table. The answers to record 16 decrypt frame 17, the last one, which `add()` prints.

## Flag

The decrypted text of frame 17 is not reproduced here, so this writeup does not state the flag. That frame 17 is the flag is inferred from its place at the end of the chain.
