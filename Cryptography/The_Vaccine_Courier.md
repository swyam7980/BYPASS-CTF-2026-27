# The Vaccine Courier

Cryptography, 100 points

## Challenge

A Firefly courier carried a coded medical dispatch toward the hospital, but the terminal was damaged before it arrived. Redundant observations survived alongside damaged symbols and torn sequences. Recovering the communication requires understanding how the sender protected the information before it was lost.

**Flag format:** `BYPASS_CTF{...}`

Handout: `The_Vaccine_Courier.dat`, an 8-byte header starting with `VAC4` followed by JSON.

## Analysis

The JSON has five `records` and a `notebook` of 22 sealed pages. Each record is a message fragment under a different error-correcting code, which is the "redundant observations" of the description. Decoding all five and joining the bytes gives a token in hex.

The token opens page 1 of the notebook. After that, each page's answer opens the next:

```
key=SHA256(UTF-8 previous_answer || salt bytes). HMAC-SHA256(key, uint16be(n) || uint32be(counter)) beginning counter 0, concatenate and XOR base64-decoded body; zlib inflate, check SHA256.
```

Every page has a SHA256, so a wrong answer is caught at once.

## Solution

### 1. The five records

| Record | Code | Decoding |
|---|---|---|
| 1 | Extended Hamming, 4 bits in 8 | Nearest codeword, up to 1 error |
| 2 | Affine Boolean code, 6 bits in 32 | Nearest codeword, up to 7 errors |
| 3 | Binary basis, 8 bits in 24 | Nearest codeword, up to 2 errors |
| 4 | Convolutional, masks 7 and 5 | Viterbi, then drop the two tail bits |
| 5 | Polynomial samples over F257 | Berlekamp-Welch with 10 coefficients and 4 errors |

The first three share one loop that requires a unique nearest codeword. Save this as `base.py`; `A[0]` is the token and `openp` decrypts a page.

```python
import json,hashlib,hmac,base64,zlib,itertools
b=open('The_Vaccine_Courier.dat','rb').read()
j=json.loads(b[8:]);R=j['records'];N=j['notebook'];salt=bytes.fromhex(N['salt'])
par=lambda x:bin(x).count('1')&1
def ham(m):
    d=[m>>i&1 for i in range(4)];w=[0]*9
    w[3],w[5],w[6],w[7]=d
    w[1]=w[3]^w[5]^w[7];w[2]=w[3]^w[6]^w[7];w[4]=w[5]^w[6]^w[7];w[8]=sum(w[1:8])&1
    return sum(w[i]<<(i-1) for i in range(1,9))
def rm(m): return sum((par((m&31)&x)^(m>>5))<<x for x in range(32))
def bas(m):
    r=0
    for i,v in enumerate(R[2]['basis']):
        if m>>i&1:r^=v
    return r
out=b''
for r,f in zip(R[:3],(ham,rm,bas)):
    k=r['message_bits'];s=''
    for w in r['words']:
        c=sorted((bin(f(m)^w).count('1'),m) for m in range(1<<k))
        assert c[0][0]<=r['maximum_errors'] and c[0][0]<c[1][0]
        s+=format(c[0][1],f'0{k}b')
    if r['padding_bits']:s=s[:-r['padding_bits']]
    assert len(s)%8==0;out+=int(s,2).to_bytes(len(s)//8,'big')
B=R[3]['bits'];st={0:(0,())}
for i in range(0,len(B),2):
    n={}
    for s,(c,p) in st.items():
        for u in (0,1):
            z=s<<1|u;v=(c+(par(z&7)!=B[i])+(par(z&5)!=B[i+1]),p+(u,))
            if z&3 not in n or v<n[z&3]:n[z&3]=v
    st=n
c,p=st[0];p=p[:-2];print('conv',c,len(p))
out+=int(''.join(map(str,p)),2).to_bytes(len(p)//8,'big')
# Berlekamp-Welch, 257
P=257;rows=R[4]['rows'];e=4;k=10
M=[[pow(x,i,P) for i in range(k+e)]+[-y*pow(x,i,P)%P for i in range(e)]+[y*pow(x,e,P)%P] for x,y in rows]
n=k+2*e;r=0;pc=[]
for c in range(n):
    q=next((i for i in range(r,len(M)) if M[i][c]),None)
    if q is None:continue
    M[r],M[q]=M[q],M[r];iv=pow(M[r][c],-1,P);M[r]=[a*iv%P for a in M[r]]
    for i in range(len(M)):
        if i!=r and M[i][c]:
            t=M[i][c];M[i]=[(a-t*d)%P for a,d in zip(M[i],M[r])]
    pc.append(c);r+=1
sol=[0]*n
for i,c in enumerate(pc):sol[c]=M[i][n]
Q=sol[:k+e];E=sol[k+e:]+[1];co=[0]*k
for i in range(k-1,-1,-1):
    co[i]=Q[i+e]
    for t in range(e+1):Q[i+t]=(Q[i+t]-co[i]*E[t])%P
assert not any(Q)
print('bad',sum(sum(a*pow(x,i,P) for i,a in enumerate(co))%P!=y for x,y in rows))
out+=bytes(co)
def openp(n,ans):
    pg=N['pages'][n-1];d=base64.b64decode(pg['body']);k=hashlib.sha256(ans.encode()+salt).digest()
    ks=b''.join(hmac.new(k,n.to_bytes(2,'big')+c.to_bytes(4,'big'),hashlib.sha256).digest() for c in range(len(d)//32+1))
    t=zlib.decompress(bytes(a^b for a,b in zip(d,ks)));assert hashlib.sha256(t).hexdigest()==pg['sha256'];return t.decode()
A=[out.hex()]
```

### 2. The notebook

`submit(n, a)` opens page n+1 with answer `a` and stores the answer. `solve` is Gaussian elimination mod P. Save this as `lib.py`:

```python
from base import *
ans_file='answers.json'
import os
def load(): return json.load(open(ans_file)) if os.path.exists(ans_file) else [A[0]]
def note(n): return json.loads(openp(n,load()[n-1]))
def submit(n,a):
    """a answers note n; opens n+1"""
    t=openp(n+1,a);L=load()[:n]+[a];json.dump(L,open(ans_file,'w'))
    open(f'note{n+1}.json','w',encoding='utf8').write(t)
def solve(M,n,P):
    M=[r[:] for r in M];r=0;pc=[]
    for c in range(n):
        q=next((i for i in range(r,len(M)) if M[i][c]%P),None)
        if q is None:continue
        M[r],M[q]=M[q],M[r];iv=pow(M[r][c],-1,P);M[r]=[a*iv%P for a in M[r]]
        for i in range(len(M)):
            if i!=r and M[i][c]:
                t=M[i][c];M[i]=[(a-t*d)%P for a,d in zip(M[i],M[r])]
        pc.append(c);r+=1
    s=[0]*n
    for i,c in enumerate(pc):s[c]=M[i][n]
    return s,len(pc),any(M[i][n]%P for i in range(r,len(M)))
def ev(c,x,P):
    r=0
    for a in reversed(c):r=(r*x+a)%P
    return r
```

| Note | Problem | Method |
|---|---|---|
| 1 | Two polynomials given as unordered pairs, nine bad | Berlekamp-Welch on the pair sums, polynomial square root of the squared difference |
| 2 | Anonymous archive blocks in two header formats | Parse both ways, keep CRC-valid blocks, link by parent tag, check the archive hash |
| 3 | Two overlapping spread-spectrum frames | Correlate against every code and timing, despread, Hamming(7,4), CRC32 |
| 4 | Huffman stream, four lost code lengths, two bit bursts | Try all length assignments and burst positions against the CRC32 |
| 5 | Affine cipher over F31 with chaining and permuted output | Majority vote on the permutation, random 7-sample solves for the map |
| 6 | 20-bit affine map over GF(2) with noisy bits | Walsh-Hadamard transform for each output bit |
| 7 | Unknown prime, affine tags, two hidden polynomials | Score primes and tag pairs by agreement, then reuse the note 1 method |
| 8 | Phase differences on a full mesh, many false | Majority vote over two-step paths, then iterate |
| 9 | Unknown prefix-free dictionary | Intersect the possible splits until each symbol has one string |
| 10 | Six unlabelled postfix operators | Test all 720 assignments |
| 11 | Affine map over F257 with bad cells | Random 7-probe solves per output |
| 12 | Unknown odd exponents modulo 65537 | Discrete-log table for base 3, then invert each exponent |
| 13 | Integer below 2^105 from modular roots | Solve per prime, combine with CRT, check the answer hash |
| 14 | Fractional-linear map over F257 | Random 3-point fits, then invert |
| 15 | Roots of a degree-nine polynomial | Evaluate at every field element |
| 16 | Striped archive with one lost shard | Rebuild the missing lane by XOR |
| 17 | 32-bit linear map with false bits | Random GF(2) solves, then invert |
| 18 | Bit permutation and mask over Hamming(7,4) | Best input bit and polarity per output bit, then correct |
| 19 | Source point of a homography | Check all 121 grid points against the supplied answer hash |
| 20 | Reversible quadratic updates | Undo the operations in reverse order |
| 21 | Six-cell polynomials with two lost lanes | Solve the linear system per stripe over F257 |

Solvers for five of them follow. The others are described only by the table.

#### Note 1: two polynomials as unordered pairs

Each row gives the values of two polynomials without saying which is which. The sum does not depend on the order, so Berlekamp-Welch recovers the sum polynomial and marks the bad rows. The squared difference does not depend on it either. Its polynomial square root is the difference, and half the sum plus or minus half the difference gives both polynomials.

```python
from lib import *
P=65537;rows=[(r['x'],*r['unordered_pair']) for r in note(1)['evidence'][0]['json']['rows'] if r['unordered_pair']]
k=8;e=9
M=[[pow(x,i,P) for i in range(k+e)]+[-(a+b)*pow(x,i,P)%P for i in range(e)]+[(a+b)*pow(x,e,P)%P] for x,a,b in rows]
s,_,_=solve(M,k+2*e,P);Q=s[:k+e];E=s[k+e:]+[1];S=[0]*k
for i in range(k-1,-1,-1):
    S[i]=Q[i+e]
    for t in range(e+1):Q[i+t]=(Q[i+t]-S[i]*E[t])%P
assert not any(Q)
bad=sorted(x for x,a,b in rows if ev(S,x,P)!=(a+b)%P);print(bad)
g=[r for r in rows if r[0] not in bad]
D,rk,inc=solve([[pow(x,i,P) for i in range(15)]+[(a-b)**2%P] for x,a,b in g],15,P);print(rk,inc)
l=next(i for i in range(1,P) if i*i%P==D[14]);L=[0]*8;L[7]=l
for i in range(6,-1,-1):
    L[i]=(D[7+i]-sum(L[a]*L[7+i-a] for a in range(i+1,7)))*pow(2*l,-1,P)%P
h=pow(2,-1,P);f=[(a+b)*h%P for a,b in zip(S,L)];q=[(a-b)*h%P for a,b in zip(S,L)]
assert all({ev(f,x,P),ev(q,x,P)}=={a,b} for x,a,b in g)
f,q=sorted([f,q]);c=lambda v:','.join(map(str,v))
submit(1,c(f)+'|'+c(q)+'|'+c(bad))
```

#### Note 4: damaged Huffman stream

Try every assignment of the erased code lengths and every position of the two bursts, and accept the text whose length and CRC32 match.

```python
from lib import *
c=note(4)['evidence'][0]['json'];T=[int(x) for x in c['transmitted_bits']];n=len(T)
idx=[i for l in range(4) for i in range(l,n,4)]
miss=sorted(k for k,v in c['partial_lengths'].items() if v is None);sols=set()
bs=[[(s,l) for l in c['burst_lengths'] for s in range(a,b-l+1)] for a,b in c['burst_windows']]
for pm in set(itertools.permutations(c['erased_length_multiset'])):
    L=dict(c['partial_lengths']);L.update(zip(miss,pm));code=0;pl=None;D={}
    for l,ch in sorted((v,k) for k,v in L.items()):
        if pl is not None:code=(code+1)<<(l-pl)
        pl=l;D[(l,code)]=ch
    for b1 in bs[0]:
        for b2 in bs[1]:
            t=T[:]
            for s,l in (b1,b2):
                for i in range(s,s+l):t[i]^=1
            o=[0]*n
            for i,v in zip(idx,t):o[i]=v
            out='';k=0;l=0
            for v in o:
                k=k*2+v;l+=1
                if (l,k) in D:out+=D[l,k];k=l=0
                elif l>8:break
            if l==0 and len(out)==c['plaintext_length'] and zlib.crc32(out.encode())==c['crc32']:
                sols.add(out+'|'+','.join(f'{s}:{l}' for s,l in (b1,b2))+'|'+','.join(f'{a}:{b}' for a,b in zip(miss,pm)))
print(sols);submit(4,sols.pop())
```

#### Note 6: noisy linear map

Each output bit is a parity of input bits plus noise. A Walsh-Hadamard transform over all 2^20 masks shows the right mask as the largest coefficient, and its sign gives the constant.

```python
from lib import *
import numpy as np
c=note(6)['evidence'][0]['json'];rows=[]
for b in range(20):
    a=np.zeros(1<<20,np.int32)
    for x,y in c['traces']:a[x]+=1-2*(y>>b&1)
    a=a.reshape((2,)*20)
    for ax in range(20):
        p,q=np.take(a,0,ax),np.take(a,1,ax);a=np.stack([p+q,p-q],ax)
    a=a.ravel();o=np.argsort(-abs(a))[:2];m=int(o[0]);rows.append((m,int(a[m]<0)))
    print((len(c['traces'])-abs(a[o]))//2,end=' ')
print()
out=[]
for y in c['capture']:
    M=[[m>>i&1 for i in range(20)]+[(y>>b&1)^k] for b,(m,k) in enumerate(rows)]
    s,r,_=solve(M,20,2);assert r==20
    out.append(format(sum(v<<i for i,v in enumerate(s)),'05x'))
submit(6,','.join(out))
```

#### Note 12: unknown exponents

3 generates the multiplicative group mod 65537, so a table of its powers gives every discrete logarithm. Each exponent is then inverted mod 65536.

```python
from lib import *
c=note(12)['evidence'][0]['json'];P=65537;T={pow(3,i,P):i for i in range(65536)}
d=[pow(T[y],-1,65536) for _,y in c['calibration']]
o=[pow(v,d[j%8],P) for j,v in enumerate(c['target'])];t=''.join(map(chr,o));print(repr(t),hashlib.sha256(t.encode()).hexdigest()==c['answer_sha256'])
submit(12,t)
```

#### Note 18: shuffled bits over Hamming(7,4)

For each output bit, take the input bit and polarity that agree with the most probes. Invert the byte map and correct the codewords.

```python
from lib import *
c=note(18)['evidence'][0]['json'];par=lambda x:bin(x).count('1')&1
f=[max(((sum(((y>>b&1)==(1<<j and (x>>j&1))^k) for x,y in c['probes']),j,k) for j in range(8) for k in (0,1))) for b in range(8)]
print(f)
inv={}
for x in range(256):
    y=sum(((x>>j&1)^k)<<b for b,(_,j,k) in enumerate(f));inv[y]=x
ni=[]
for y in c['channel']:
    x=inv[y];w=[x>>i&1 for i in range(7)];s=0
    for i in range(7):
        if w[i]:s^=i+1
    if s:w[s-1]^=1
    ni.append(w[2]*8+w[4]*4+w[5]*2+w[6])
for o in (0,1):
    t=bytes((ni[i]<<4|ni[i+1]) if o==0 else (ni[i+1]<<4|ni[i]) for i in range(0,len(ni),2))
    print(t,hashlib.sha256(t).hexdigest()==c['answer_sha256'])
    if hashlib.sha256(t).hexdigest()==c['answer_sha256']:submit(18,t.decode())
```

Note 19 was answered by checking all 121 grid points against the supplied hash. The homography was never fitted, so there is no recovered transform for that step.

The answer to note 21 opens note 22, which is the flag.

## Flag

```
BYPASS_CTF{50m3wh3r3_83y0nd_7h3_w4ll}
```
