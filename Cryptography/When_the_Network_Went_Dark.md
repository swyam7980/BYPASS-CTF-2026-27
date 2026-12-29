# When the Network Went Dark

Cryptography, 200 points

## Challenge

> Decades after the outbreak, an abandoned FEDRA relay network continues to transmit fragmented recordings. The operators are long gone, but something within the corrupted signals has survived.
>
> Flag format: BYPASS{...}

Handout: `when_the_network_went_dark.zip`. No remote target.

## Analysis

The zip holds `cordyceps.py` (the generator) and `recovered_signal.json` (its output: `captures` plus a sealed `transmission` of `[nonce, ciphertext, tag]`).

`cordyceps.py` sets up the following:

- 144 hidden "profiles" `H[t]`, each with 13 integers: six values `z` in `[-2, 2]`, the six cyclic products `z_i * z_(i+1)`, and `z_0 * z_2 * z_4`.
- 12 primes `q` from 8191 to 8287. For each prime there is a secret `S` (38 x 6) and a matrix `E` (13 x 6). Each prime leaves out a different 12 of the 144 profiles, so it has 132 rows.
- Each row is `[t, g, a, b]` with `b = a*S + g * H[t]*E (mod q)`, where `a` is random and `g` is a random nonzero multiplier.

The key is `SHA256("CORDYCEPS/2\0" || json([all 12 S matrices, sorted canonical columns 0..5 of H]))`. The flag is XORed with SHAKE256 and authenticated with an HMAC, which confirms a correct recovery.

The weakness is that `g` is published. Dividing a row by `g` gives `b' = a'*S + H[t]*E`. This looks like LWE, but the "error" matrix `H*E` has its columns in the span of the 13 columns of `H`, which are very small integer vectors and are the same for every prime. For each prime, a vector `p` in the left kernel of `[a' | b']` satisfies `p*H*E = 0`, and so (when `E` has full rank 6) restricts the column space of `H` mod `q`. Combining these conditions from several primes and running LLL leaves a lattice whose 13 shortest vectors span the same space as the columns of `H`.

## Solution

### 1. LLL program

An LLL with exact `__int128` entries and `long double` Gram-Schmidt, reading the basis from stdin. Build it with `gcc -O3 lll.c -o lll -lm`.

```c
// Schnorr-Euchner floating LLL, exact int128 basis, long double GSO.
// input: n m then n*m integers (decimal). output same format.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
typedef __int128 i128;
typedef long double ld;
static int n,m;
static i128 *B; static ld *Bf; static ld *mu,*r;
#define BB(i,j) B[(size_t)(i)*m+(j)]
#define BF(i,j) Bf[(size_t)(i)*m+(j)]
#define MU(i,j) mu[(size_t)(i)*n+(j)]
#define R(i,j) r[(size_t)(i)*n+(j)]
static i128 parse(const char*s){int neg=0;if(*s=='-'){neg=1;s++;}i128 v=0;while(*s>='0'&&*s<='9'){v=v*10+(*s-'0');s++;}return neg?-v:v;}
static void pr(i128 v){char buf[64];int p=63;buf[p]=0;int neg=v<0;if(neg)v=-v;if(v==0)buf[--p]='0';while(v){buf[--p]='0'+(int)(v%10);v/=10;}if(neg)buf[--p]='-';fputs(buf+p,stdout);}
static void refresh(int i){for(int j=0;j<m;j++)BF(i,j)=(ld)BB(i,j);}
static ld dot(int i,int j){ld s=0;for(int c=0;c<m;c++)s+=BF(i,c)*BF(j,c);return s;}
int main(int argc,char**argv){
  double delta=0.99; if(argc>1)delta=atof(argv[1]);
  if(scanf("%d %d",&n,&m)!=2)return 1;
  B=malloc(sizeof(i128)*n*m);Bf=malloc(sizeof(ld)*n*m);mu=calloc((size_t)n*n,sizeof(ld));r=calloc((size_t)n*n,sizeof(ld));
  char tok[256];
  for(int i=0;i<n;i++){for(int j=0;j<m;j++){scanf("%255s",tok);BB(i,j)=parse(tok);}refresh(i);}
  R(0,0)=dot(0,0);
  int k=1; long iters=0;
  while(k<n){
    iters++;
    for(int pass=0;pass<50;pass++){
      for(int j=0;j<k;j++){ld s=dot(k,j);for(int i=0;i<j;i++)s-=MU(j,i)*R(k,i);R(k,j)=s;MU(k,j)=s/R(j,j);}
      int red=0;
      for(int j=k-1;j>=0;j--){
        if(fabsl(MU(k,j))>0.51L){
          ld X=roundl(MU(k,j)); i128 Xi=(i128)X; red=1;
          for(int c=0;c<m;c++)BB(k,c)-=Xi*BB(j,c);
          for(int i=0;i<j;i++)MU(k,i)-=X*MU(j,i);
          MU(k,j)-=X;
        }
      }
      if(!red)break;
      refresh(k);
    }
    ld s=dot(k,k);for(int j=0;j<k;j++)s-=MU(k,j)*R(k,j);R(k,k)=s;
    if(delta*R(k-1,k-1) > R(k,k)+MU(k,k-1)*MU(k,k-1)*R(k-1,k-1)){
      for(int c=0;c<m;c++){i128 t=BB(k,c);BB(k,c)=BB(k-1,c);BB(k-1,c)=t;ld tf=BF(k,c);BF(k,c)=BF(k-1,c);BF(k-1,c)=tf;}
      if(k>1)k--; else {R(0,0)=dot(0,0);}
    } else k++;
  }
  fprintf(stderr,"iters %ld\n",iters);
  printf("%d %d\n",n,m);
  for(int i=0;i<n;i++){for(int j=0;j<m;j++){pr(BB(i,j));putchar(j+1<m?' ':'\n');}}
  return 0;
}
```

### 2. Kernels and lattice intersection

`prep` multiplies each row by `g^-1`, sorts by `t`, stacks `W = [a' | b']` (132 x 44) and computes the null space of `W^T` mod `q`.

`build` starts from the identity basis of `Z^144`. For each prime it keeps the sublattice of vectors that satisfy that prime's kernel conditions mod `q` (the kernel plus `q * e_i` for the pivot coordinates), then reduces it with LLL. Save this as `solve.py`:

```python
import json, sys, subprocess, math

def rref_mod(Mat, q):
    M = [row[:] for row in Mat]
    rows = len(M)
    cols = len(M[0])
    piv = []
    r = 0
    for c in range(cols):
        p = None
        for i in range(r, rows):
            if M[i][c] % q:
                p = i
                break
        if p is None:
            continue
        M[r], M[p] = (M[p], M[r])
        inv = pow(M[r][c], -1, q)
        M[r] = [x * inv % q for x in M[r]]
        for i in range(rows):
            if i != r and M[i][c] % q:
                f = M[i][c]
                Mi = M[i]
                Mr = M[r]
                M[i] = [(a - f * b) % q for a, b in zip(Mi, Mr)]
        piv.append(c)
        r += 1
        if r == rows:
            break
    return (M[:r], piv)

def nullspace_mod(Mat, q):
    R, piv = rref_mod(Mat, q)
    cols = len(Mat[0])
    free = [c for c in range(cols) if c not in set(piv)]
    out = []
    for f in free:
        v = [0] * cols
        v[f] = 1
        for i, p in enumerate(piv):
            v[p] = -R[i][f] % q
        out.append(v)
    return (out, R, piv, free)

def run_lll(B, delta=0.99):
    n = len(B)
    m = len(B[0])
    inp = f'{n} {m}\n' + '\n'.join((' '.join(map(str, r)) for r in B)) + '\n'
    res = subprocess.run(['./lll', str(delta)], input=inp.encode(), capture_output=True)
    sys.stderr.write(res.stderr.decode())
    toks = res.stdout.decode().split()
    n2, m2 = (int(toks[0]), int(toks[1]))
    vals = list(map(int, toks[2:]))
    return [vals[i * m2:(i + 1) * m2] for i in range(n2)]

def prep(captures, M=144):
    mods = []
    for q, rows in captures:
        rowsd = {}
        for t, g, a, b in rows:
            gi = pow(g, -1, q)
            rowsd[t] = ([x * gi % q for x in a], [x * gi % q for x in b])
        ts = sorted(rowsd)
        W = [rowsd[t][0] + rowsd[t][1] for t in ts]
        WT = [list(col) for col in zip(*W)]
        P, _, _, _ = nullspace_mod(WT, q)
        mods.append((q, ts, P, rowsd))
    return mods

def build(mods, order, M=144, delta=0.99, log=None):
    B = [[1 if i == j else 0 for j in range(M)] for i in range(M)]
    for step, idx in enumerate(order):
        q, ts, P, _ = mods[idx]
        Bsub = [[row[t] for t in ts] for row in B]
        Mt = [[sum((pi * bi for pi, bi in zip(p, bs))) % q for bs in Bsub] for p in P]
        ker, R, piv, free = nullspace_mod(Mt, q)
        Y = []
        for p in piv:
            v = [0] * M
            v[p] = q
            Y.append(v)
        Y += ker
        NB = [[sum((y[i] * B[i][j] for i in range(M) if y[i])) for j in range(M)] for y in Y]
        B = run_lll(NB, delta)
        if log:
            log(step, B)
    return B
```

### 3. Recover H, S and the key

1. Combine the first 7 primes and take the first 13 reduced vectors.
2. Saturate: bring them to reduced echelon form mod 10007, add `10007 * e_j` for the free coordinates and run LLL again. This gives a clean basis of the integer span.
3. Enumerate the strains: a Fincke-Pohst search (QR of the basis, norm bound 700) for nonzero vectors with every coordinate in `[-2, 2]`. These are the `z` columns of `H`. Each is normalised so that its first nonzero entry is positive, which is the generator's `canonical_strain` rule.
4. For each of the 12 primes, solve `b' = a'*S + L*F` with `a'` extended by the 13 basis columns. The echelon pivots must be exactly columns 0 to 50, and the first 38 solution rows give `S`.
5. Rebuild the key, check the HMAC and decrypt.

`python real.py recovered_signal.json`

```python
import sys, os, json, math, hashlib, hmac, itertools
from solve import *
data = json.load(open(sys.argv[1]))
caps = data['captures']
M = 144
mods = prep(caps)
B = build(mods, list(range(7)), log=lambda s, B: print(s, [round(math.log2(math.sqrt(sum((x * x for x in b)))), 1) for b in B[:15]], flush=True))
V = B[:13]
p = 10007
R, piv = rref_mod([[x % p for x in v] for v in V], p)
assert len(piv) == 13
basis = [r[:] for r in R]
for j in range(M):
    if j not in piv:
        v = [0] * M
        v[j] = p
        basis.append(v)
L = run_lll(basis)
Ls = [v for v in L if any(v)][:13]
import numpy as np
Bm = np.array(Ls, dtype=float)
n = 13
Q_, Rr = np.linalg.qr(Bm.T)
bound = 700.0
found = set()
Rt = Rr

def rec(k, xs, dist):
    if k < 0:
        v = [sum((xs[i] * Ls[i][j] for i in range(n))) for j in range(M)]
        if all((-2 <= e <= 2 for e in v)) and any(v):
            if next((e for e in v if e)) < 0:
                v = [-e for e in v]
            found.add(tuple(v))
        return
    c = -sum((Rt[k][i] * xs[i] for i in range(k + 1, n))) / Rt[k][k]
    rad = math.sqrt(max(bound - dist, 0)) / abs(Rt[k][k])
    for xi in range(math.ceil(c - rad), math.floor(c + rad) + 1):
        d = dist + (Rt[k][k] * (xi - c)) ** 2
        if d <= bound:
            xs[k] = xi
            rec(k - 1, xs, d)
    xs[k] = 0
rec(n - 1, [0] * n, 0.0)
print('z candidates', len(found))
Z = sorted((list(v) for v in found))
Ms = []
for q, ts, P, rowsd in mods:
    A = [rowsd[t][0] + [Ls[k][t] % q for k in range(13)] for t in ts]
    S = []
    for j in range(6):
        aug = [A[i] + [rowsd[t][1][j]] for i, t in enumerate(ts)]
        Rq, pv = rref_mod(aug, q)
        assert pv == list(range(51)), pv
        S.append([Rq[i][51] for i in range(38)])
    Ms.append([[S[j][i] for j in range(6)] for i in range(38)])
strains = Z
packed = json.dumps([Ms, sorted(strains)], separators=(',', ':')).encode()
key = hashlib.sha256(b'CORDYCEPS/2\x00' + packed).digest()
nonce, ct, tag = [bytes.fromhex(x) for x in data['transmission']]
ok = hmac.compare_digest(hmac.digest(key, b'verify\x00' + nonce + ct, 'sha256'), tag)
stream = hashlib.shake_256(b'radio\x00' + key + nonce).digest(len(ct))
print('tag ok', ok)
print(bytes((a ^ b for a, b in zip(ct, stream))))
```

It prints `tag ok True` and the flag.

## Flag

`BYPASS{the_infection_outlived_the_network_bb44fd920c4bb893a5893dbd70065310}`

## Notes

- The script puts every vector found by the enumeration into the key, so it relies on the search returning exactly the six `z` columns. A product column could also fall in `[-2, 2]` for another draw. The HMAC check shows that it worked for this instance.
- The number of primes to combine was chosen by testing on synthetic instances generated with known secrets.
