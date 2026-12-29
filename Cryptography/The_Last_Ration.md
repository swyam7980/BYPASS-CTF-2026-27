# The Last Ration

Cryptography, 200 points

## Challenge

> Salt Lake's quarantine zone has fallen silent. Three dispatchers left behind conflicting ration records, and the final shipment never arrived. Hidden among their discrepancies lies the last surviving transmission.
>
> Flag format: BYPASS{...}

Handout: `the_last_ration.zip`. No remote target.

## Analysis

The zip holds `salt_lake.py` (the generator) and `quarantine_receipts.json` (its output: three "dispatchers" and a sealed `transmission`).

`salt_lake.py` draws 88 random labels in the field `TAG_FIELD = 2^31 - 1`. The first 64 are a shared "core", and each of the three dispatchers also gets 8 local labels. Every label carries 2 random bytes. Dispatcher `i` works modulo its own 61-bit prime `q_i` and reads those two bytes in a different way:

| dispatcher | `interpret(word, i)` |
|---|---|
| 0 | little endian, `b0 + 256*b1` |
| 1 | big endian, `256*b0 + b1` |
| 2 | `b0 + 256*(255 - b1)` |

All three readings are linear in the two bytes, so the same 128 unknown core bytes appear in all three systems.

Each dispatcher publishes 26 receipts `[cut, salt, coefficients, reading >> cut]`, where `reading = salt + sum(coef * balance) mod q` and `cut` is between 16 and 20. Each receipt is a linear equation mod `q` with its low 16 to 20 bits missing, which makes this a hidden number problem.

Two more details matter:

1. Each dispatcher passes its labels through its own random Möbius map `x -> (a x + b)/(c x + d)` mod `2^31 - 1` and shuffles them, so the data does not say which tickets match across dispatchers.
2. The key is `SHA256("SALT-LAKE/QUARANTINE\0" || core bytes)`, with the core in the order of dispatcher 0's aliases. The flag is XORed with a SHAKE256 stream and authenticated with HMAC, so the seal confirms a correct set of core bytes.

Möbius maps preserve cross ratios. A map between two dispatchers is fixed by three pairs of aliases, and the right one sends most of the other aliases onto published ones too. That recovers the matching. After that, all 78 truncated equations share 128 small byte variables plus 24 local values, and lattice reduction solves them.

## Solution

### 1. Match tickets across dispatchers

For a few triples of dispatcher 0 aliases, try every ordered triple of the other dispatcher's aliases, build the Möbius map through the cross ratio, and accept it when at least 60 of the 72 aliases land in the other list.

`python match.py quarantine_receipts.json match.json`

```python
import json, sys, itertools
P = 2147483647
d = json.load(open(sys.argv[1]))
D = d['dispatchers']
T = [x['tickets'] for x in D]

def mob3(a, b):
    a1, a2, a3 = a
    b1, b2, b3 = b

    def cr(x, p1, p2, p3):
        return (x - p1) * (p2 - p3) % P * pow((x - p3) * (p2 - p1) % P, -1, P) % P
    k = (b2 - b1) * pow(b2 - b3, -1, P) % P

    def f(x):
        den = (x - a3) % P
        if den == 0:
            return b3
        c = cr(x, a1, a2, a3)
        ck = c * k % P
        t = (1 - ck) % P
        if t == 0:
            return None
        return (b1 - ck * b3) * pow(t, -1, P) % P
    return f
res = {}
A = T[0]
for j in (1, 2):
    B = T[j]
    Bs = set(B)
    best = None
    for tri in [(0, 1, 2), (3, 4, 5), (6, 7, 8), (9, 10, 11)]:
        a = [A[t] for t in tri]
        for b in itertools.permutations(B, 3):
            f = mob3(a, b)
            if f(A[20]) in Bs and f(A[21]) in Bs:
                m = {i: B.index(f(A[i])) for i in range(72) if f(A[i]) in Bs}
                if len(m) >= 60:
                    best = m
                    break
        if best:
            break
    res[j] = best
json.dump({str(k): {str(a): b for a, b in v.items()} for k, v in res.items()}, open(sys.argv[2], 'w'))
```

### 2. Build the lattice

The variables are 2 bytes per core ticket (128) and one 16-bit value per local ticket (24), so 152 in total against 78 equations. Each receipt becomes `sum(c_k * x_k) = K (mod q)` once the salt, the known high bits `h * 2^cut` and the centering offsets are folded into `K`. The offsets are `2^(cut-1)` for the missing bits, 128 for bytes and 32768 for local values.

The basis is the usual embedding: scaled identity columns for the variables, one column per equation holding the coefficients and `q`, and one row for the constant. The weights are `2^11` for bytes, `2^3` for local values and `2^18` for the embedding row, which brings every coordinate of the target vector to about `2^18` to `2^19`. The dimension is 152 + 78 + 1 = 231.

`python build.py quarantine_receipts.json match.json lat.txt meta.json`

```python
import json, sys
d = json.load(open(sys.argv[1]))
M = json.load(open(sys.argv[2]))
D = d['dispatchers']
m1 = {int(a): b for a, b in M['1'].items()}
m2 = {int(a): b for a, b in M['2'].items()}
assert set(m1) == set(m2)
core0 = sorted(m1)
vars_ = []
idx = {}
for ci, t in enumerate(core0):
    vars_.append(('b', ci, 0))
    vars_.append(('b', ci, 1))
nb = len(vars_)
loc = {}
for i in range(3):
    used = set(core0) if i == 0 else set((m1 if i == 1 else m2).values())
    for p in range(72):
        if p not in used:
            loc[i, p] = len(vars_)
            vars_.append(('v', i, p))
n = len(vars_)
inv1 = {v: k for k, v in m1.items()}
inv2 = {v: k for k, v in m2.items()}
ab = [(1, 256, 0), (256, 1, 0), (1, -256, 65280)]
rows_eq = []
for i, Dd in enumerate(D):
    q = Dd['field']
    for cut, salt, coef, h in Dd['receipts']:
        c = [0] * n
        K = salt
        for p, a in enumerate(coef):
            if (i, p) in loc:
                v = loc[i, p]
                c[v] = a % q
                K += a * 32768
            else:
                p0 = p if i == 0 else inv1[p] if i == 1 else inv2[p]
                ci = core0.index(p0)
                al, be, ga = ab[i]
                c[2 * ci] = a * al % q
                c[2 * ci + 1] = a * be % q
                K += a * (al * 128 + be * 128 + ga)
        K = (K - h * 2 ** cut - 2 ** (cut - 1)) % q
        rows_eq.append((q, cut, c, K))
m = len(rows_eq)
dim = n + m + 1
B = [[0] * dim for _ in range(dim)]
for k in range(n):
    B[k][k] = 2 ** 11 if vars_[k][0] == 'b' else 2 ** 3
    for r, (q, cut, c, K) in enumerate(rows_eq):
        B[k][n + r] = c[k]
for r, (q, cut, c, K) in enumerate(rows_eq):
    B[n + r][n + r] = q
    B[n + m][n + r] = K
B[n + m][n + m] = 2 ** 18
with open(sys.argv[3], 'w') as f:
    f.write(f'{dim}\n')
    for row in B:
        f.write(' '.join(map(str, row)) + '\n')
json.dump({'n': n, 'm': m, 'vars': vars_, 'core0': core0}, open(sys.argv[4], 'w'))
```

### 3. Reduce it

A small LLL in C with `__int128` entries and `long double` Gram-Schmidt (`__float128` with `-DQUAD`). The run on the 231-dimensional basis is long.

`gcc -O3 lll.c -o lll -lm && ./lll lat.txt red.txt` (add `-DQUAD -lquadmath` for the quad version)

```c
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#ifdef QUAD
#include <quadmath.h>
typedef __float128 F;
#define FABS fabsq
#define ROUND roundq
#else
typedef long double F;
#define FABS fabsl
#define ROUND roundl
#endif
typedef __int128 I;
int d; I **b; F **bf, **mu, **r, *c;
I parse(const char*s){int neg=0;I v=0;if(*s=='-'){neg=1;s++;}while(*s>='0'&&*s<='9'){v=v*10+(*s-'0');s++;}return neg?-v:v;}
void pr(FILE*f,I v){char buf[64];int p=63;buf[p]=0;int neg=v<0;if(neg)v=-v;if(v==0)buf[--p]='0';while(v){buf[--p]='0'+(int)(v%10);v/=10;}if(neg)buf[--p]='-';fputs(buf+p,f);}
int ka,kb;
F dot(F*x,F*y){ I*X=b[ka],*Y=b[kb]; I hi=0,lo=0; for(int i=0;i<d;i++){I p=X[i]*Y[i]; hi+=p>>32; lo+=p&(I)0xffffffffLL;} return (F)hi*(F)4294967296.0L+(F)lo;}
void tof(int k){for(int j=0;j<d;j++)bf[k][j]=(F)b[k][j];}
void gso_row(int k){
  for(int j=0;j<k;j++){ka=k;kb=j;F s=dot(bf[k],bf[j]);for(int l=0;l<j;l++)s-=mu[j][l]*r[k][l];r[k][j]=s;mu[k][j]=s/c[j];}
  ka=k;kb=k;F s=dot(bf[k],bf[k]);for(int l=0;l<k;l++)s-=mu[k][l]*r[k][l];c[k]=s;
}
void lll(F delta,int lo){
  int k=lo>0?lo:1; if(lo<=0){gso_row(0);} 
  long iter=0;
  while(k<d){
    iter++;
    int reps=0;
    for(;;){
      gso_row(k); if(++reps>200){fprintf(stderr,"stuck k=%d\n",k);break;}
      int big=0;
      for(int j=k-1;j>=0;j--){
        if(FABS(mu[k][j])>0.51){
          F rr=ROUND(mu[k][j]); I ri=(I)rr;
          if(FABS(rr)>1e15)big=1;
          for(int t=0;t<d;t++)b[k][t]-=ri*b[j][t];
          for(int l=0;l<j;l++)mu[k][l]-=rr*mu[j][l];
          mu[k][j]-=rr; big|=2;
        }
      }
      if(!(big&2))break;
      tof(k);
    }
    if(c[k] < (delta-mu[k][k-1]*mu[k][k-1])*c[k-1]){
      I*t=b[k];b[k]=b[k-1];b[k-1]=t; F*tf=bf[k];bf[k]=bf[k-1];bf[k-1]=tf;
      if(k-1==0)gso_row(0);
      k = k>1?k-1:1;
    } else k++;
    if(iter%100000==0){fprintf(stderr,"iter %ld k %d c0 %Lg\n",iter,k,(long double)c[0]);fflush(stderr);}
  }
}
int main(int argc,char**argv){
  FILE*f=fopen(argv[1],"r");fscanf(f,"%d",&d);
  b=malloc(d*sizeof(I*));bf=malloc(d*sizeof(F*));mu=malloc(d*sizeof(F*));r=malloc(d*sizeof(F*));c=malloc(d*sizeof(F));
  char buf[128];
  for(int i=0;i<d;i++){b[i]=malloc(d*sizeof(I));bf[i]=malloc(d*sizeof(F));mu[i]=calloc(d,sizeof(F));r[i]=calloc(d,sizeof(F));
    for(int j=0;j<d;j++){fscanf(f,"%s",buf);b[i][j]=parse(buf);} tof(i);}
  fclose(f);
  lll(0.99,0);
  FILE*o=fopen(argv[2],"w");fprintf(o,"%d\n",d);
  for(int i=0;i<d;i++){for(int j=0;j<d;j++){pr(o,b[i][j]);fputc(j+1<d?' ':'\n',o);}}
  fclose(o);
  fprintf(stderr,"c0 %Lg\n",(long double)c[0]);
}
```

### 4. Check the seal and decrypt

Find rows whose last entry is `±2^18`, read the 128 bytes back as `v/2^11 + 128`, order the core by dispatcher 0's aliases, rebuild the key and compare the HMAC. On a match, XOR the SHAKE256 stream into `dispatch`.

`python check.py quarantine_receipts.json meta.json red.txt`

```python
import json, sys, hashlib, hmac
d = json.load(open(sys.argv[1]))
meta = json.load(open(sys.argv[2]))
n, m = (meta['n'], meta['m'])
core0 = meta['core0']
L = open(sys.argv[3]).read().split('\n')
dim = int(L[0])
rows = [list(map(int, l.split())) for l in L[1:dim + 1]]
tr = d['transmission']
nonce = bytes.fromhex(tr['nonce'])
enc = bytes.fromhex(tr['dispatch'])
seal = bytes.fromhex(tr['seal'])
aliases0 = d['dispatchers'][0]['tickets']
for idx, row in enumerate(rows):
    if abs(row[-1]) != 2 ** 18:
        continue
    s = 1 if row[-1] > 0 else -1
    v = [s * x for x in row]
    ok = all((v[k] % 2 ** 11 == 0 for k in range(128)))
    if not ok:
        continue
    by = [v[k] // 2 ** 11 + 128 for k in range(128)]
    if not all((0 <= x < 256 for x in by)):
        continue
    order = sorted(range(64), key=lambda ci: aliases0[core0[ci]])
    led = [bytes([by[2 * ci], by[2 * ci + 1]]) for ci in order]
    key = hashlib.sha256(b'SALT-LAKE/QUARANTINE\x00' + b''.join(led)).digest()
    if hmac.compare_digest(hmac.digest(key, b'receipt\x00' + enc + nonce, 'sha256'), seal):
        st = hashlib.shake_256(b'dispatch\x00' + key + nonce).digest(len(enc))
        print('ROW', idx, bytes((a ^ b for a, b in zip(enc, st))))
    else:
        print('row', idx, 'candidate, seal mismatch')
print('norm0 bits', sum((x * x for x in rows[0])).bit_length() / 2)
```

## Flag

`BYPASS{the_last_ration_off_western_avenue_8d168f7023313690cb5ae2066e48d87c}`

## Notes

- The plaintext is printed only when the HMAC-SHA256 seal matches, so a wrong set of bytes cannot produce a flag.
- The 24 local values are needed as unknowns but never enter the key.
- More than one lattice scaling was tried during the solve. The weights above are the ones the final check expects, but the solve did not record which run produced the winning basis.
