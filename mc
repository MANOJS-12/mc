1) ffs

from sympy import isprime
import random
p, q, s = 17, 23, 5
n = p * q
v = pow(s, 2, n)
print(f"Public Key: v={v}, n={n}\nSecret Key: s={s}")
for i in range(1, 6):
    r = random.randint(1, n-1)
    x = pow(r, 2, n)
    e = random.randint(0, 1)
    y = r if e == 0 else (r * s) % n
    check = pow(y, 2, n) == (x * v**e) % n
    print(f"\nRound {i}:\nProver x={x}, e={e}, y={y}\nVerifier check: {'PASS' if check else 'FAIL'}")

2) gq2

from sympy import mod_inverse
import random
p, q, n = 17, 23, 17*23
e, x = 3, 5
y = pow(x, e, n)
print(f"Public Key (y, n, e): {y}, {n}, {e}")
print(f"Private Key (x): {x}")
for i in range(1, 6):
    r = random.randint(2, n-1)
    z = pow(r, e, n)
    print(f"\nRound {i}:")
    print(f"Prover sends z = {z}")
    c = random.randint(0, 1)
    print(f"Verifier sends challenge c = {c}")
    s = (r * pow(x, c, n)) % n
    print(f"Prover sends s = {s}")
    print("Verifier check:", "PASS" if pow(s, e, n) == (z * pow(y, c, n)) % n else "FAIL")

3) schnorr

import random
p, q, g = 467, 233, 2
x = random.randint(1, q-1)  
y = pow(g, x, p)           
print(f"Public Key (y): {y}\nPrivate Key (x): {x}")
for i in range(1, 4):
    print(f"\nRound {i}:")
    r = random.randint(1, q-1)
    t = pow(g, r, p)
    print(f"Prover sends t = {t}")
    c = random.randint(1, q-1)
    print(f"Verifier sends challenge c = {c}")
    s = (r + c * x) % q
    print(f"Prover sends s = {s}")
    print("Verifier check:", "PASS" if pow(g, s, p) == (t * pow(y, c, p)) % p else "FAIL")


4) rabin

from sympy import mod_inverse
from hashlib import sha256
def sqrt_mod(h, p, q):
    r_p = pow(h, (p+1)//4, p)
    r_q = pow(h, (q+1)//4, q)
    n = p*q
    q_inv = mod_inverse(q, p)
    return (r_q + q * ((q_inv * (r_p - r_q)) % p)) % n
p, q = 7, 11
n = p*q
print(f"Public Key (n): {n}\nPrivate Key (p, q): {p}, {q}")
message = "crypto"
h = int(sha256(message.encode()).hexdigest(), 16) % n
while pow(h, (p-1)//2, p) != 1 or pow(h, (q-1)//2, q) != 1:
    h = (h + 1) % n
s = sqrt_mod(h, p, q)
print(f"\nMessage: {message}\nHashed Message (h): {h}\nSignature (s): {s}")
print("Verification:", "PASS" if pow(s, 2, n) == h else "FAIL")


5) merkle

import hashlib, os
H = lambda x: hashlib.sha256(x).digest()
priv = [os.urandom(32) for _ in range(256)]
pub  = [H(k) for k in priv]
msg = b"Hello, Merkle!"
h = H(msg)
sig = [priv[i] if (h[i//8]>>(7-i%8))&1==0 else H(priv[i]) for i in range(256)]
verify = all((H(s) if (h[i//8]>>(7-i%8))&1==0 else s)==p for i,(s,p) in enumerate(zip(sig,pub)))
print("Message:", msg.decode())
print(f"Signature Verified: {'PASS' if verify else 'FAIL'}")


6) trees

import hashlib, os
H = lambda x: hashlib.sha256(x).digest()
num_keys = 4
sk_list, pk_list = map(list, zip(*[(lambda sk=os.urandom(32):(sk,H(sk)) )() for _ in range(num_keys)]))
tree = [pk_list]
while len(tree[-1])>1:
    layer=[H(tree[-1][i]+(tree[-1][i+1] if i+1<len(tree[-1]) else tree[-1][i])) for i in range(0,len(tree[-1]),2)]
    tree.append(layer)
root=tree[-1][0]
print("Merkle Root (Master Public Key):", root.hex())
def auth_path(t,i): path=[]; [path.append(l[i^1] if i^1<len(l) else l[i]) or (i:=i//2) for l in t[:-1]]; return path
def verify_path(leaf,path,i,root):
    h=leaf
    for s in path: h=H(h+s) if i%2==0 else H(s+h); i//=2
    return h==root
index=2
message=b"Authentication Tree Demo"
signature=H(sk_list[index]+message)
path=auth_path(tree,index)
leaf=pk_list[index]
print(f"Merkle path verification: {'PASS' if verify_path(leaf,path,index,root) else 'FAIL'}")


7) gmr


from hashlib import sha256
import random
K,P,Q=8,11,19
N=P*Q
s=[random.randint(2,N-1) for _ in range(2*K)]
v=[pow(sk,2,N) for sk in s]
msg="GMR demo"
bits=bin(int.from_bytes(sha256(msg.encode()).digest(),'big'))[2:].zfill(K)[-K:]
sig=[s[2*i+int(b)] for i,b in enumerate(bits)]
verify=all(pow(sig[i],2,N)==v[2*i+int(b)] for i,b in enumerate(bits))
print(f"Message: {msg}\nHash bits (last {K}): {bits}\nSignature Verified: {'PASS' if verify else 'FAIL'}")
