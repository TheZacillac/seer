Public keys (SubjectPublicKeyInfo, DER) for `ssl.rs`'s key-size tests, made
with OpenSSL 3:

```sh
openssl dsaparam -out p.pem 1024 && openssl gendsa -out dsa.key p.pem
openssl pkey -in dsa.key -pubout -outform DER -out dsa1024.spki.der
openssl genpkey -algorithm RSA-PSS -pkeyopt rsa_keygen_bits:1024 -out pss.key
openssl pkey -in pss.key -pubout -outform DER -out rsapss1024.spki.der
```
