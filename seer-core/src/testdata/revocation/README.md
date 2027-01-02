Fixtures for `revocation.rs`, made with OpenSSL 3 (ECDSA P-256, valid for
100 years). `ca.cnf` is the CA's config; from an empty directory:

```sh
touch index.txt; echo 1000 > serial; echo 01 > crlnumber
openssl ecparam -name prime256v1 -genkey -noout -out ca.key
openssl req -new -x509 -key ca.key -subj "/CN=Seer Test Revocation CA" -days 36500 \
  -config ca.cnf -extensions v3_ca -out ca.pem
for n in good bad responder; do
  openssl ecparam -name prime256v1 -genkey -noout -out $n.key
  openssl req -new -key $n.key -subj "/CN=$n.test" -out $n.csr
done
for n in good bad; do
  openssl ca -batch -config ca.cnf -cert ca.pem -keyfile ca.key -extensions v3_leaf \
    -days 36500 -in $n.csr -out $n.pem -notext
done
openssl ca -batch -config ca.cnf -cert ca.pem -keyfile ca.key -extensions v3_ocsp \
  -days 36500 -in responder.csr -out responder.pem -notext
openssl ca -config ca.cnf -cert ca.pem -keyfile ca.key -revoke bad.pem -crl_reason keyCompromise
openssl ca -config ca.cnf -cert ca.pem -keyfile ca.key -gencrl -crldays 36500 -out ca.crl.pem
openssl crl -in ca.crl.pem -outform DER -out ca.crl
for n in good bad; do
  openssl ocsp -index index.txt -rsigner ca.pem -rkey ca.key -CA ca.pem -issuer ca.pem \
    -cert $n.pem -ndays 36500 -respout $n.ca.ocsp -noverify
  openssl ocsp -index index.txt -rsigner responder.pem -rkey responder.key -CA ca.pem \
    -issuer ca.pem -cert $n.pem -ndays 36500 -respout $n.delegated.ocsp -noverify
done
openssl ecparam -name prime256v1 -genkey -noout -out rogue.key
openssl req -new -x509 -key rogue.key -subj "/CN=rogue" -days 36500 -out rogue.pem
openssl ocsp -index index.txt -rsigner rogue.pem -rkey rogue.key -CA ca.pem -issuer ca.pem \
  -cert bad.pem -ndays 36500 -respout bad.rogue.ocsp -noverify
for f in ca good bad; do openssl x509 -in $f.pem -outform DER -out $f.der; done
```

`bad` is revoked (keyCompromise) in both the CRL and its OCSP responses;
`bad.rogue.ocsp` says so too, signed by a key the CA never certified.

`expired` is a leaf past its dates, revoked too, under a CA of its own (again
from an empty directory with `ca.cnf`):

```sh
touch index.txt; echo 2000 > serial
openssl ecparam -name prime256v1 -genkey -noout -out ca.key
openssl req -new -x509 -key ca.key -subj "/CN=Seer Test Expired Leaf CA" -days 36500 \
  -config ca.cnf -extensions v3_ca -out ca.pem
openssl ecparam -name prime256v1 -genkey -noout -out expired.key
openssl req -new -key expired.key -subj "/CN=expired.test" -out expired.csr
openssl ca -batch -config ca.cnf -cert ca.pem -keyfile ca.key -extensions v3_leaf \
  -startdate 20200101000000Z -enddate 20200201000000Z -in expired.csr -out expired.pem -notext
openssl ca -config ca.cnf -cert ca.pem -keyfile ca.key -revoke expired.pem -crl_reason keyCompromise
openssl ocsp -index index.txt -rsigner ca.pem -rkey ca.key -CA ca.pem -issuer ca.pem \
  -cert expired.pem -ndays 36500 -respout expired.ca.ocsp -noverify
openssl x509 -in ca.pem -outform DER -out expired_ca.der
openssl x509 -in expired.pem -outform DER -out expired.der
```

`nonext` is a good leaf whose OCSP response has no `nextUpdate` (no
`-ndays`), under a CA of its own (from an empty directory with `ca.cnf`):

```sh
touch index.txt; echo 3000 > serial
openssl ecparam -name prime256v1 -genkey -noout -out ca.key
openssl req -new -x509 -key ca.key -subj "/CN=Seer Test No-NextUpdate CA" -days 36500 \
  -config ca.cnf -extensions v3_ca -out ca.pem
openssl ecparam -name prime256v1 -genkey -noout -out leaf.key
openssl req -new -key leaf.key -subj "/CN=nonext.test" -out leaf.csr
openssl ca -batch -config ca.cnf -cert ca.pem -keyfile ca.key -extensions v3_leaf \
  -days 36500 -in leaf.csr -out leaf.pem -notext
openssl ocsp -index index.txt -rsigner ca.pem -rkey ca.key -CA ca.pem -issuer ca.pem \
  -cert leaf.pem -respout nonext.ca.ocsp -noverify
openssl x509 -in ca.pem -outform DER -out nonext_ca.der
openssl x509 -in leaf.pem -outform DER -out nonext.der
```

`decoy_ca.der` has the revocation CA's name and a key of its own:

```sh
openssl ecparam -name prime256v1 -genkey -noout -out decoy.key
openssl req -new -x509 -key decoy.key -subj "/CN=Seer Test Revocation CA" -days 36500 \
  -config ca.cnf -extensions v3_ca -out decoy.pem
openssl x509 -in decoy.pem -outform DER -out decoy_ca.der
```
