# OpenSSL mTLS demo

These are commands to run interactively, not scripts. They create an ECDSA
client key, request a client certificate from the API, and connect to the TCP
ECHO and HTTP services. Run either the PowerShell or the `sh` sequence.

**Demo only:** the examples use `curl -k` for the administration API and
download the server CA over unauthenticated HTTP without checking its
fingerprint. An attacker on the network could impersonate the server and steal
the API key. Use these commands only in an isolated demo environment.

## Preparation

1. Start `mtls-demo-helper run`. Ensure the default `echo-ecdsa-secp256r1`
   TCP ECHO service is running on port 9012 and the default
   `http-ecdsa-secp256r1` service is running on port 9112. Existing
   configurations keep their old services and may need to be updated manually.
2. In **API keys**, generate a key and reveal its value with the eye. Ensure
   the client CA `TestClientCA-ecdsa-secp256r1` exists and is trusted.
3. Use a new private working directory. Commands create `client.key`,
   `client.csr`, `client.crt`, `client-public.pem`, `client-public.crt`,
   `request.json`, `request-public.json`, `response.json`,
   `response-public.json` and `server-ca.crt` in the current directory. Do not
   overwrite existing files.
   The private key and API key must be kept private.

The examples assume `localhost`, console port 8443, CA download port 8880,
OpenSSL and curl on `PATH`. PowerShell requires `curl.exe`; `sh` also requires
`python3` for JSON processing using its standard library. If the console or CA
download port was changed, update the
URLs below. `openssl s_client` verifies the service certificate and
`localhost` hostname using the downloaded CA, but that CA is not authenticated.
Successful client certificate issuance is logged to the platform's command
line with the CA name, certificate subject and serial number.

## PowerShell

Enter the key when prompted (input is hidden). These commands place it in a
PowerShell variable and pass it to curl as a process argument; use only a
throwaway demo key. Run the blocks in order.

```powershell
$secureKey = Read-Host "API key" -AsSecureString
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureKey)
try { $apiKey = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
$caName = "TestClientCA-ecdsa-secp256r1"

curl.exe -fsS http://localhost:8880/ca/ecdsa-secp256r1 -o server-ca.crt
openssl ecparam -name prime256v1 -genkey -noout -out client.key
openssl req -new -key client.key -out client.csr -subj "/CN=openssl-device"

$body = @{ ca = $caName; csr = [IO.File]::ReadAllText("$PWD\client.csr") } | ConvertTo-Json -Compress
[IO.File]::WriteAllText("$PWD\request.json", $body, [Text.UTF8Encoding]::new($false))
$response = curl.exe -fsS -k -H "Authorization: Bearer $apiKey" -H "Content-Type: application/json" --data-binary "@request.json" https://localhost:8443/api/v1/certificates
if ($LASTEXITCODE -ne 0) { throw "Certificate API request failed" }
$certificate = ($response | ConvertFrom-Json).certificate
if (-not $certificate) { throw "Certificate issuance failed" }
[IO.File]::WriteAllText("$PWD\client.crt", $certificate, [Text.Encoding]::ASCII)
openssl x509 -in client.crt -noout -subject -issuer
```

To issue another certificate using the **public key + CN** API instead of a
CSR:

```powershell
openssl pkey -in client.key -pubout -out client-public.pem
$body = @{ ca = $caName; public_key = [IO.File]::ReadAllText("$PWD\client-public.pem"); common_name = "openssl-device-public" } | ConvertTo-Json -Compress
[IO.File]::WriteAllText("$PWD\request-public.json", $body, [Text.UTF8Encoding]::new($false))
$response = curl.exe -fsS -k -H "Authorization: Bearer $apiKey" -H "Content-Type: application/json" --data-binary "@request-public.json" https://localhost:8443/api/v1/certificates
if ($LASTEXITCODE -ne 0) { throw "Certificate API request failed" }
$certificate = ($response | ConvertFrom-Json).certificate
if (-not $certificate) { throw "Certificate issuance failed" }
[IO.File]::WriteAllText("$PWD\client-public.crt", $certificate, [Text.Encoding]::ASCII)
openssl x509 -in client-public.crt -noout -subject -issuer
```

Connect interactively to the default TCP ECHO service. Type a line and press
Enter; the echoed line appears in the terminal. Press Ctrl+C to disconnect, and
check the instance log in the web UI:

```powershell
openssl s_client -connect localhost:9012 -servername localhost -verify_hostname localhost -verify_return_error -CAfile server-ca.crt -cert client.crt -key client.key -quiet
```

Send an HTTP request and observe the response and instance log:

```powershell
"GET /index.html?device=openssl HTTP/1.1`r`nHost: localhost`r`nX-Demo: openssl`r`nConnection: close`r`n`r`n" |
  openssl s_client -connect localhost:9112 -servername localhost -verify_hostname localhost -verify_return_error -CAfile server-ca.crt -cert client.crt -key client.key -quiet -ign_eof
```

Finally, connect without a client certificate. No application data should be
received; inspect the `denied` event on the TCP ECHO service page:

```powershell
openssl s_client -connect localhost:9012 -servername localhost -verify_hostname localhost -verify_return_error -CAfile server-ca.crt -quiet
Remove-Variable apiKey,secureKey,bstr
```

## POSIX sh

Enter the API key when prompted. It will be visible in the terminal and passed
to curl as a process argument; use only a throwaway demo key. Run the blocks
in order.

```sh
printf 'API key: ' >&2
IFS= read -r api_key
ca_name='TestClientCA-ecdsa-secp256r1'
umask 077

curl -fsS http://localhost:8880/ca/ecdsa-secp256r1 -o server-ca.crt
openssl ecparam -name prime256v1 -genkey -noout -out client.key
openssl req -new -key client.key -out client.csr -subj '//CN=openssl-device'

python3 -c 'import json, sys; json.dump({"ca": sys.argv[1], "csr": open("client.csr", encoding="ascii").read()}, sys.stdout)' "$ca_name" > request.json
curl -fsS -k -H "Authorization: Bearer $api_key" -H 'Content-Type: application/json' \
  --data-binary @request.json -o response.json https://localhost:8443/api/v1/certificates &&
  python3 -c 'import json, sys; sys.stdout.write(json.load(open("response.json", encoding="utf-8"))["certificate"])' > client.crt
openssl x509 -in client.crt -noout -subject -issuer
```

To issue a certificate from the **public key + CN**:

```sh
openssl pkey -in client.key -pubout -out client-public.pem
python3 -c 'import json, sys; json.dump({"ca": sys.argv[1], "public_key": open("client-public.pem", encoding="ascii").read(), "common_name": "openssl-device-public"}, sys.stdout)' "$ca_name" > request-public.json
curl -fsS -k -H "Authorization: Bearer $api_key" -H 'Content-Type: application/json' \
  --data-binary @request-public.json -o response-public.json https://localhost:8443/api/v1/certificates &&
  python3 -c 'import json, sys; sys.stdout.write(json.load(open("response-public.json", encoding="utf-8"))["certificate"])' > client-public.crt
openssl x509 -in client-public.crt -noout -subject -issuer
```

Connect interactively to the default TCP ECHO service. Type a line and press
Enter; the echoed line appears in the terminal. Press Ctrl+C to disconnect,
and check the instance log:

```sh
openssl s_client -connect localhost:9012 -servername localhost -verify_hostname localhost -verify_return_error -CAfile server-ca.crt -cert client.crt -key client.key -quiet
```

Send an HTTP request and check its response and the instance log:

```sh
printf 'GET /index.html?device=openssl HTTP/1.1\r\nHost: localhost\r\nX-Demo: openssl\r\nConnection: close\r\n\r\n' |
  openssl s_client -connect localhost:9112 -servername localhost -verify_hostname localhost -verify_return_error -CAfile server-ca.crt -cert client.crt -key client.key -quiet -ign_eof
```

Test a connection without a client certificate and check the `denied` event in
the TCP ECHO service page:

```sh
openssl s_client -connect localhost:9012 -servername localhost -verify_hostname localhost -verify_return_error -CAfile server-ca.crt -quiet
unset api_key
```

For either shell, `-tls1_2` or `-tls1_3` can be added to `openssl s_client`
to select the TLS version. A public key alone does not prove possession of its
private key. When finished, revoke the demo API key and securely remove the
working directory and its generated private key.
