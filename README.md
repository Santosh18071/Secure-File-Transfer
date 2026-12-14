# Secure File Transfer: A Beginner-Friendly Networking Project

This project sends a file between two Python programs on your own computer. It uses **TCP** to deliver a stream of bytes, **TLS** to encrypt the connection and authenticate the server, and **SHA-256** to compare the contents of the received file with the sender's copy. It is a learning project inspired by the networking, Linux, security, and systems programming skills in the job description.

## What you will build

`client (sender) -> TLS-encrypted TCP connection -> server (receiver) -> saved file`

The client reads a file, calculates its SHA-256 hash, connects to the server, and sends the file. The server calculates its own hash, compares it with the one sent by the client, and saves the file if they match. The server then sends a confirmation.

**What “secure” means here:** TLS protects the connection from eavesdropping and tampering and authenticates the server *when the client has obtained the right certificate through a trusted channel*. This demo binds only to `127.0.0.1` (your own computer). It does **not authenticate clients**; any local process that connects can submit a file. The hash checks that the received bytes match the sender's announced bytes; it does not independently establish who sent them, because the sender also supplies the hash. This is an educational demo, not a production file-transfer service. Do not use it for confidential or real-world transfers without further security work.

## Concepts in plain English

- **Client:** the program that starts a connection and sends the file.
- **Server:** the program that waits for a connection and receives the file.
- **IP address:** an address for a computer. `127.0.0.1` means this computer (also called localhost).
- **Port:** a number used to reach a particular application. We use port `8443`.
- **TCP:** provides an ordered stream of bytes between connected programs. TCP itself does not encrypt data.
- **TLS:** protects data in transit and allows the client to verify the server's certificate. TLS runs on top of TCP in this project.
- **Certificate:** a public identity document used by TLS. The client must trust the certificate and check that it matches `localhost`.
- **Private key:** the server's secret cryptographic key. Keep `server.key` private; it should never be shared or committed to Git.
- **SHA-256:** a function that turns file contents into a fixed-length fingerprint. Changing a file usually changes its fingerprint.

## Requirements

- Python 3.8 or later; no third-party Python packages.
- OpenSSL installed and available in your terminal. Test with `openssl version`.
- Two terminal windows. Extract the ZIP and open both in the `secure_file_transfer` folder.
- Linux or macOS terminal, or Windows PowerShell with OpenSSL installed. Use `py` instead of `python3` on Windows if needed.

## Step 1: Create a local certificate

Run this once in the project folder:

```bash
openssl req -x509 -newkey rsa:2048 -sha256 -nodes -keyout server.key -out server.crt -days 30 -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost"
```

This creates `server.key` (private) and `server.crt` (public certificate). This certificate is **self-signed**, so it is suitable for this local exercise, not publicly trusted. The client explicitly trusts the `server.crt` file and verifies the hostname `localhost`. In a real deployment, certificates and trust must be managed securely. Do not reuse this key outside the exercise. If OpenSSL reports that `-addext` is unknown, update OpenSSL to a version that supports it.

## Step 2: Start the receiver

In terminal 1:

```bash
python3 server.py --output received.txt
```

You should see `Listening on 127.0.0.1:8443; waiting for one client.` Leave this terminal open.

## Step 3: Send the sample file

In terminal 2:

```bash
python3 client.py sample.txt
```

Example output:

```text
Sent ... bytes; server confirmed verification.
SHA-256: ...
```

The server prints that it verified and saved the file. Open `received.txt` and compare it to `sample.txt`. The hash is a long string of hexadecimal digits; the exact result depends on the file's bytes. The server handles one connection and exits, so start it again for another transfer. It refuses to overwrite an existing output: choose a new name with `--output received2.txt` or remove your own test output before starting again.

## Step 4: Send your own file

Start a new receiver:

```bash
python3 server.py --output my_received_file.txt
```

Then send a file from the second terminal:

```bash
python3 client.py sample.txt
```

Replace `sample.txt` with the path of your own file. Files up to 50 MiB are supported. The output filename is chosen by the server; the sender does not control the output path. To change ports, use the same `--port 9000` option on both programs.

## How the transfer works, step by step

1. The server loads its certificate and private key, then listens on a local TCP port.
2. The client reads the file once and calculates its SHA-256 hash.
3. The client connects and starts the TLS handshake. It trusts the locally provided certificate and checks its name against `localhost`. A mismatch or untrusted certificate stops the connection.
4. The client sends a JSON header containing the file size and hash, followed by the raw file bytes. TLS encrypts both while they travel over the connection.
5. The server reads exactly the declared number of bytes into a temporary file and computes a second hash. It rejects oversized, incomplete, or hash-mismatched transfers.
6. If the hashes match, the server copies the temporary file to a server-chosen output filename, without overwriting an existing file. It sends `OK` and removes the temporary file.
7. The client reports success only if it receives `OK`. A missing confirmation does not necessarily mean the file was not saved: the connection might have failed after saving.

TCP is a byte stream, so the receiver cannot assume one `send` becomes one `receive`. This project uses a newline to mark the end of the small JSON header, and the header's size field tells the receiver exactly how many file bytes to read.

## Try these experiments

1. **Try different files:** Send a text file and then an image, choosing a new output filename each time. Verify that both outputs open correctly.
2. **Check the hashes:** On Linux run `sha256sum sample.txt received.txt`; on macOS use `shasum -a 256 sample.txt received.txt`. The two hashes should match. On PowerShell use `Get-FileHash sample.txt; Get-FileHash received.txt`.
3. **Test certificate verification:** Start the server with its original `server.crt` and `server.key`. In a separate folder, generate a different certificate using the command above, then run `python3 client.py sample.txt --cert path/to/other/server.crt`. The client should fail verification. Restart the server after this test. A trusted certificate must be obtained through a trustworthy channel, not blindly downloaded from an unknown server.
4. **Observe TCP and TLS:** If you have Wireshark, capture the loopback interface using `tcp.port == 8443`. You can inspect the TCP and TLS handshake, but the file contents should not appear as plain text in the packet capture. Loopback capture support varies by OS. Stop the capture after testing.

## Code tour

**client.py**: `argparse` reads your file and port; `hashlib.sha256` computes the fingerprint; `ssl.create_default_context` enables certificate verification; `socket.create_connection` makes a TCP connection; `wrap_socket` starts TLS; and `sendall` sends the header and contents.

**server.py**: `SSLContext` loads the server identity; `bind`, `listen`, and `accept` create a TCP server; `read_header` reads the JSON metadata; `receive_file` saves to a temporary file and computes its fingerprint; `open(..., 'xb')` prevents an existing output from being overwritten; finally, the server replies `OK`.

## Troubleshooting

- **`openssl` or `python3` not found:** install the missing tool and reopen the terminal. On Windows try `py` for Python.
- **`No such file` for certificate or key:** run the certificate command from the project folder and start both programs there.
- **Certificate verification failed:** confirm the client is using the certificate generated for this server and that it has `DNS:localhost` in its subject alternative name. Regenerate both certificate and key together if necessary.
- **Connection refused:** start the server first and check that both programs use the same port.
- **Address already in use:** stop the old server or use an unused port on both programs.
- **Output file already exists:** select another name using `--output`.
- **File larger than 50 MiB:** choose a smaller file. The client holds the whole file in memory for simplicity.
- **Server exits after a failed attempt:** it accepts one connection per run. Restart it before retrying.

## How it relates to the internship

This project demonstrates TCP socket programming, Python scripting, file integrity checks, basic TLS concepts, and debugging. You can run it in a Linux terminal and inspect traffic with Wireshark. It does not demonstrate a hardware data diode, industrial protocols, Linux hardening, or Rust/C/C++; those remain useful next topics.

### Ideas for extending it

- Add automated tests for truncated files and invalid metadata.
- Add authenticated clients, such as mutual TLS, and learn proper certificate management before using a network.
- Stream and hash larger files without keeping the entire file in memory.
- Build a Rust client or server using the same message format.
- Research how one-way transfer changes the design: this TCP/TLS example needs traffic in both directions and is not a data-diode solution.

## Explain it in an interview

“I built a local file-transfer demo using Python sockets. The client and server communicate over TCP with TLS; the client verifies the server certificate. The client sends a SHA-256 hash and the receiver compares it with the received file before saving it. I tested successful transfer and certificate failure. The demo is limited to localhost and does not authenticate clients, so I would add client authentication and stronger operational controls before using it in a real system.”

Only claim tests you actually performed. Be ready to explain the difference between encryption, integrity, and authentication, and why this two-way TCP/TLS connection is different from a hardware-enforced one-way diode.
