"""Send one file over TCP with TLS certificate verification."""
import argparse
import hashlib
import json
from pathlib import Path
import socket
import ssl

MAX_FILE = 50 * 1024 * 1024


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('file', help='path to the file to send')
    parser.add_argument('--port', type=int, default=8443)
    parser.add_argument('--cert', default='server.crt', help='trusted certificate obtained separately')
    args = parser.parse_args()
    path = Path(args.file)
    # Read once: the announced hash and transmitted bytes refer to the same contents.
    with path.open('rb') as f:
        data = f.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        parser.error('file exceeds the 50 MiB limit')
    digest = hashlib.sha256(data).hexdigest()
    header = json.dumps({'size': len(data), 'sha256': digest}).encode('utf-8') + b'\n'
    context = ssl.create_default_context(cafile=args.cert)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    with socket.create_connection(('127.0.0.1', args.port), timeout=15) as raw:
        with context.wrap_socket(raw, server_hostname='localhost') as conn:
            conn.sendall(header)
            conn.sendall(data)
            reply = bytearray()
            while len(reply) < 128 and not reply.endswith(b'\n'):
                part = conn.recv(1)
                if not part:
                    break
                reply.extend(part)
            if reply != b'OK\n':
                raise SystemExit('Server did not confirm a verified transfer.')
    print(f'Sent {len(data)} bytes; server confirmed verification.')
    print(f'SHA-256: {digest}')


if __name__ == '__main__':
    main()
