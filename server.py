"""Receive one file over a TLS-encrypted TCP connection."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import tempfile

MAX_FILE = 50 * 1024 * 1024
HEADER_LIMIT = 4096


def read_header(stream):
    data = bytearray()
    while len(data) < HEADER_LIMIT:
        byte = stream.read(1)
        if not byte:
            raise ValueError('Connection closed before header was complete')
        if byte == b'\n':
            return json.loads(data.decode('utf-8'))
        data.extend(byte)
    raise ValueError('Header too large')


def receive_file(conn, destination):
    temp_name = None
    try:
        with conn.makefile('rb') as stream:
            header = read_header(stream)
            if not isinstance(header, dict):
                raise ValueError('Invalid header')
            size, expected = header.get('size'), header.get('sha256')
            if type(size) is not int or not 0 <= size <= MAX_FILE:
                raise ValueError('File size must be between 0 and 50 MiB')
            if not isinstance(expected, str) or len(expected) != 64 or any(c not in '0123456789abcdef' for c in expected):
                raise ValueError('Invalid SHA-256 digest')
            digest = hashlib.sha256()
            remaining = size
            with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as temp:
                temp_name = temp.name
                while remaining:
                    chunk = stream.read(min(65536, remaining))
                    if not chunk:
                        raise ValueError('Transfer ended before all bytes arrived')
                    temp.write(chunk)
                    digest.update(chunk)
                    remaining -= len(chunk)
            if digest.hexdigest() != expected:
                raise ValueError('SHA-256 mismatch; file discarded')
            # Create the final file only if its name is unused. Never trust a client path.
            with open(temp_name, 'rb') as source, open(destination, 'xb') as output:
                while chunk := source.read(65536):
                    output.write(chunk)
            print(f'Verified and saved {size} bytes to {destination}', flush=True)
            conn.sendall(b'OK\n')
    finally:
        if temp_name:
            os.unlink(temp_name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=8443)
    parser.add_argument('--output', default='received_file.bin', help='server-chosen output path; must not already exist')
    parser.add_argument('--cert', default='server.crt')
    parser.add_argument('--key', default='server.key')
    args = parser.parse_args()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(args.cert, args.key)
    destination = Path(args.output)
    if destination.exists():
        parser.error('output file already exists; choose a new --output path')
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(('127.0.0.1', args.port))
        listener.listen(1)
        print(f'Listening on 127.0.0.1:{args.port}; waiting for one client.', flush=True)
        client, address = listener.accept()
        with client:
            client.settimeout(15)
            try:
                with context.wrap_socket(client, server_side=True) as tls:
                    receive_file(tls, destination)
            except (OSError, ValueError, json.JSONDecodeError, ssl.SSLError) as exc:
                raise SystemExit(f'Transfer failed: {exc}')


if __name__ == '__main__':
    main()
