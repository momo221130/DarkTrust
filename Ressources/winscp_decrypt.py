#!/usr/bin/env python3
"""Déchiffre un mot de passe stocké par WinSCP (format hexadécimal du champ Password=).

Usage :
    python3 winscp_decrypt.py <hôte> <utilisateur> <mot_de_passe_hex>

Exemple :
    python3 winscp_decrypt.py dc.darktrust.htb sarah A35C...
"""
import sys

PW_MAGIC = 0xA3
PW_FLAG = 0xFF


def dec_next_char(data):
    if len(data) < 2:
        return 0, data
    a, b = data[0], data[1]
    value = ~(((a << 4) + b) ^ PW_MAGIC) & 0xFF
    return value, data[2:]


def decrypt(host, username, hex_password):
    key = username + host
    data = [int(c, 16) for c in hex_password]
    flag, data = dec_next_char(data)
    if flag == PW_FLAG:
        _, data = dec_next_char(data)
        length, data = dec_next_char(data)
    else:
        length = flag
    dummy, data = dec_next_char(data)
    data = data[dummy * 2:]
    clear = ""
    for _ in range(length):
        value, data = dec_next_char(data)
        clear += chr(value)
    if flag == PW_FLAG:
        clear = clear[len(key):]
    return clear


if __name__ == "__main__":
    if len(sys.argv) != 4:
        print(__doc__, file=sys.stderr)
        raise SystemExit(2)
    print(decrypt(sys.argv[1], sys.argv[2], sys.argv[3]))
