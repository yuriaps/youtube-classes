#!/usr/bin/env python3
import argparse


def rot_encode(text: str, key: int) -> str:
    result = []
    key = key % 26
    for char in text:
        if char.isalpha():
            base = ord('A') if char.isupper() else ord('a')
            result.append(chr((ord(char) - base + key) % 26 + base))
        else:
            result.append(char)
    return ''.join(result)


def rot_decode(text: str, key: int) -> str:
    return rot_encode(text, -key)


def main():
    parser = argparse.ArgumentParser(description="Encode/Decode strings using rotation ciphers.")
    
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--encode', metavar='TEXT', help='Text to encode')
    group.add_argument('--decode', metavar='TEXT', help='Text to decode')

    parser.add_argument('--algorithm', required=True, choices=['rot'], help='Algorithm to use (e.g. rot)')
    parser.add_argument('--key', required=True, type=int, help='Rotation key (integer)')

    args = parser.parse_args()

    if args.algorithm == 'rot':
        if args.encode:
            output = rot_encode(args.encode, args.key)
            print(f"Encoded: {output}, key: {args.key}")
        else:
            output = rot_decode(args.decode, args.key)
            print(f"Decoded: {output}, key: {args.key}")


if __name__ == '__main__':
    main()
