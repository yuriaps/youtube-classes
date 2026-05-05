#!/usr/bin/env python3
"""
2_DES.py
"""

import argparse
import hashlib
import time
from collections import defaultdict
from Crypto.Cipher import DES
from tqdm import tqdm

def pad(data: bytes) -> bytes:
    return data + b'\0' * (8 - len(data) % 8)

def double_des_encrypt(plaintext: bytes, key1: bytes, key2: bytes) -> bytes:
    c1 = DES.new(key1.ljust(8, b'\0'), DES.MODE_ECB)
    c2 = DES.new(key2.ljust(8, b'\0'), DES.MODE_ECB)
    return c2.encrypt(c1.encrypt(plaintext))

def main():
    parser = argparse.ArgumentParser(description="Double DES + Meet-in-the-Middle (Didático)")
    parser.add_argument('--key1', required=True)
    parser.add_argument('--key2', required=True)
    parser.add_argument('--key-size', type=int, default=12)
    args = parser.parse_args()

    print("="*80)
    print("DOUBLE DES + MEET-IN-THE-MIDDLE (Versão Robusta)")
    print("="*80)

    ks_bytes = (args.key_size + 7) // 8
    total = 1 << args.key_size

    # Derivação determinística
    k1_int = int.from_bytes(hashlib.sha256(args.key1.encode()).digest(), 'big') % total
    k2_int = int.from_bytes(hashlib.sha256(args.key2.encode()).digest(), 'big') % total
    k1_real = k1_int.to_bytes(ks_bytes, 'big')
    k2_real = k2_int.to_bytes(ks_bytes, 'big')

    print(f"K1 real: {k1_real.hex()} ({k1_int})")
    print(f"K2 real: {k2_real.hex()} ({k2_int})\n")

    plaintext = pad(b"MeetInTheMiddle!")
    ciphertext = double_des_encrypt(plaintext, k1_real, k2_real)
    print(f"Ciphertext: {ciphertext.hex()}\n")

    # ===================== ATAQUE =====================
    print("Fase 1 - Construindo tabela...")
    table = defaultdict(list)          # ← CORREÇÃO: permite múltiplas K1 por mid

    start = time.time()
    for i in range(total):
        k1_cand = i.to_bytes(ks_bytes, 'big')
        mid = DES.new(k1_cand.ljust(8, b'\0'), DES.MODE_ECB).encrypt(plaintext)
        table[mid].append(k1_cand)
    print(f"Tabela pronta em {time.time()-start:.1f}s ({len(table):,} entradas únicas)\n")

    print("Fase 2 - Buscando K2...")
    encontradas = []
    start = time.time()

    for i in tqdm(range(total), desc="Progresso", unit="chaves"):
        k2_cand = i.to_bytes(ks_bytes, 'big')
        mid = DES.new(k2_cand.ljust(8, b'\0'), DES.MODE_ECB).decrypt(ciphertext)

        if mid in table:
            for k1_found in table[mid]:
                encontradas.append((k1_found, k2_cand))

    total_time = time.time() - start

    # ===================== RELATÓRIO =====================
    print("\n" + "="*80)
    print("RELATÓRIO FINAL")
    print("="*80)
    print(f"Tempo total do ataque : {total_time:.2f} segundos")
    print(f"Candidatos encontrados: {len(encontradas)}\n")

    real_found = False
    for k1f, k2f in encontradas:
        status = "✅ CHAVE CORRETA" if k1f == k1_real and k2f == k2_real else "❌ falso positivo"
        print(f"K1: {k1f.hex():8} | K2: {k2f.hex():8} → {status}")
        if k1f == k1_real and k2f == k2_real:
            real_found = True
            recovered = double_des_encrypt(plaintext, k1f, k2f)
            print(f"   → Plaintext recuperado corretamente: {recovered == ciphertext}")
            break

    if not real_found:
        print("⚠️  Chave real NÃO foi encontrada! (pode ter sido sobrescrita em colisão)")

    print(f"\n🎯 Lição: Com {args.key_size} bits o ataque ainda é viável em poucos segundos.")

if __name__ == "__main__":
    main()